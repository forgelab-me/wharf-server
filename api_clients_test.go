package main

// The two ways a script signs in: a personal access token and an API client
// (cf. api_clients.go, web_tokens.go).

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

type oauthAnswer struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	Scope       string `json:"scope"`
	Error       string `json:"error"`
}

// askToken posts the client credentials form. basic sends the pair in the
// Authorization header, as most OAuth tools do.
func askToken(t *testing.T, f *apiFixture, id, secret string, basic bool, extra url.Values) (int, oauthAnswer) {
	t.Helper()
	form := url.Values{"grant_type": {"client_credentials"}}
	if !basic {
		form.Set("client_id", id)
		form.Set("client_secret", secret)
	}
	for k, v := range extra {
		form[k] = v
	}
	req, err := http.NewRequest("POST", f.srv.URL+"/api/v1/oauth/token", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if basic {
		req.SetBasicAuth(id, secret)
	}
	resp, err := f.srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out oauthAnswer
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func TestAPIClientCredentials(t *testing.T) {
	f := newAPIFixture(t)
	c, secret, err := f.a.store.CreateAPIClient("ci", []string{store.ScopeHostsRead, store.ScopeBackupsRead}, "root")
	if err != nil {
		t.Fatal(err)
	}

	for _, basic := range []bool{true, false} {
		st, got := askToken(t, f, c.ID, secret, basic, nil)
		if st != 200 || got.TokenType != "Bearer" || got.ExpiresIn != 3600 || got.Scope != "hosts:read backups:read" {
			t.Fatalf("basic=%v: %d %+v", basic, st, got)
		}
		if !strings.HasPrefix(got.AccessToken, store.ClientTokenPrefix) {
			t.Fatalf("token %q", got.AccessToken)
		}
	}
	_, got := askToken(t, f, c.ID, secret, true, nil)
	token := got.AccessToken

	// Its scopes and nothing else, under its own name.
	if resp := f.do(t, "GET", "/api/v1/hosts", token, nil, nil); resp.StatusCode != 200 {
		t.Errorf("hosts = %d", resp.StatusCode)
	}
	if resp := f.do(t, "GET", "/api/v1/backups", token, nil, nil); resp.StatusCode != 200 {
		t.Errorf("backups = %d", resp.StatusCode)
	}
	if st, code := errCode(t, f, "GET", "/api/v1/containers", token, nil); st != 403 || code != "insufficient_scope" {
		t.Errorf("containers = %d %s", st, code)
	}
	var me struct {
		User   apiUser  `json:"user"`
		Scopes []string `json:"scopes"`
	}
	f.do(t, "GET", "/api/v1/me", token, nil, &me)
	if me.User.Username != "client:ci" || strings.Join(me.Scopes, " ") != "hosts:read backups:read" {
		t.Errorf("me = %+v", me)
	}

	// Fewer scopes can be asked for, never more.
	if st, got := askToken(t, f, c.ID, secret, true, url.Values{"scope": {"hosts:read"}}); st != 200 || got.Scope != "hosts:read" {
		t.Errorf("narrowed = %d %+v", st, got)
	}
	if st, got := askToken(t, f, c.ID, secret, true, url.Values{"scope": {"hosts:read containers:operate"}}); st != 400 || got.Error != "invalid_scope" {
		t.Errorf("widened = %d %+v", st, got)
	}
	if st, got := askToken(t, f, c.ID, "wcs_wrong", true, nil); st != 401 || got.Error != "invalid_client" {
		t.Errorf("wrong secret = %d %+v", st, got)
	}
	if st, got := askToken(t, f, "wcl_nobody", secret, true, nil); st != 401 || got.Error != "invalid_client" {
		t.Errorf("unknown client = %d %+v", st, got)
	}
	if st, got := askToken(t, f, c.ID, secret, true, url.Values{"grant_type": {"password"}}); st != 400 || got.Error != "unsupported_grant_type" {
		t.Errorf("other grant = %d %+v", st, got)
	}
	// Wrong secrets never lock the client out.
	for range 10 {
		askToken(t, f, c.ID, "wcs_wrong", true, nil)
	}
	if st, _ := askToken(t, f, c.ID, secret, true, nil); st != 200 {
		t.Errorf("after ten wrong secrets = %d", st)
	}

	// It is nobody's: the account that made it can go.
	if err := f.a.store.SetUserPassword("root", "another-password-1"); err != nil {
		t.Fatal(err)
	}
	if resp := f.do(t, "GET", "/api/v1/hosts", token, nil, nil); resp.StatusCode != 200 {
		t.Errorf("after its creator changed password = %d", resp.StatusCode)
	}

	// Logout drops the one token; deleting the client drops them all.
	_, other := askToken(t, f, c.ID, secret, true, nil)
	if resp := f.do(t, "POST", "/api/v1/auth/logout", token, nil, nil); resp.StatusCode != 204 {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", token, nil); st != 401 {
		t.Errorf("logged-out token = %d", st)
	}
	if _, err := f.a.store.DeleteAPIClient(c.ID); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", other.AccessToken, nil); st != 401 {
		t.Errorf("token of a deleted client = %d", st)
	}
	if st, _ := askToken(t, f, c.ID, secret, true, nil); st != 401 {
		t.Errorf("deleted client = %d", st)
	}
}

func TestAPIClientSecretRotation(t *testing.T) {
	f := newAPIFixture(t)
	c, old, err := f.a.store.CreateAPIClient("ci", []string{store.ScopeHostsRead}, "root")
	if err != nil {
		t.Fatal(err)
	}
	_, before := askToken(t, f, c.ID, old, true, nil)

	after, secret, err := f.a.store.RotateAPIClientSecret(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ID != c.ID || after.Name != c.Name || after.Scope != c.Scope || secret == old {
		t.Fatalf("rotated %+v into %+v", c, after)
	}
	if st, _ := askToken(t, f, c.ID, old, true, nil); st != 401 {
		t.Errorf("the old secret = %d", st)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/hosts", before.AccessToken, nil); st != 401 {
		t.Errorf("a token bought with the old secret = %d", st)
	}
	_, got := askToken(t, f, c.ID, secret, true, nil)
	if resp := f.do(t, "GET", "/api/v1/hosts", got.AccessToken, nil, nil); resp.StatusCode != 200 {
		t.Errorf("with the new secret = %d", resp.StatusCode)
	}
	if _, _, err := f.a.store.RotateAPIClientSecret("wcl_nobody"); err != store.ErrNotFound {
		t.Errorf("rotating nobody = %v", err)
	}
}

func TestPersonalAccessToken(t *testing.T) {
	f := newAPIFixture(t)
	d, token, err := f.a.store.CreateAccessToken("alice", "backup script", []string{store.ScopeHostsRead, store.ScopeBackupsRead}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(token, "wpat_") || d.Kind != store.KindPAT {
		t.Fatalf("token %q, device %+v", token, d)
	}
	if resp := f.do(t, "GET", "/api/v1/hosts", token, nil, nil); resp.StatusCode != 200 {
		t.Errorf("hosts = %d", resp.StatusCode)
	}
	// The role applies on top of what was ticked.
	if st, _ := errCode(t, f, "GET", "/api/v1/backups", token, nil); st != 403 {
		t.Errorf("an operator's token on backups = %d", st)
	}
	// A use does not move its expiry.
	after, err := f.a.store.GetDevice(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.ExpiresAt != d.ExpiresAt {
		t.Errorf("expiry moved from %s to %s", d.ExpiresAt, after.ExpiresAt)
	}
	// Phones and tokens are counted and signed out apart.
	if phones, _ := f.a.store.ListDevices("alice"); len(phones) != 0 {
		t.Errorf("a token is listed with the phones: %+v", phones)
	}
	if n, err := f.a.store.RevokeDevices("alice"); err != nil || n != 0 {
		t.Errorf("disconnecting the phones revoked %d, %v", n, err)
	}
	// A new password ends it, as it does the phones.
	if err := f.a.store.SetUserPassword("alice", "another-password-1"); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", token, nil); st != 401 {
		t.Errorf("after a password change = %d", st)
	}

	_, forever, err := f.a.store.CreateAccessToken("alice", "forever", []string{store.ScopeHostsRead}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if resp := f.do(t, "GET", "/api/v1/hosts", forever, nil, nil); resp.StatusCode != 200 {
		t.Errorf("a token with no expiry = %d", resp.StatusCode)
	}
	if _, _, err := f.a.store.CreateAccessToken("alice", "nothing ticked", nil, 0); err != store.ErrNoScope {
		t.Errorf("no scope = %v", err)
	}
	// Deleting the account takes its tokens with it, even those with no expiry.
	if err := f.a.store.DeleteUser("alice"); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", forever, nil); st != 401 {
		t.Errorf("token of a deleted account = %d", st)
	}
	if left, _ := f.a.store.ListAccessTokens("alice"); len(left) != 0 {
		t.Errorf("tokens left behind: %+v", left)
	}
}

func TestTokenPages(t *testing.T) {
	f := newAPIFixture(t)
	mux := http.NewServeMux()
	f.a.sessionRoutes(mux)
	mux.HandleFunc("GET /settings/api-clients", requireAdmin(f.a.apiClientsHandler))
	mux.HandleFunc("POST /settings/api-clients", requireAdmin(f.a.createAPIClientHandler))
	mux.HandleFunc("POST /settings/api-clients/{id}/rotate", requireAdmin(f.a.rotateAPIClientHandler))
	mux.HandleFunc("POST /settings/api-clients/{id}/delete", requireAdmin(f.a.deleteAPIClientHandler))
	web := f.a.requireAuth(mux)

	signIn := func(user string) string {
		t.Helper()
		s, err := f.a.store.CreateSession(user)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	call := func(session, method, path string, form url.Values) *httptest.ResponseRecorder {
		if form == nil {
			form = url.Values{}
		}
		form.Set("csrf_token", csrfTokenFor(session))
		req := httptest.NewRequest(method, path, strings.NewReader(form.Encode()))
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		rec := httptest.NewRecorder()
		web.ServeHTTP(rec, req)
		return rec
	}
	alice, root := signIn("alice"), signIn("root")

	// A personal token: shown once, and an operator cannot give it backups.
	made := call(alice, "POST", "/sessions/tokens", url.Values{"name": {"nightly"}, "days": {"30"}, "scope": {"hosts:read", "backups:read"}})
	token := regexp.MustCompile(`wpat_[A-Za-z0-9_-]{43}`).FindString(made.Body.String())
	if made.Code != 200 || token == "" {
		t.Fatalf("create = %d, no token in the page", made.Code)
	}
	tokens, _ := f.a.store.ListAccessTokens("alice")
	if len(tokens) != 1 || tokens[0].Scope != "hosts:read" {
		t.Fatalf("tokens = %+v", tokens)
	}
	if page := call(alice, "GET", "/sessions", nil).Body.String(); !strings.Contains(page, "nightly") || strings.Contains(page, token) {
		t.Error("the list must name the token and never show it again")
	}
	// Someone else's cannot be revoked by an operator.
	other, _, err := f.a.store.CreateAccessToken("root", "root's", []string{store.ScopeHostsRead}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rec := call(alice, "POST", "/sessions/tokens/"+other.ID+"/revoke", nil); rec.Code != 404 {
		t.Errorf("revoking root's token = %d", rec.Code)
	}
	if page := call(root, "GET", "/sessions?all=1", nil).Body.String(); !strings.Contains(page, "nightly") || !strings.Contains(page, "never") {
		t.Error("an admin must see everyone's tokens, and which never expire")
	}
	if rec := call(root, "POST", "/sessions/tokens/"+tokens[0].ID+"/revoke", nil); rec.Code != 303 {
		t.Errorf("an admin revoking = %d", rec.Code)
	}

	// API clients are the admins', all of them.
	if rec := call(alice, "GET", "/settings/api-clients", nil); rec.Code != 403 {
		t.Errorf("an operator on the API clients = %d", rec.Code)
	}
	made = call(root, "POST", "/settings/api-clients", url.Values{"name": {"monitoring"}, "scope": {"hosts:read"}})
	secret := regexp.MustCompile(`wcs_[A-Za-z0-9_-]{43}`).FindString(made.Body.String())
	if made.Code != 200 || secret == "" {
		t.Fatalf("create client = %d, no secret in the page", made.Code)
	}
	if err := f.a.store.CreateUser("second", "a-long-password-1", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.SetUserPassword("second", "a-long-password-2"); err != nil {
		t.Fatal(err)
	}
	second := signIn("second")
	page := call(second, "GET", "/settings/api-clients", nil).Body.String()
	if !strings.Contains(page, "monitoring") || strings.Contains(page, secret) {
		t.Error("another admin must see the client, never its secret")
	}
	clients, _ := f.a.store.ListAPIClients()
	if len(clients) != 1 {
		t.Fatalf("clients = %+v", clients)
	}
	if rec := call(root, "POST", "/settings/api-clients", url.Values{"name": {"monitoring"}, "scope": {"hosts:read"}}); rec.Code != 303 {
		t.Errorf("a taken name = %d", rec.Code)
	}
	rotate := "/settings/api-clients/" + clients[0].ID + "/rotate"
	if rec := call(alice, "POST", rotate, nil); rec.Code != 403 {
		t.Errorf("an operator rotating = %d", rec.Code)
	}
	rotated := call(second, "POST", rotate, nil)
	fresh := regexp.MustCompile(`wcs_[A-Za-z0-9_-]{43}`).FindString(rotated.Body.String())
	if rotated.Code != 200 || fresh == "" || fresh == secret {
		t.Errorf("another admin rotating = %d, the new secret must be in the page", rotated.Code)
	}
	if rec := call(second, "POST", "/settings/api-clients/"+clients[0].ID+"/delete", nil); rec.Code != 303 {
		t.Errorf("another admin deleting = %d", rec.Code)
	}
}
