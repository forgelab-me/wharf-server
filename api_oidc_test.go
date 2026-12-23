package main

// The SSO sign-in end to end against a small identity provider written for the
// test: discovery, signing keys, a token endpoint that returns a real signed
// ID token, userinfo. It is there for two reasons: the mobile flow has three
// parties and a redirect in the middle, and the identity-to-account rules it
// shares with the UI were moved out of oidcCallbackHandler to be shared -- the
// web sign-in is tested here too, against the same provider, to prove they
// still behave as they did.

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

type fakeIdP struct {
	srv *httptest.Server
	key *rsa.PrivateKey

	mu       sync.Mutex
	nonce    string
	subject  string
	username string
	groups   []string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &fakeIdP{key: key, subject: "sub-1", username: "sso-user"}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	base := p.srv.URL

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token",
			"jwks_uri": base + "/keys", "userinfo_endpoint": base + "/userinfo",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		if err != nil {
			t.Error(err)
			return
		}
		now := time.Now()
		payload, _ := json.Marshal(map[string]any{
			"iss": base, "aud": "client-id", "sub": p.subject, "nonce": p.nonce,
			"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
		})
		sig, err := signer.Sign(payload)
		if err != nil {
			t.Error(err)
			return
		}
		idToken, _ := sig.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken})
	})
	mux.HandleFunc("/userinfo", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"sub": p.subject, "preferred_username": p.username, "groups": p.groups})
	})
	return p
}

func (p *fakeIdP) set(nonce string, groups ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.nonce, p.groups = nonce, groups
}

// startAppSignIn drives GET /api/v1/auth/oidc/start in a cookie-keeping
// client, as the system browser sheet would, and returns that client with
// the state and nonce Wharf sent to the provider.
func startAppSignIn(t *testing.T, f *apiFixture, verifier, scope string) (client *http.Client, state, nonce string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client = &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	q := url.Values{
		"code_challenge": {pkceChallenge(verifier)}, "code_challenge_method": {"S256"},
		"device_name": {"Test phone"}, "scopes": {scope}, "redirect_uri": {"wharf://auth"},
	}
	resp, err := client.Get(f.srv.URL + "/api/v1/auth/oidc/start?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("start = %d", resp.StatusCode)
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || !strings.HasPrefix(loc.String(), f.idp.srv.URL+"/authorize") {
		t.Fatalf("start did not send the sheet to the provider: %q", resp.Header.Get("Location"))
	}
	if got := loc.Query().Get("redirect_uri"); got != f.srv.URL+"/api/v1/auth/oidc/callback" {
		t.Errorf("the provider is told to call back %q, which must be the API's own callback", got)
	}
	return client, loc.Query().Get("state"), loc.Query().Get("nonce")
}

func withIdP(t *testing.T, f *apiFixture, adminGroup, operatorGroup string) *fakeIdP {
	t.Helper()
	p := newFakeIdP(t)
	f.idp = p
	if err := f.a.keys.SetOIDCConfig(p.srv.URL, "client-id", "client-secret", "Fake SSO", adminGroup, operatorGroup, false); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAPISSOEndToEnd(t *testing.T) {
	f := newAPIFixture(t)
	p := withIdP(t, f, "", "")
	verifier := strings.Repeat("v", 64)

	client, state, nonce := startAppSignIn(t, f, verifier, "hosts:read containers:operate")
	p.set(nonce)

	// The provider sends the sheet back with its code; Wharf sends it on to the app.
	resp, err := client.Get(f.srv.URL + "/api/v1/auth/oidc/callback?code=provider-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusFound || loc.Scheme != "wharf" || loc.Query().Get("error") != "" {
		t.Fatalf("callback = %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	code := loc.Query().Get("code")
	if code == "" {
		t.Fatal("no code for the app")
	}

	var s apiSession
	if r := f.do(t, "POST", "/api/v1/auth/token", "", map[string]string{"code": code, "code_verifier": verifier}, &s); r.StatusCode != 201 {
		t.Fatalf("exchange = %d", r.StatusCode)
	}
	if s.User.Username != "sso-user" || s.User.Role != "operator" || strings.Join(s.Device.Scopes, " ") != "hosts:read containers:operate" || s.Device.Name != "Test phone" {
		t.Fatalf("session = %+v", s)
	}
	if r := f.do(t, "GET", "/api/v1/me", s.Token, nil, nil); r.StatusCode != 200 {
		t.Fatalf("the new token does not work: %d", r.StatusCode)
	}

	// A second callback for the same state (a replayed redirect) gets nothing.
	resp, _ = client.Get(f.srv.URL + "/api/v1/auth/oidc/callback?code=provider-code&state=" + url.QueryEscape(state))
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("replayed callback = %d, want 400", resp.StatusCode)
	}
}

func TestAPISSOGroupGate(t *testing.T) {
	f := newAPIFixture(t)
	p := withIdP(t, f, "wharf-admins", "wharf-ops")

	run := func(groups ...string) (loc *url.URL) {
		client, state, nonce := startAppSignIn(t, f, strings.Repeat("v", 64), "hosts:read")
		p.set(nonce, groups...)
		resp, err := client.Get(f.srv.URL + "/api/v1/auth/oidc/callback?code=c&state=" + url.QueryEscape(state))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		loc, _ = url.Parse(resp.Header.Get("Location"))
		return loc
	}

	// Naming a group makes the sign-in an allowlist, for the app as for the web.
	if loc := run("somebody-else"); loc.Query().Get("error") != "sso_failed" || loc.Query().Get("code") != "" {
		t.Errorf("a user outside the groups got %s", loc)
	}
	if loc := run("wharf-admins"); loc.Query().Get("code") == "" {
		t.Errorf("an admin-group member was refused: %s", loc)
	} else if u, err := f.a.store.GetUserByUsername("sso-user"); err != nil || u.Role != "admin" {
		t.Errorf("account = %+v, %v; want admin", u, err)
	}
}

// The web sign-in, which now goes through the same oidcAuthenticate.
func TestWebSSOStillSignsIn(t *testing.T) {
	f := newAPIFixture(t)
	p := withIdP(t, f, "", "")
	p.set("web-nonce")

	req := httptest.NewRequest("GET", "/auth/oidc/callback?code=c&state=web-state", nil)
	req.AddCookie(&http.Cookie{Name: oidcStateCookieName, Value: "web-state.web-nonce"})
	rec := httptest.NewRecorder()
	f.a.oidcCallbackHandler(rec, req)

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Fatalf("web callback = %d -> %q (%s)", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
	var session string
	for _, c := range rec.Result().Cookies() {
		if c.Name == sessionCookieName {
			session = c.Value
		}
	}
	if user, ok, _ := f.a.store.GetSessionUsername(session); !ok || user != "sso-user" {
		t.Fatalf("session = %q for %q", session, user)
	}

	// A wrong nonce is still refused.
	p.set("another-nonce")
	rec = httptest.NewRecorder()
	f.a.oidcCallbackHandler(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a nonce mismatch = %d, want 400", rec.Code)
	}
}
