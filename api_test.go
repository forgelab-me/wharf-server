package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/keys"
	"github.com/forgelab-me/wharf-server/internal/store"
)

func TestLoadServeConfig(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	cfg, err := loadServeConfig(env(nil))
	if err != nil || !cfg.UI || !cfg.API || cfg.APIAddr != ":9444" {
		t.Fatalf("defaults = %+v, %v", cfg, err)
	}
	cfg, err = loadServeConfig(env(map[string]string{"WHARF_ENABLE_UI": "false", "WHARF_API_ADDR": " 127.0.0.1:9555 "}))
	if err != nil || cfg.UI || !cfg.API || cfg.APIAddr != "127.0.0.1:9555" {
		t.Fatalf("UI off = %+v, %v", cfg, err)
	}
	if _, err := loadServeConfig(env(map[string]string{"WHARF_ENABLE_API": "flase"})); err == nil {
		t.Fatal("a typo in a boolean was accepted")
	}
	if _, err := loadServeConfig(env(map[string]string{"WHARF_ENABLE_UI": "0", "WHARF_ENABLE_API": "0"})); err == nil {
		t.Fatal("both doors closed was accepted")
	}
}

// --- fixture -----------------------------------------------------------

const testPassword = "correct horse battery"

type apiFixture struct {
	a   *app
	srv *httptest.Server
	idp *fakeIdP // set by withIdP, for the SSO tests
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "wharf.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	kc, err := keys.Open(filepath.Join(t.TempDir(), "keys.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { kc.Close() })

	// A user who can sign in: CreateUser forces a password change, which
	// choosing a password clears.
	for _, u := range []struct{ name, role string }{{"alice", "operator"}, {"root", "admin"}, {"bob", "operator"}} {
		if err := st.CreateUser(u.name, "initial-password-1", u.role); err != nil {
			t.Fatal(err)
		}
		if err := st.SetUserPassword(u.name, testPassword); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.CreateUser("carol", "initial-password-1", "operator"); err != nil { // still has to change it
		t.Fatal(err)
	}

	a := &app{store: st, keys: kc, tunnels: newTunnelRegistry()}
	a.vuln = newVulnEngine(a, t.TempDir()) // as main() does; the stacks list reads scan results
	srv := httptest.NewServer(a.apiMux(false))
	t.Cleanup(srv.Close)
	// One limiter for the process (as in production): start each test clean.
	globalLoginLimiter.mu.Lock()
	globalLoginLimiter.byKey = map[string]*loginAttempts{}
	globalLoginLimiter.mu.Unlock()
	return &apiFixture{a: a, srv: srv}
}

// do sends a request and decodes a JSON answer into out (when not nil).
func (f *apiFixture) do(t *testing.T, method, path, token string, body any, out any) *http.Response {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, f.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if out != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: answer is not JSON: %q", method, path, raw)
		}
	}
	return resp
}

func errCode(t *testing.T, f *apiFixture, method, path, token string, body any) (int, string) {
	t.Helper()
	var e apiErrorBody
	resp := f.do(t, method, path, token, body, &e)
	return resp.StatusCode, e.Error.Code
}

func (f *apiFixture) login(t *testing.T, user, scope string) apiSession {
	t.Helper()
	var s apiSession
	resp := f.do(t, "POST", "/api/v1/auth/login", "", map[string]string{
		"username": user, "password": testPassword, "device_name": user + "'s phone", "scope": scope,
	}, &s)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("login %s = %d", user, resp.StatusCode)
	}
	return s
}

// --- sign-in -----------------------------------------------------------

func TestAPILoginAndMe(t *testing.T) {
	f := newAPIFixture(t)
	s := f.login(t, "alice", "")
	if !strings.HasPrefix(s.Token, "wdt_") || s.Device.Scope != "read" || s.User.Role != "operator" {
		t.Fatalf("session = %+v (scope must default to read)", s)
	}
	var me struct {
		User     apiUser   `json:"user"`
		Device   apiDevice `json:"device"`
		CanWrite bool      `json:"can_write"`
	}
	if resp := f.do(t, "GET", "/api/v1/me", s.Token, nil, &me); resp.StatusCode != 200 {
		t.Fatalf("me = %d", resp.StatusCode)
	}
	if me.User.Username != "alice" || me.CanWrite || me.Device.ID != s.Device.ID {
		t.Fatalf("me = %+v", me)
	}
	if resp := f.do(t, "GET", "/api/v1/me", s.Token, nil, nil); resp.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
}

func TestAPILoginRefusals(t *testing.T) {
	f := newAPIFixture(t)
	post := func(body map[string]string) (int, string) {
		return errCode(t, f, "POST", "/api/v1/auth/login", "", body)
	}
	if st, code := post(map[string]string{"username": "alice", "password": "wrong"}); st != 401 || code != "invalid_credentials" {
		t.Errorf("wrong password = %d %s", st, code)
	}
	if st, code := post(map[string]string{"username": "nobody", "password": "x"}); st != 401 || code != "invalid_credentials" {
		t.Errorf("unknown user = %d %s (must look like a wrong password)", st, code)
	}
	if st, code := post(map[string]string{"username": "alice", "password": testPassword, "scope": "root"}); st != 400 || code != "invalid_request" {
		t.Errorf("bad scope = %d %s", st, code)
	}
	if st, code := post(map[string]string{"username": "", "password": ""}); st != 400 || code != "invalid_request" {
		t.Errorf("empty = %d %s", st, code)
	}
	// Valid password, but the account must change it first: no token.
	if st, code := post(map[string]string{"username": "carol", "password": "initial-password-1"}); st != 403 || code != "password_change_required" {
		t.Errorf("must-change = %d %s", st, code)
	}
	if st, _ := errCode(t, f, "POST", "/api/v1/auth/login", "", nil); st != 400 {
		t.Errorf("no body = %d", st)
	}

	// Local sign-in turned off in favour of SSO.
	if err := f.a.keys.SetOIDCConfig("https://idp.example", "c", "s", "SSO", "", "", true); err != nil {
		t.Fatal(err)
	}
	if st, code := post(map[string]string{"username": "alice", "password": testPassword}); st != 403 || code != "local_auth_disabled" {
		t.Errorf("local auth disabled = %d %s", st, code)
	}
}

func TestAPILoginSharesTheWebLimiter(t *testing.T) {
	f := newAPIFixture(t)
	for i := 0; i < loginFreeAttempts; i++ {
		globalLoginLimiter.recordFailure("alice") // failures made on the web form
	}
	globalLoginLimiter.recordFailure("alice") // one more is a lockout
	var e apiErrorBody
	resp := f.do(t, "POST", "/api/v1/auth/login", "", map[string]string{"username": "alice", "password": testPassword}, &e)
	if resp.StatusCode != 429 || e.Error.Code != "rate_limited" || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("locked account = %d %+v retry-after=%q", resp.StatusCode, e, resp.Header.Get("Retry-After"))
	}
}

// --- authentication of requests -----------------------------------------

func TestAPIAuthRequired(t *testing.T) {
	f := newAPIFixture(t)
	for _, tok := range []string{"", "wdt_nope", "not-even-a-token"} {
		if st, code := errCode(t, f, "GET", "/api/v1/hosts", tok, nil); st != 401 || code != "unauthorized" {
			t.Errorf("token %q = %d %s", tok, st, code)
		}
	}
	// A UI session cookie is worth nothing on this door.
	session, _ := f.a.store.CreateSession("root")
	req, _ := http.NewRequest("GET", f.srv.URL+"/api/v1/hosts", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("a UI session cookie got %d on the API", resp.StatusCode)
	}
	// The public routes stay public, and unknown ones are JSON 404s.
	if st, code := errCode(t, f, "GET", "/api/v1/nothing", "", nil); st != 404 || code != "not_found" {
		t.Errorf("unknown route = %d %s", st, code)
	}
}

func TestAPITokenFollowsTheAccount(t *testing.T) {
	f := newAPIFixture(t)
	s := f.login(t, "alice", "write")
	if resp := f.do(t, "GET", "/api/v1/hosts", s.Token, nil, nil); resp.StatusCode != 200 {
		t.Fatalf("hosts = %d", resp.StatusCode)
	}

	// An admin resets the password: the phone is signed out, and stays out once
	// the owner has picked a new one.
	if err := f.a.store.AdminResetUserPassword("alice", "another-initial-pass"); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/hosts", s.Token, nil); st != 401 {
		t.Errorf("after a reset = %d", st)
	}
	if err := f.a.store.SetUserPassword("alice", testPassword); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/hosts", s.Token, nil); st != 401 {
		t.Errorf("after the owner's new password = %d", st)
	}

	// The owner changing it does the same.
	again := f.login(t, "alice", "write")
	if err := f.a.store.SetUserPassword("alice", testPassword); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/hosts", again.Token, nil); st != 401 {
		t.Errorf("after a change = %d", st)
	}

	// Deleting the account kills its tokens.
	b := f.login(t, "bob", "read")
	if err := f.a.store.DeleteUser("bob"); err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/hosts", b.Token, nil); st != 401 {
		t.Errorf("deleted account's token = %d", st)
	}
}

// --- logs ---------------------------------------------------------------

func TestAPILogTailHasNoAll(t *testing.T) {
	for asked, want := range map[string]string{"": "500", "100": "100", "2000": "2000", "all": "500", "7": "500"} {
		r := httptest.NewRequest("GET", "/api/v1/containers/x/logs?tail="+asked, nil)
		if got := apiLogTail(r); got != want {
			t.Errorf("tail=%q is taken as %q, want %q", asked, got, want)
		}
	}
}

// --- devices -----------------------------------------------------------

func TestAPIDevices(t *testing.T) {
	f := newAPIFixture(t)
	a1 := f.login(t, "alice", "read")
	a2 := f.login(t, "alice", "write")
	r1 := f.login(t, "root", "write") // revoking another's device is an act

	var list struct {
		Devices []apiDevice `json:"devices"`
	}
	f.do(t, "GET", "/api/v1/devices", a1.Token, nil, &list)
	if len(list.Devices) != 2 {
		t.Fatalf("alice sees %d devices, want her 2", len(list.Devices))
	}
	for _, d := range list.Devices {
		if d.Current != (d.ID == a1.Device.ID) {
			t.Errorf("device %s current=%v", d.ID, d.Current)
		}
	}
	if st, code := errCode(t, f, "GET", "/api/v1/devices?all=1", a1.Token, nil); st != 403 || code != "forbidden" {
		t.Errorf("an operator listing everyone's = %d %s", st, code)
	}
	f.do(t, "GET", "/api/v1/devices?all=1", r1.Token, nil, &list)
	if len(list.Devices) != 3 {
		t.Errorf("admin sees %d devices, want 3", len(list.Devices))
	}

	// An operator cannot touch somebody else's phone, and cannot tell it exists.
	if st, code := errCode(t, f, "DELETE", "/api/v1/devices/"+r1.Device.ID, a1.Token, nil); st != 404 || code != "not_found" {
		t.Errorf("revoking another's device = %d %s", st, code)
	}
	// An admin can (the lost phone).
	if resp := f.do(t, "DELETE", "/api/v1/devices/"+a2.Device.ID, r1.Token, nil, nil); resp.StatusCode != 204 {
		t.Fatalf("admin revoke = %d", resp.StatusCode)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", a2.Token, nil); st != 401 {
		t.Errorf("revoked device still signed in: %d", st)
	}
	// Signing out revokes the device the call came from.
	if resp := f.do(t, "POST", "/api/v1/auth/logout", a1.Token, nil, nil); resp.StatusCode != 204 {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", a1.Token, nil); st != 401 {
		t.Errorf("signed-out device still works: %d", st)
	}
}

// --- reads and actions ---------------------------------------------------

func seedContainer(t *testing.T, f *apiFixture) store.HostContainer {
	t.Helper()
	host, _, err := f.a.store.UpsertHostByFingerprint("nas", "sha256:cafe")
	if err != nil {
		t.Fatal(err)
	}
	c := store.HostContainer{HostID: host.ID, ContainerID: "abc123", Name: "web", Image: "nginx", State: "running", Status: "Up 2h"}
	if err := f.a.store.ReplaceHostContainers(host.ID, []store.HostContainer{c}); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAPIReads(t *testing.T) {
	f := newAPIFixture(t)
	c := seedContainer(t, f)
	s := f.login(t, "alice", "read")

	var hosts struct {
		Hosts []apiHost `json:"hosts"`
	}
	f.do(t, "GET", "/api/v1/hosts", s.Token, nil, &hosts)
	if len(hosts.Hosts) != 1 || hosts.Hosts[0].Online {
		t.Fatalf("hosts = %+v (no tunnel is open: offline)", hosts.Hosts)
	}

	var cs struct {
		Containers []apiContainer `json:"containers"`
	}
	f.do(t, "GET", "/api/v1/containers?state=running", s.Token, nil, &cs)
	if len(cs.Containers) != 1 || cs.Containers[0].ID != c.ContainerID {
		t.Fatalf("containers = %+v", cs.Containers)
	}
	f.do(t, "GET", "/api/v1/containers?state=exited", s.Token, nil, &cs)
	if len(cs.Containers) != 0 {
		t.Fatalf("filter ignored: %+v", cs.Containers)
	}
	if st, code := errCode(t, f, "GET", "/api/v1/containers/nope", s.Token, nil); st != 404 || code != "not_found" {
		t.Errorf("unknown container = %d %s", st, code)
	}
	if st, code := errCode(t, f, "GET", "/api/v1/containers/abc123/logs", s.Token, nil); st != 503 || code != "agent_offline" {
		t.Errorf("logs of an offline host = %d %s", st, code)
	}
	var ev struct {
		Events []apiEvent `json:"events"`
	}
	if resp := f.do(t, "GET", "/api/v1/events", s.Token, nil, &ev); resp.StatusCode != 200 || ev.Events == nil {
		t.Errorf("events = %d %+v (an empty journal is [] not null)", resp.StatusCode, ev.Events)
	}
	if st, code := errCode(t, f, "GET", "/api/v1/events?before=abc", s.Token, nil); st != 400 || code != "invalid_request" {
		t.Errorf("bad before = %d %s", st, code)
	}
	if resp := f.do(t, "GET", "/api/v1/stacks", s.Token, nil, nil); resp.StatusCode != 200 {
		t.Errorf("stacks = %d", resp.StatusCode)
	}
}

func TestAPIDeployments(t *testing.T) {
	f := newAPIFixture(t)
	host, _, err := f.a.store.UpsertHostByFingerprint("nas", "sha256:cafe")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.CreateStack(store.Stack{ID: "st1", Name: "web", Host: host.ID, SourceType: "git", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	s := f.login(t, "alice", "read")

	var none struct {
		Deployments []apiDeployment `json:"deployments"`
	}
	if resp := f.do(t, "GET", "/api/v1/deployments", s.Token, nil, &none); resp.StatusCode != 200 || none.Deployments == nil {
		t.Fatalf("no deployment yet = %d %+v (an empty feed is [] not null)", resp.StatusCode, none.Deployments)
	}

	for _, action := range []string{"up", "down"} {
		if _, err := f.a.store.EnqueueDeployment("st1", host.ID, "manual", action); err != nil {
			t.Fatal(err)
		}
	}
	var got struct {
		Deployments []apiDeployment `json:"deployments"`
	}
	f.do(t, "GET", "/api/v1/deployments", s.Token, nil, &got)
	if len(got.Deployments) != 2 || got.Deployments[0].Action != "down" || got.Deployments[1].Action != "up" {
		t.Fatalf("newest first expected, got %+v", got.Deployments)
	}
	d := got.Deployments[0]
	if d.Stack != "web" || d.Status != "queued" || d.Trigger != "manual" || d.StackID != "st1" || d.CreatedAt == "" {
		t.Errorf("deployment = %+v", d)
	}
	f.do(t, "GET", "/api/v1/deployments?limit=1", s.Token, nil, &got)
	if len(got.Deployments) != 1 {
		t.Errorf("limit ignored: %d", len(got.Deployments))
	}
	if st, code := errCode(t, f, "GET", "/api/v1/deployments?limit=0", s.Token, nil); st != 400 || code != "invalid_request" {
		t.Errorf("bad limit = %d %s", st, code)
	}
	if st, code := errCode(t, f, "GET", "/api/v1/deployments", "", nil); st != 401 || code != "unauthorized" {
		t.Errorf("no token = %d %s", st, code)
	}
}

func TestAPIActionsNeedAWriteDevice(t *testing.T) {
	f := newAPIFixture(t)
	seedContainer(t, f)
	ro := f.login(t, "alice", "read")
	rw := f.login(t, "alice", "write")

	if st, code := errCode(t, f, "POST", "/api/v1/containers/abc123/restart", ro.Token, nil); st != 403 || code != "read_only_device" {
		t.Errorf("read-only restart = %d %s", st, code)
	}
	if st, code := errCode(t, f, "POST", "/api/v1/containers/nope/restart", rw.Token, nil); st != 404 || code != "not_found" {
		t.Errorf("unknown container = %d %s", st, code)
	}
	// A known container whose agent has no tunnel open: nothing is attempted.
	if st, code := errCode(t, f, "POST", "/api/v1/containers/abc123/stop", rw.Token, nil); st != 503 || code != "agent_offline" {
		t.Errorf("offline agent = %d %s", st, code)
	}
	// Not an action the API offers.
	if resp := f.do(t, "POST", "/api/v1/containers/abc123/remove", rw.Token, nil, nil); resp.StatusCode != 404 {
		t.Errorf("remove = %d, the API has no such action", resp.StatusCode)
	}
}

// --- SSO: the parts that need no identity provider -----------------------

func TestAppRedirectIsAFixedScheme(t *testing.T) {
	for raw, want := range map[string]bool{
		"": true, "wharf://auth": true, "wharf://auth/done?x=1": true,
		"https://evil.example/": false, "http://wharf://": false, "javascript:alert(1)": false,
		"wharf://user@host/": false, "wharf://auth#frag": false, "other://auth": false, "//evil.example": false,
	} {
		if _, ok := appRedirect(raw); ok != want {
			t.Errorf("appRedirect(%q) = %v, want %v", raw, ok, want)
		}
	}
}

func TestAPIOIDCStartRefusals(t *testing.T) {
	f := newAPIFixture(t)
	challenge := pkceChallenge(strings.Repeat("v", 50))
	get := func(q url.Values) int {
		resp := f.do(t, "GET", "/api/v1/auth/oidc/start?"+q.Encode(), "", nil, nil)
		return resp.StatusCode
	}
	good := url.Values{"code_challenge": {challenge}, "code_challenge_method": {"S256"}}
	if got := get(good); got != 404 {
		t.Errorf("SSO not configured = %d, want 404", got)
	}
	if err := f.a.keys.SetOIDCConfig("http://127.0.0.1:1", "c", "s", "SSO", "", "", false); err != nil {
		t.Fatal(err)
	}
	for name, q := range map[string]url.Values{
		"no challenge":    {"code_challenge_method": {"S256"}},
		"plain method":    {"code_challenge": {challenge}, "code_challenge_method": {"plain"}},
		"short challenge": {"code_challenge": {"abc"}, "code_challenge_method": {"S256"}},
		"bad scope":       {"code_challenge": {challenge}, "code_challenge_method": {"S256"}, "scope": {"root"}},
		"foreign redirect": {"code_challenge": {challenge}, "code_challenge_method": {"S256"},
			"redirect_uri": {"https://evil.example/cb"}},
	} {
		if got := get(q); got != 400 {
			t.Errorf("%s = %d, want 400", name, got)
		}
	}
}

func TestAPIOIDCCallbackRefusesWhatItDidNotStart(t *testing.T) {
	f := newAPIFixture(t)
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	attempt := func(mut func(*appOIDCAttempt)) string {
		at := appOIDCAttempt{
			State: "state-1", Nonce: "n", Challenge: pkceChallenge(strings.Repeat("v", 50)), DeviceName: "phone",
			Scope: "read", Redirect: "wharf://auth", Expires: timeIn(5).Unix(),
		}
		if mut != nil {
			mut(&at)
		}
		return at.seal()
	}
	callback := func(cookie, query string) *http.Response {
		req, _ := http.NewRequest("GET", f.srv.URL+"/api/v1/auth/oidc/callback?"+query, nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: appOIDCCookieName, Value: cookie})
		}
		resp, err := noFollow.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}

	// Each of these comes back with something Wharf did not put there, or
	// with nothing: a page, never a redirect to anywhere.
	good := attempt(nil)
	payload, sig, _ := strings.Cut(good, ".")
	forged := appOIDCAttempt{State: "state-1", Nonce: "n", Scope: "write", Redirect: "wharf://auth", Expires: timeIn(5).Unix()}
	forgedPayload, _, _ := strings.Cut(forged.seal(), ".")
	for name, tc := range map[string]struct{ cookie, query string }{
		"no cookie":               {"", "state=state-1&error=access_denied"},
		"garbage cookie":          {"not-a-cookie", "state=state-1&error=access_denied"},
		"another state":           {good, "state=state-2&error=access_denied"},
		"no state":                {good, "error=access_denied"},
		"expired":                 {attempt(func(a *appOIDCAttempt) { a.Expires = timeIn(-1).Unix() }), "state=state-1&error=access_denied"},
		"altered signature":       {payload + "." + strings.ToUpper(sig), "state=state-1&error=access_denied"},
		"payload swapped (scope)": {forgedPayload + "." + sig, "state=state-1&error=access_denied"},
		"foreign redirect":        {attempt(func(a *appOIDCAttempt) { a.Redirect = "https://evil.example/" }), "state=state-1&error=access_denied"},
	} {
		if resp := callback(tc.cookie, tc.query); resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s = %d (Location %q), want 400", name, resp.StatusCode, resp.Header.Get("Location"))
		}
	}

	// The provider refusing sends the sheet back to the app with the reason.
	resp := callback(good, "state=state-1&error=access_denied")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	if resp.StatusCode != 302 || loc.Scheme != "wharf" || loc.Query().Get("error") != "access_denied" {
		t.Errorf("provider refusal = %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// Starting a sign-in keeps nothing on the server: it can be started as often
// as anyone likes without anything to fill.
func TestAPIOIDCStartKeepsNoServerState(t *testing.T) {
	f := newAPIFixture(t)
	p := withIdP(t, f, "", "")
	_ = p
	for i := 0; i < 600; i++ {
		client, _, _ := startAppSignIn(t, f, strings.Repeat("v", 64), "read")
		_ = client
	}
	// The 601st still works: there is no table that could have been full.
	if _, state, nonce := startAppSignIn(t, f, strings.Repeat("v", 64), "read"); state == "" || nonce == "" {
		t.Fatal("a sign-in was refused after many were started")
	}
}

func TestAPITokenExchange(t *testing.T) {
	f := newAPIFixture(t)
	verifier := strings.Repeat("a", 64)
	code, _ := globalAppCodes.create(appAuthCode{username: "alice", deviceName: "alice's phone", scope: "write", challenge: pkceChallenge(verifier)})
	// Whoever caught the redirect has the code but not the verifier.
	if st, c := errCode(t, f, "POST", "/api/v1/auth/token", "", map[string]string{"code": code, "code_verifier": strings.Repeat("b", 64)}); st != 400 || c != "invalid_grant" {
		t.Errorf("wrong verifier = %d %s", st, c)
	}
	// ... and that attempt spent the code: the real app is told to start over.
	if st, c := errCode(t, f, "POST", "/api/v1/auth/token", "", map[string]string{"code": code, "code_verifier": verifier}); st != 400 || c != "invalid_grant" {
		t.Errorf("code after a wrong verifier = %d %s", st, c)
	}

	code, _ = globalAppCodes.create(appAuthCode{username: "alice", deviceName: "alice's phone", scope: "write", challenge: pkceChallenge(verifier)})
	var s apiSession
	if resp := f.do(t, "POST", "/api/v1/auth/token", "", map[string]string{"code": code, "code_verifier": verifier}, &s); resp.StatusCode != 201 {
		t.Fatalf("exchange = %d", resp.StatusCode)
	}
	if s.User.Username != "alice" || s.Device.Scope != "write" || s.Device.Name != "alice's phone" {
		t.Fatalf("session = %+v", s)
	}
	if st, _ := errCode(t, f, "POST", "/api/v1/auth/token", "", map[string]string{"code": code, "code_verifier": verifier}); st != 400 {
		t.Errorf("a code used twice = %d", st)
	}
	if st, c := errCode(t, f, "POST", "/api/v1/auth/token", "", map[string]string{"code": code, "code_verifier": "short"}); st != 400 || c != "invalid_request" {
		t.Errorf("short verifier = %d %s", st, c)
	}
}

func TestAPIInfo(t *testing.T) {
	f := newAPIFixture(t)
	var info struct {
		APIVersion int  `json:"api_version"`
		LocalAuth  bool `json:"local_auth"`
		SSO        struct {
			Enabled     bool   `json:"enabled"`
			DisplayName string `json:"display_name"`
		} `json:"sso"`
	}
	f.do(t, "GET", "/api/v1/info", "", nil, &info)
	if info.APIVersion != 1 || !info.LocalAuth || info.SSO.Enabled {
		t.Fatalf("info = %+v", info)
	}
	_ = f.a.keys.SetOIDCConfig("https://idp.example", "c", "s", "Authelia", "", "", true)
	f.do(t, "GET", "/api/v1/info", "", nil, &info)
	if info.LocalAuth || !info.SSO.Enabled || info.SSO.DisplayName != "Authelia" {
		t.Fatalf("info with SSO = %+v", info)
	}
}

func TestAPIDoesNotServeWebhooksUnlessTheUIIsOff(t *testing.T) {
	f := newAPIFixture(t)
	resp, err := http.Post(f.srv.URL+"/hooks/x", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("/hooks on the API with the UI on = %d, want 404", resp.StatusCode)
	}
}

func timeIn(minutes int) time.Time { return time.Now().Add(time.Duration(minutes) * time.Minute) }

func TestAppAuthCodeSingleUseExpiryAndPKCE(t *testing.T) {
	p := &appAuthCodes{m: map[string]appAuthCode{}}
	verifier := strings.Repeat("v", 50)
	mk := func() string {
		code, ok := p.create(appAuthCode{username: "alice", deviceName: "phone", scope: "write", challenge: pkceChallenge(verifier)})
		if !ok {
			t.Fatal("create refused")
		}
		return code
	}

	code := mk()
	if got, ok := p.consume(code, verifier); !ok || got.username != "alice" || got.scope != "write" {
		t.Fatalf("consume = %+v, %v", got, ok)
	}
	if _, ok := p.consume(code, verifier); ok {
		t.Fatal("a code was usable twice")
	}

	// A wrong verifier fails AND burns the code.
	code = mk()
	if _, ok := p.consume(code, "not-the-verifier"); ok {
		t.Fatal("a wrong verifier was accepted")
	}
	if _, ok := p.consume(code, verifier); ok {
		t.Fatal("a code survived a wrong verifier")
	}

	// Expired.
	code = mk()
	p.mu.Lock()
	for k, v := range p.m {
		v.expires = time.Now().Add(-time.Second)
		p.m[k] = v
	}
	p.mu.Unlock()
	if _, ok := p.consume(code, verifier); ok {
		t.Fatal("an expired code was accepted")
	}

	// Only the hash is kept, and the table is bounded.
	code = mk()
	if _, ok := p.m[code]; ok {
		t.Fatal("the clear code is the map key")
	}
	for i := 0; i < appMaxCodes+5; i++ {
		p.create(appAuthCode{challenge: "x"})
	}
	if len(p.m) > appMaxCodes {
		t.Fatalf("%d codes kept, cap is %d", len(p.m), appMaxCodes)
	}
}

func TestPKCEChallengeKnownVector(t *testing.T) {
	// RFC 7636, appendix B.
	got := pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	if want := "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"; got != want {
		t.Fatalf("pkceChallenge = %q, want %q", got, want)
	}
}
