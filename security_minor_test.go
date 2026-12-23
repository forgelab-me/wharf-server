package main

// The minor findings of the API's security review.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func TestAPIHostStatsShareOneMeasure(t *testing.T) {
	f := newAPIFixture(t)
	c := seedContainer(t, f)
	s := f.login(t, "alice", "read")
	measures := make(chan string, 16)
	connectFakeAgent(t, f.a, c.HostID, func(action string) (bool, string) {
		measures <- action
		return true, fakeStatsLine + "\n---df---\n\n---info---\n" + `{"MemTotal":8589934592,"NCPU":4}`
	})

	for range 3 {
		if resp := f.do(t, "GET", "/api/v1/hosts/"+c.HostID+"/stats", s.Token, nil, nil); resp.StatusCode != 200 {
			t.Fatalf("host stats = %d", resp.StatusCode)
		}
	}
	if len(measures) != 1 {
		t.Errorf("the host was measured %d times for three requests in a row", len(measures))
	}
}

func TestFailedSignInsAreAudited(t *testing.T) {
	f := newAPIFixture(t)
	for _, name := range []string{"alice", "no-such-account"} {
		errCode(t, f, "POST", "/api/v1/auth/login", "", map[string]string{"username": name, "password": "wrong-password"})
		req := httptest.NewRequest("POST", "/login", strings.NewReader("username="+name+"&password=wrong-password"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		f.a.loginHandler(httptest.NewRecorder(), req)
	}

	entries, err := f.a.store.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	var failed []store.AuditEntry
	for _, e := range entries {
		if e.Action == "auth.login_failed" {
			failed = append(failed, e)
		}
	}
	// One from the app, one from the web page; a name that is no account is not kept.
	if len(failed) != 2 {
		t.Fatalf("%d failed sign-ins recorded, want 2: %+v", len(failed), failed)
	}
	for _, e := range failed {
		if e.Target != "alice" || e.Username != "anonymous" || strings.Contains(e.Detail, "wrong-password") {
			t.Errorf("entry = %+v", e)
		}
	}
}

func TestSSOStartKeepsProviderErrorsToItself(t *testing.T) {
	f := newAPIFixture(t)
	if err := f.a.keys.SetOIDCConfig("http://127.0.0.1:1/private-realm", "client-id", "client-secret", "Down", "", "", false); err != nil {
		t.Fatal(err)
	}
	check := func(door string, status int, body string) {
		t.Helper()
		if status != http.StatusBadGateway || strings.Contains(body, "127.0.0.1") || strings.Contains(body, "private-realm") {
			t.Errorf("%s = %d %q", door, status, body)
		}
	}

	resp, err := http.Get(f.srv.URL + "/api/v1/auth/oidc/start?code_challenge_method=S256&code_challenge=" + strings.Repeat("a", 43))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	check("the app's start page", resp.StatusCode, string(body))

	rec := httptest.NewRecorder()
	f.a.oidcLoginHandler(rec, httptest.NewRequest("GET", "/auth/oidc/login", nil))
	check("the web start page", rec.Code, rec.Body.String())
}
