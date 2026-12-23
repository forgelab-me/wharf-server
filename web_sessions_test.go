package main

// The "Sessions & devices" page (cf. web_sessions.go).

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestSessionsPage(t *testing.T) {
	f := newAPIFixture(t)
	mux := http.NewServeMux()
	f.a.sessionRoutes(mux)
	web := f.a.requireAuth(mux)

	signIn := func(user string) string {
		t.Helper()
		token, err := f.a.store.CreateSession(user)
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	call := func(session, method, path, csrf string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
		if method == "POST" {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
		rec := httptest.NewRecorder()
		web.ServeHTTP(rec, req)
		return rec
	}
	post := func(session, path string) int { return call(session, "POST", path, csrfTokenFor(session)).Code }
	phones := func(user string) int {
		t.Helper()
		list, err := f.a.store.ListDevices(user)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}
	signedIn := func(session string) bool {
		t.Helper()
		_, ok, err := f.a.store.GetSessionUsername(session)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// browser is the page's name for a session.
	browser := func(session, user string) string {
		t.Helper()
		list, err := f.a.store.ListSessions(user, session)
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range list {
			if s.Current {
				return s.ID
			}
		}
		t.Fatalf("no session of %s is current", user)
		return ""
	}

	first := f.login(t, "alice", "read")
	f.login(t, "alice", "write")
	rootPhone := f.login(t, "root", "read")
	here, there, admin := signIn("alice"), signIn("alice"), signIn("root")

	page := call(here, "GET", "/sessions", "")
	body := page.Body.String()
	if page.Code != 200 || !strings.Contains(body, "This browser") || !strings.Contains(body, "/sessions/phones/"+first.Device.ID+"/disconnect") {
		t.Fatalf("page = %d %s", page.Code, body)
	}
	if strings.Contains(body, rootPhone.Device.ID) {
		t.Error("an operator sees another account's phone")
	}
	for _, token := range []string{here, there, admin, first.Token} {
		if strings.Contains(body, token) {
			t.Error("the page shows a credential")
		}
	}
	if strings.Contains(call(here, "GET", "/sessions?all=1", "").Body.String(), rootPhone.Device.ID) {
		t.Error("?all=1 showed an operator everyone's")
	}
	if !strings.Contains(call(admin, "GET", "/sessions?all=1", "").Body.String(), first.Device.ID) {
		t.Error("an admin does not see every phone")
	}

	// Without the form's token, nothing happens.
	call(here, "POST", "/sessions/phones/disconnect-all", "forged")
	if phones("alice") != 2 {
		t.Fatal("a forged form disconnected the phones")
	}

	// Somebody else's is out of reach.
	if code := post(here, "/sessions/phones/"+rootPhone.Device.ID+"/disconnect"); code != 404 || phones("root") != 1 {
		t.Errorf("disconnecting another's phone = %d", code)
	}
	if code := post(here, "/sessions/browsers/"+browser(admin, "root")+"/disconnect"); code != 404 || !signedIn(admin) {
		t.Errorf("signing another's browser out = %d", code)
	}

	// One, then all.
	if code := post(here, "/sessions/phones/"+first.Device.ID+"/disconnect"); code != 303 || phones("alice") != 1 {
		t.Errorf("disconnecting one phone = %d, %d left", code, phones("alice"))
	}
	if code := post(here, "/sessions/phones/disconnect-all"); code != 303 || phones("alice") != 0 || phones("root") != 1 {
		t.Errorf("disconnecting all = %d, alice %d, root %d", code, phones("alice"), phones("root"))
	}
	if code := post(here, "/sessions/browsers/disconnect-others"); code != 303 || signedIn(there) || !signedIn(here) || !signedIn(admin) {
		t.Errorf("signing the other browsers out = %d", code)
	}
	// An admin can reach anyone's.
	if code := post(admin, "/sessions/browsers/"+browser(here, "alice")+"/disconnect"); code != 303 || signedIn(here) {
		t.Errorf("an admin signing a browser out = %d", code)
	}
}
