package main

// webFixture drives the pages as a browser does: signed in, with the CSRF
// token, behind requireAuth, through the same patterns as main(). Tests of
// what a page does go through it rather than calling a handler, so that
// moving a handler changes only the route table below.

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
	"github.com/robfig/cron/v3"
)

type webFixture struct {
	*apiFixture
	web http.Handler
	// An admin's and an operator's session.
	root, alice string
}

func newWebFixture(t *testing.T) *webFixture {
	t.Helper()
	f := &webFixture{apiFixture: newAPIFixture(t)}
	a := f.a
	a.cron, a.polls = cron.New(), newPollRegistry() // never started: entries only

	mux := http.NewServeMux()
	mux.HandleFunc("GET /hosts", a.hostsHandler)
	mux.HandleFunc("GET /hosts/{id}", a.hostViewHandler)
	mux.HandleFunc("POST /hosts/enrollment-token", requireAdmin(a.createEnrollmentTokenHandler))
	mux.HandleFunc("POST /hosts/{id}/approve", a.approveHostHandler)
	mux.HandleFunc("POST /hosts/{id}/reject", a.rejectHostHandler)
	mux.HandleFunc("POST /hosts/{id}/address", a.setHostAddressHandler)
	mux.HandleFunc("POST /hosts/{id}/name", a.setHostNameHandler)

	mux.HandleFunc("GET /git-connections", a.gitConnectionsHandler)
	mux.HandleFunc("GET /git-connections/new", requireAdmin(a.newGitConnectionFormHandler))
	mux.HandleFunc("POST /git-connections", requireAdmin(a.createGitConnectionHandler))
	mux.HandleFunc("GET /git-connections/{id}", a.gitConnectionViewHandler)
	mux.HandleFunc("POST /git-connections/{id}/regenerate-key", requireAdmin(a.regenerateGitConnectionKeyHandler))
	mux.HandleFunc("POST /git-connections/{id}/rename", requireAdmin(a.renameGitConnectionHandler))
	mux.HandleFunc("POST /git-connections/{id}/credential", requireAdmin(a.updateGitConnectionCredentialHandler))
	mux.HandleFunc("POST /git-connections/{id}/delete", requireAdmin(a.deleteGitConnectionHandler))

	mux.HandleFunc("GET /stacks/new", a.newStackFormHandler)
	mux.HandleFunc("POST /stacks", a.createStackHandler)
	mux.HandleFunc("GET /stacks/{id}", a.stackViewHandler)
	mux.HandleFunc("POST /hooks/{id}", a.hooksHandler)
	mux.HandleFunc("POST /stacks/{id}/deploy", a.deployStackHandler)
	mux.HandleFunc("POST /stacks/{id}/undeploy", a.undeployStackHandler)
	mux.HandleFunc("POST /stacks/{id}/delete", a.deleteStackHandler)
	mux.HandleFunc("GET /stacks/{id}/edit", a.editStackFormHandler)
	mux.HandleFunc("POST /stacks/{id}/edit", a.updateStackHandler)
	mux.HandleFunc("POST /stacks/{id}/revisions/{revisionID}/restore", a.restoreStackRevisionHandler)
	mux.HandleFunc("POST /stacks/{id}/secrets", a.updateStackSecretHandler)
	mux.HandleFunc("POST /stacks/{id}/rename", a.renameStackHandler)
	mux.HandleFunc("POST /stacks/{id}/trigger", a.setStackTriggerHandler)
	mux.HandleFunc("POST /stacks/{id}/poll-schedule", a.setPollScheduleHandler)
	mux.HandleFunc("POST /stacks/{id}/poll-now", a.forcePollHandler)
	mux.HandleFunc("GET /stacks/{id}/deployment-status", a.deploymentStatusHandler)
	f.web = a.requireAuth(mux)

	for user, session := range map[string]*string{"root": &f.root, "alice": &f.alice} {
		s, err := a.store.CreateSession(user)
		if err != nil {
			t.Fatal(err)
		}
		*session = s
	}
	return f
}

func (f *webFixture) send(session string, req *http.Request) *httptest.ResponseRecorder {
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session})
	}
	rec := httptest.NewRecorder()
	f.web.ServeHTTP(rec, req)
	return rec
}

func (f *webFixture) get(session, path string) *httptest.ResponseRecorder {
	return f.send(session, httptest.NewRequest("GET", path, nil))
}

func (f *webFixture) post(session, path string, form url.Values) *httptest.ResponseRecorder {
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf_token", csrfTokenFor(session))
	req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return f.send(session, req)
}

// done checks that a form was accepted: a redirect carrying no error.
func (f *webFixture) done(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusSeeOther || redirectParam(t, rec.Header().Get("Location"), "error") != "" {
		t.Fatalf("not accepted: %d %s %s", rec.Code, rec.Header().Get("Location"), rec.Body.String())
	}
}

// refused checks that a form came back with an error banner saying want.
func (f *webFixture) refused(t *testing.T, rec *httptest.ResponseRecorder, want string) {
	t.Helper()
	msg := ""
	if rec.Code == http.StatusSeeOther {
		msg = redirectParam(t, rec.Header().Get("Location"), "error")
	}
	if !strings.Contains(msg, want) {
		t.Fatalf("want a refusal about %q, got %d %q %s", want, rec.Code, msg, rec.Body.String())
	}
}

// audited returns "who action target detail" of the newest audit entry.
func (f *webFixture) audited(t *testing.T) string {
	t.Helper()
	entries, err := f.a.store.ListAudit(1)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) == 0 {
		return ""
	}
	e := entries[0]
	return strings.TrimSpace(e.Username + " " + e.Action + " " + e.Target + " " + e.Detail)
}

// stack stores a stack with its age key, as creating one would.
func (f *webFixture) stack(t *testing.T, st store.Stack) store.Stack {
	t.Helper()
	if st.Name == "" {
		st.Name = st.ID
	}
	if st.Trigger == "" {
		st.Trigger = "manual"
	}
	pub, err := f.a.keys.GenerateKeypair(st.ID)
	if err != nil {
		t.Fatal(err)
	}
	st.PublicKey = pub
	if err := f.a.store.CreateStack(st); err != nil {
		t.Fatal(err)
	}
	return st
}

func (f *webFixture) stored(t *testing.T, id string) store.Stack {
	t.Helper()
	st, err := f.a.store.GetStack(id)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// lastDeployment returns "action trigger status" of a stack, "" when none.
func (f *webFixture) lastDeployment(t *testing.T, id string) string {
	t.Helper()
	dep, ok, err := f.a.store.LatestDeploymentForStack(id)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		return ""
	}
	return dep.Action + " " + dep.Trigger + " " + dep.Status
}
