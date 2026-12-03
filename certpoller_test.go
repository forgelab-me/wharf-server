package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// The scheduled check of certificate policies. What these tests hold on to: it
// finds a renewal and acts on it according to the row's policy, it only ever
// asks the Certificate Manager which certificate is newest (never for a bundle,
// an export or a key), it does so through each stack's own connection and
// allowed paths, and what several stacks ask in common is asked once.

const (
	certApp  = "11111111-2222-3333-4444-555555555555"
	certApp2 = "99999999-2222-3333-4444-555555555555"
	certName = "api.example.com"
)

var (
	certNow   = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	certJun27 = time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	certJun28 = time.Date(2028, 6, 1, 0, 0, 0, 0, time.UTC)
	certJun29 = time.Date(2029, 6, 1, 0, 0, 0, 0, time.UTC)
)

type certRec struct {
	ID            string `json:"id"`
	CommonName    string `json:"commonName"`
	Status        string `json:"status"`
	HasPrivateKey bool   `json:"hasPrivateKey"`
	NotAfter      string `json:"notAfter"`
}

func activeCert(id, name string, notAfter time.Time) certRec {
	return certRec{ID: id, CommonName: name, Status: "active", HasPrivateKey: true, NotAfter: notAfter.Format(time.RFC3339)}
}

type certSearch struct{ Application, CommonName string }

// fakeCertAPI answers the login and the search of Infisical's Certificate
// Manager, and records every other request, which for a check is a failure:
// the bundle and the PKCS#12 export hold the private key.
type fakeCertAPI struct {
	srv *httptest.Server

	mu       sync.Mutex
	certs    map[string][]certRec // by application id
	deny     map[string]bool      // applications whose search is refused
	searches []certSearch
	reads    []string
}

func newFakeCertAPI(t *testing.T) *fakeCertAPI {
	t.Helper()
	f := &fakeCertAPI{certs: map[string][]certRec{}, deny: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/universal-auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"accessToken":"tok","expiresIn":3600}`))
	})
	mux.HandleFunc("POST /api/v1/cert-manager/certificates/search", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			ApplicationIDs []string `json:"applicationIds"`
			CommonName     string   `json:"commonName"`
		}
		json.NewDecoder(r.Body).Decode(&q)
		application := ""
		if len(q.ApplicationIDs) == 1 {
			application = q.ApplicationIDs[0]
		}
		f.mu.Lock()
		f.searches = append(f.searches, certSearch{application, q.CommonName})
		denied := f.deny[application]
		var found []certRec
		for _, c := range f.certs[application] {
			// Infisical's search may return near matches: the caller keeps the exact ones
			if c.Status == "active" && strings.Contains(strings.ToLower(c.CommonName), strings.ToLower(q.CommonName)) {
				found = append(found, c)
			}
		}
		f.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if denied {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"statusCode":403,"message":"You are not allowed to read on certificates","error":"PermissionDenied"}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"certificates": found})
	})
	// what a deploy reads: certificate, chain and private key
	mux.HandleFunc("GET /api/v1/cert-manager/certificates/{id}/bundle", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.reads = append(f.reads, "bundle of "+r.PathValue("id"))
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]string{
			"certificate": "CERT-" + r.PathValue("id"), "certificateChain": "CHAIN", "privateKey": "PRIVATE-KEY-" + r.PathValue("id"),
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.reads = append(f.reads, r.Method+" "+r.URL.Path)
		f.mu.Unlock()
		w.WriteHeader(http.StatusNotFound)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCertAPI) set(application string, certs ...certRec) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.certs[application] = certs
}

func (f *fakeCertAPI) searchLog() []certSearch {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]certSearch(nil), f.searches...)
}

func (f *fakeCertAPI) readLog() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.reads...)
}

// msgSink is the notification target: it keeps what it is sent.
type msgSink struct {
	mu   sync.Mutex
	msgs []string
}

func newMsgSink(t *testing.T) (*msgSink, string) {
	t.Helper()
	s := &msgSink{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]string
		json.NewDecoder(r.Body).Decode(&m)
		s.mu.Lock()
		s.msgs = append(s.msgs, m["text"])
		s.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	return s, srv.URL
}

func (s *msgSink) all() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.msgs...)
}

// wait returns the messages once there are n of them: a notification is sent in
// the background.
func (s *msgSink) wait(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got := s.all(); len(got) >= n {
			return got
		}
	}
	t.Fatalf("notifications = %q, want %d of them", s.all(), n)
	return nil
}

// quiet fails if anything beyond the first n messages shows up.
func (s *msgSink) quiet(t *testing.T, n int) {
	t.Helper()
	time.Sleep(200 * time.Millisecond)
	if got := s.all(); len(got) != n {
		t.Fatalf("notifications = %q, want exactly %d", got, n)
	}
}

type certFixture struct {
	a    *app
	api  *fakeCertAPI
	sink *msgSink
}

// newCertFixture is a controller with one Certificate Manager connection, "cm1",
// a notification target, and no stack yet. Every test using it also proves that
// nothing but a search reached the Certificate Manager.
func newCertFixture(t *testing.T) *certFixture {
	t.Helper()
	a := newVulnFixture(t).a
	a.tunnels = newTunnelRegistry()
	a.notifyState = newNotifyState()
	a.resolver = secrets.NewResolver(secrets.SOPSProvider(), secrets.InfisicalCertProvider())
	api := newFakeCertAPI(t)
	sink, sinkURL := newMsgSink(t)
	if err := a.keys.SetNotificationTarget("generic", sinkURL); err != nil {
		t.Fatal(err)
	}
	f := &certFixture{a: a, api: api, sink: sink}
	addCertConnection(t, a, api, "cm1", "client-1")
	t.Cleanup(func() {
		if reads := api.readLog(); len(reads) > 0 {
			t.Errorf("a check asked the Certificate Manager for more than a search: %q", reads)
		}
	})
	return f
}

func addCertConnection(t *testing.T, a *app, api *fakeCertAPI, id, clientID string) {
	t.Helper()
	if err := a.store.CreateSecretConnection(store.SecretConnection{ID: id, Name: id, Type: "infisicalcert", Config: map[string]string{"site_url": api.srv.URL}}); err != nil {
		t.Fatal(err)
	}
	if err := a.keys.SetSecretCredentials(id, map[string]string{"client_id": clientID, "client_secret": "secret"}); err != nil {
		t.Fatal(err)
	}
}

// addGitStack creates a Git stack on host "h1" bound to a connection, allowed to
// read the given paths.
func addGitStack(t *testing.T, a *app, id, connectionID string, prefixes ...string) {
	t.Helper()
	if err := a.store.CreateStack(store.Stack{ID: id, Name: id, SourceType: "git", Branch: "main", Trigger: "manual", Host: "h1"}); err != nil {
		t.Fatal(err)
	}
	if connectionID == "" {
		return
	}
	if err := a.store.SetSecretBinding(store.SecretBinding{StackID: id, Type: "infisicalcert", ConnectionID: connectionID, Prefixes: prefixes}); err != nil {
		t.Fatal(err)
	}
}

// trackCert gives a stack a certificate row, as a successful deployment would
// have, with a policy.
func trackCert(t *testing.T, a *app, stackID, application, commonName, policy, appliedID string, appliedNotAfter time.Time) {
	t.Helper()
	st := a.store
	if err := st.UpsertCertPolicy(stackID, application, commonName, application+"/"+commonName); err != nil {
		t.Fatal(err)
	}
	if err := st.SetAppliedCert(stackID, application, commonName, appliedID, appliedNotAfter); err != nil {
		t.Fatal(err)
	}
	if err := st.SetCertPolicy(stackID, application, commonName, policy); err != nil {
		t.Fatal(err)
	}
}

func certRow(t *testing.T, a *app, stackID string) store.CertPolicy {
	t.Helper()
	rows, err := a.store.ListCertPoliciesForStack(stackID)
	if err != nil || len(rows) != 1 {
		t.Fatalf("rows of %s = %+v, %v", stackID, rows, err)
	}
	return rows[0]
}

func deploymentTrigger(t *testing.T, a *app, stackID string) (store.Deployment, bool) {
	t.Helper()
	dep, ok, err := a.store.LatestDeploymentForStack(stackID)
	if err != nil {
		t.Fatal(err)
	}
	return dep, ok
}

func TestACheckFindsARenewalAndAnAutoPolicyRedeploys(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)

	checkCerts(f.a, certNow)

	row := certRow(t, f.a, "web")
	if row.AvailableID != "c2" || !row.AvailableNotAfter.Equal(certJun28) || row.CheckedAt == "" || row.LastError != "" || !row.NewerAvailable() {
		t.Fatalf("what the check found: %+v", row)
	}
	if row.AppliedID != "c1" {
		t.Errorf("a check never changes what the stack runs: %+v", row)
	}
	dep, ok := deploymentTrigger(t, f.a, "web")
	if !ok || dep.Trigger != "cert-update" || dep.Action != "up" || dep.Status != "queued" || dep.HostID != "h1" {
		t.Fatalf("deployment = %+v (%v), want a queued cert-update", dep, ok)
	}
	entries, _ := f.a.store.ListAudit(10)
	if len(entries) != 1 {
		t.Fatalf("one update, one entry: %+v", entries)
	}
	if e := entries[0]; e.Username != "auto-update" || e.Action != "stack.cert_update_auto" || e.Target != "web" || e.Detail != "api.example.com: c1 → c2" {
		t.Errorf("entry = %+v: names and certificate ids, nothing else", e)
	}
	if searches := f.api.searchLog(); len(searches) != 1 || searches[0] != (certSearch{certApp, certName}) {
		t.Errorf("searches = %+v", searches)
	}

	// the deployment is still waiting: the next check does not queue another, or log one
	checkCerts(f.a, certNow)
	if again, _ := deploymentTrigger(t, f.a, "web"); again.ID != dep.ID {
		t.Errorf("a second deployment was queued: %+v", again)
	}
	if entries, _ := f.a.store.ListAudit(10); len(entries) != 1 {
		t.Errorf("a skipped update must not be audited: %+v", entries)
	}
	f.sink.quiet(t, 0) // an auto policy deploys, it does not ask
}

func TestAProposePolicyFlagsTheRenewalAndNotifiesOncePerCertificate(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", certJun27)

	checkCerts(f.a, certNow)
	if row := certRow(t, f.a, "web"); !row.NewerAvailable() || row.AvailableID != "c2" {
		t.Fatalf("row = %+v", row)
	}
	if _, ok := deploymentTrigger(t, f.a, "web"); ok {
		t.Error("propose never deploys by itself")
	}
	if entries, _ := f.a.store.ListAudit(10); len(entries) != 0 {
		t.Errorf("nothing was done, so nothing is audited: %+v", entries)
	}
	msgs := f.sink.wait(t, 1)
	if !strings.Contains(msgs[0], `stack "web"`) || !strings.Contains(msgs[0], certName) || !strings.Contains(msgs[0], "2028-06-01") || !strings.Contains(msgs[0], "new certificate") {
		t.Errorf("notification = %q", msgs[0])
	}

	checkCerts(f.a, certNow)
	f.sink.quiet(t, 1) // the same certificate is announced once

	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28), activeCert("c3", certName, certJun29))
	checkCerts(f.a, certNow)
	if msgs := f.sink.wait(t, 2); !strings.Contains(msgs[1], "2029-06-01") {
		t.Errorf("a newer certificate is announced again: %q", msgs)
	}
}

func TestACheckThatFindsNothingNewChangesNothing(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp,
		activeCert("c1", certName, certJun27),
		activeCert("older", certName, certJun27.AddDate(-1, 0, 0)),
		activeCert("other", "api.example.com.evil", certJun29), // a near match is not the certificate
	)
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)

	checkCerts(f.a, certNow)

	row := certRow(t, f.a, "web")
	if row.NewerAvailable() || row.AvailableID != "c1" || row.CheckedAt == "" {
		t.Errorf("row = %+v, want the applied certificate as the newest", row)
	}
	if _, ok := deploymentTrigger(t, f.a, "web"); ok {
		t.Error("nothing is newer: no deployment")
	}
	if entries, _ := f.a.store.ListAudit(10); len(entries) != 0 {
		t.Errorf("audit = %+v", entries)
	}
	f.sink.quiet(t, 0)
}

func TestADifferentCertificateThatExpiresEarlierIsNotARenewal(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c0", certName, certJun27))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun28)

	checkCerts(f.a, certNow)

	if row := certRow(t, f.a, "web"); row.NewerAvailable() || row.AvailableID != "c0" {
		t.Errorf("another certificate that expires earlier than the applied one is not newer: %+v", row)
	}
	if _, ok := deploymentTrigger(t, f.a, "web"); ok {
		t.Error("no deployment for an older certificate")
	}
}

func TestAPinnedRowIsNeverLookedUp(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "pinned", "c1", certJun27)

	checkCerts(f.a, certNow)

	if searches := f.api.searchLog(); len(searches) != 0 {
		t.Errorf("a pinned row costs no traffic: %+v", searches)
	}
	if row := certRow(t, f.a, "web"); row.CheckedAt != "" || row.AvailableID != "" {
		t.Errorf("row = %+v", row)
	}
	if _, ok := deploymentTrigger(t, f.a, "web"); ok {
		t.Error("pinned never deploys")
	}
}

func TestADeniedSearchIsRecordedOnTheRowAndKeepsTheLastAnswer(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)
	checkCerts(f.a, certNow) // c2 found, deployment queued
	queued := mustLatest(t, f.a, "web")

	f.api.deny[certApp] = true
	checkCerts(f.a, certNow)

	row := certRow(t, f.a, "web")
	if !strings.Contains(row.LastError, "not allowed to read on certificates") || row.CheckedAt == "" {
		t.Errorf("the refusal is on the row: %+v", row)
	}
	if row.AvailableID != "c2" {
		t.Errorf("a failed check keeps what the last good one found: %+v", row)
	}
	if latest := mustLatest(t, f.a, "web"); latest.ID != queued.ID {
		t.Errorf("a failed check deploys nothing more: %+v", latest)
	}

	f.api.deny[certApp] = false
	checkCerts(f.a, certNow)
	if row := certRow(t, f.a, "web"); row.LastError != "" {
		t.Errorf("a good check clears the error: %+v", row)
	}
}

func mustLatest(t *testing.T, a *app, stackID string) store.Deployment {
	t.Helper()
	dep, ok := deploymentTrigger(t, a, stackID)
	if !ok {
		t.Fatalf("stack %s has no deployment", stackID)
	}
	return dep
}

func TestAStackWithoutTheConnectionGetsAnErrorOnItsRow(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	addGitStack(t, f.a, "web", "", certApp) // no binding
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", certJun27)

	checkCerts(f.a, certNow)

	if row := certRow(t, f.a, "web"); !strings.Contains(row.LastError, "no infisicalcert connection") {
		t.Errorf("row = %+v", row)
	}
	if searches := f.api.searchLog(); len(searches) != 0 {
		t.Errorf("searches = %+v", searches)
	}
}

func TestAPathOutsideTheStacksAllowedPathsIsNeverSearchedNorAnsweredFromAnotherStack(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	// all three track the same certificate through the same connection; only bravo may read it.
	// alpha comes before bravo and charlie after it, so the answer bravo's search finds is
	// already known when charlie is looked at
	addGitStack(t, f.a, "alpha", "cm1", certApp2)
	addGitStack(t, f.a, "bravo", "cm1", certApp)
	addGitStack(t, f.a, "charlie", "cm1", certApp2+"/other.example.com")
	for _, id := range []string{"alpha", "bravo", "charlie"} {
		trackCert(t, f.a, id, certApp, certName, "auto", "c1", certJun27)
	}

	checkCerts(f.a, certNow)

	if searches := f.api.searchLog(); len(searches) != 1 {
		t.Errorf("searches = %+v, want one, for the stack that may read the path", searches)
	}
	for _, id := range []string{"alpha", "charlie"} {
		row := certRow(t, f.a, id)
		if !strings.Contains(row.LastError, "outside the prefixes allowed for this stack") {
			t.Errorf("%s: %+v, want the path refused like a deploy refuses it", id, row)
		}
		if row.AvailableID != "" || row.CheckedAt == "" {
			t.Errorf("%s was given an answer it may not have: %+v", id, row)
		}
		if _, ok := deploymentTrigger(t, f.a, id); ok {
			t.Errorf("%s was redeployed on the strength of a certificate it may not read", id)
		}
	}
	if row := certRow(t, f.a, "bravo"); row.AvailableID != "c2" || row.LastError != "" {
		t.Errorf("bravo: %+v", row)
	}
	if dep, ok := deploymentTrigger(t, f.a, "bravo"); !ok || dep.Trigger != "cert-update" {
		t.Errorf("bravo: %+v, %v", dep, ok)
	}
}

func TestStacksSharingAConnectionAskTheSameQuestionOnce(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	for _, id := range []string{"web1", "web2"} {
		addGitStack(t, f.a, id, "cm1", certApp)
	}
	trackCert(t, f.a, "web1", certApp, certName, "auto", "c1", certJun27)
	// the same certificate, written with another case in this stack's reference
	if err := f.a.store.UpsertCertPolicy("web2", certApp, "API.Example.com", certApp+"/API.Example.com"); err != nil {
		t.Fatal(err)
	}
	f.a.store.SetAppliedCert("web2", certApp, "API.Example.com", "c1", certJun27)
	f.a.store.SetCertPolicy("web2", certApp, "API.Example.com", "propose")

	checkCerts(f.a, certNow)

	if searches := f.api.searchLog(); len(searches) != 1 {
		t.Errorf("searches = %+v, want one for two stacks on one connection", searches)
	}
	for _, id := range []string{"web1", "web2"} {
		if row := certRow(t, f.a, id); row.AvailableID != "c2" || row.LastError != "" {
			t.Errorf("%s: %+v", id, row)
		}
	}
	if dep, ok := deploymentTrigger(t, f.a, "web1"); !ok || dep.Trigger != "cert-update" {
		t.Errorf("web1 (auto): %+v, %v", dep, ok)
	}
	if _, ok := deploymentTrigger(t, f.a, "web2"); ok {
		t.Error("web2 only proposes")
	}
}

func TestStacksOnAnotherConnectionOrForAnotherCertificateAskAgain(t *testing.T) {
	f := newCertFixture(t)
	addCertConnection(t, f.a, f.api, "cm2", "client-2") // same instance, another machine identity
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("x1", "www.example.com", certJun27))
	addGitStack(t, f.a, "web1", "cm1", certApp)
	addGitStack(t, f.a, "web2", "cm2", certApp)
	addGitStack(t, f.a, "web3", "cm1", certApp)
	trackCert(t, f.a, "web1", certApp, certName, "propose", "c1", certJun27)
	trackCert(t, f.a, "web2", certApp, certName, "propose", "c1", certJun27)
	trackCert(t, f.a, "web3", certApp, "www.example.com", "propose", "x1", certJun27)

	checkCerts(f.a, certNow)

	if searches := f.api.searchLog(); len(searches) != 3 {
		t.Errorf("searches = %+v, want one per (connection, application, name)", searches)
	}
	for _, id := range []string{"web1", "web2", "web3"} {
		if row := certRow(t, f.a, id); row.CheckedAt == "" || row.LastError != "" {
			t.Errorf("%s: %+v", id, row)
		}
	}
}

func TestAnAppliedCertificateThatIsAboutToExpireIsReportedOnceWhenNothingNewerExists(t *testing.T) {
	f := newCertFixture(t)
	endsSoon := certNow.Add(10*24*time.Hour + time.Hour)
	f.api.set(certApp, activeCert("c1", certName, endsSoon))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", endsSoon)

	checkCerts(f.a, certNow)
	msgs := f.sink.wait(t, 1)
	if !strings.Contains(msgs[0], `stack "web"`) || !strings.Contains(msgs[0], certName) || !strings.Contains(msgs[0], "expires in 10 days") || !strings.Contains(msgs[0], "no newer one") {
		t.Errorf("notification = %q", msgs[0])
	}
	checkCerts(f.a, certNow.Add(time.Hour))
	f.sink.quiet(t, 1) // once, not at every check for as long as it stays true

	// the issuer comes through: the renewal is announced, and the expiry is not repeated
	f.api.set(certApp, activeCert("c1", certName, endsSoon), activeCert("c2", certName, certJun28))
	checkCerts(f.a, certNow.Add(2*time.Hour))
	msgs = f.sink.wait(t, 2)
	if !strings.Contains(msgs[1], "new certificate") {
		t.Errorf("notification = %q", msgs[1])
	}
	f.sink.quiet(t, 2)
}

func TestExpiryIsNotReportedWhileARenewalWaits(t *testing.T) {
	f := newCertFixture(t)
	endsSoon := certNow.Add(3 * 24 * time.Hour)
	f.api.set(certApp, activeCert("c1", certName, endsSoon), activeCert("c2", certName, certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", endsSoon)

	checkCerts(f.a, certNow)

	// the renewal is there, an auto policy applies it: no "expires soon"
	f.sink.quiet(t, 0)
	if dep, ok := deploymentTrigger(t, f.a, "web"); !ok || dep.Trigger != "cert-update" {
		t.Errorf("deployment = %+v, %v", dep, ok)
	}
}

func TestAnExpiredCertificateWithNoSuccessorIsReported(t *testing.T) {
	f := newCertFixture(t)
	ended := certNow.Add(-48 * time.Hour)
	f.api.set(certApp, activeCert("c1", certName, ended))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", ended)

	checkCerts(f.a, certNow)
	if msgs := f.sink.wait(t, 1); !strings.Contains(msgs[0], "has expired") {
		t.Errorf("notification = %q", msgs[0])
	}
}

func TestACertificateFarFromItsEndIsNotReportedAndAPinnedOneIsNotWatched(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certNow.Add(60*24*time.Hour)))
	f.api.set(certApp2, activeCert("p1", certName, certNow.Add(2*24*time.Hour)))
	addGitStack(t, f.a, "far", "cm1", certApp)
	addGitStack(t, f.a, "pinned", "cm1", certApp2)
	trackCert(t, f.a, "far", certApp, certName, "propose", "c1", certNow.Add(60*24*time.Hour))
	trackCert(t, f.a, "pinned", certApp2, certName, "pinned", "p1", certNow.Add(2*24*time.Hour))

	checkCerts(f.a, certNow)
	f.sink.quiet(t, 0)
}

func TestAFailedCheckSaysNothingAboutExpiry(t *testing.T) {
	f := newCertFixture(t)
	endsSoon := certNow.Add(2 * 24 * time.Hour)
	f.api.deny[certApp] = true
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", endsSoon)

	checkCerts(f.a, certNow)

	// whether something newer exists is not known: the row says why, nobody is told
	f.sink.quiet(t, 0)
	if row := certRow(t, f.a, "web"); row.LastError == "" {
		t.Errorf("row = %+v", row)
	}
}

func TestMonitoringNeverReadsACertificateOrItsKey(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	addGitStack(t, f.a, "api", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)
	trackCert(t, f.a, "api", certApp, certName, "propose", "c1", certJun27)

	checkCerts(f.a, certNow)
	checkCerts(f.a, certNow.Add(time.Hour))

	if len(f.api.searchLog()) == 0 {
		t.Fatal("the check did not run")
	}
	if reads := f.api.readLog(); len(reads) != 0 {
		t.Fatalf("requests other than a search: %q", reads)
	}
	for _, e := range mustAudit(t, f.a) {
		if strings.Contains(e.Detail, "PRIVATE-KEY") || strings.Contains(e.Detail, "CERT-") {
			t.Errorf("audit entry holds certificate content: %+v", e)
		}
	}
}

func mustAudit(t *testing.T, a *app) []store.AuditEntry {
	t.Helper()
	entries, err := a.store.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestOneRedeployCoversEveryCertificateOfTheStackThatMoved(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28),
		activeCert("w1", "www.example.com", certJun27), activeCert("w2", "www.example.com", certJun28))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)
	trackCert(t, f.a, "web", certApp, "www.example.com", "auto", "w1", certJun27)

	checkCerts(f.a, certNow)

	entries := mustAudit(t, f.a)
	if len(entries) != 1 || entries[0].Detail != "api.example.com: c1 → c2; www.example.com: w1 → w2" {
		t.Errorf("one deployment, one entry that names both: %+v", entries)
	}
}

func TestOldDeploymentCertificatesAreForgottenByTheCheck(t *testing.T) {
	f := newCertFixture(t)
	f.a.store.RecordDeploymentCerts("never-reported", "web", []store.DeploymentCert{{ApplicationID: certApp, CommonName: certName, Path: certApp + "/" + certName, CertID: "c1", NotAfter: certJun27}})

	checkCerts(f.a, time.Now().Add(certPendingMaxAge+time.Hour)) // long after it was recorded
	if got, _ := f.a.store.ListDeploymentCerts("never-reported"); len(got) != 0 {
		t.Errorf("remembered = %+v", got)
	}

	f.a.store.RecordDeploymentCerts("fresh", "web", []store.DeploymentCert{{ApplicationID: certApp, CommonName: certName, Path: certApp + "/" + certName, CertID: "c1", NotAfter: certJun27}})
	checkCerts(f.a, time.Now())
	if got, _ := f.a.store.ListDeploymentCerts("fresh"); len(got) != 1 {
		t.Errorf("a deployment that is still running keeps what it resolved: %+v", got)
	}
}
