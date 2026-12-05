package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// Asking for renewals: the scheduled check also asks the issuer of a
// certificate's connection, once per certificate, for every tracked row (pinned
// ones included), through each stack's own paths, and a failure is kept on the
// rows that are checked.

type renewIssuer struct {
	mu     sync.Mutex
	status int
	body   string
	asks   []map[string]string
	auths  []string
}

func newRenewIssuer(t *testing.T, status int, body string) (*renewIssuer, string) {
	t.Helper()
	f := &renewIssuer{status: status, body: body}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		f.asks = append(f.asks, req)
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.WriteHeader(f.status)
		w.Write([]byte(f.body))
	}))
	t.Cleanup(srv.Close)
	return f, srv.URL
}

func (f *renewIssuer) log() []map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]map[string]string(nil), f.asks...)
}

// addIssuingConnection is a Certificate Manager connection that also has an issuer.
func addIssuingConnection(t *testing.T, a *app, api *fakeCertAPI, id, issuerURL string) {
	t.Helper()
	if err := a.store.CreateSecretConnection(store.SecretConnection{ID: id, Name: id, Type: "infisicalcert",
		Config: map[string]string{"site_url": api.srv.URL, "issuer_url": issuerURL}}); err != nil {
		t.Fatal(err)
	}
	if err := a.keys.SetSecretCredentials(id, map[string]string{"client_id": "client-1", "client_secret": "secret", "issuer_token": "renew-token-0123456789abcdef"}); err != nil {
		t.Fatal(err)
	}
}

func TestACheckAsksTheIssuerOncePerCertificate(t *testing.T) {
	f := newCertFixture(t)
	issuer, url := newRenewIssuer(t, 200, `{"state":"ready"}`)
	addIssuingConnection(t, f.a, f.api, "cm2", url)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	for _, id := range []string{"web", "api", "old"} {
		addGitStack(t, f.a, id, "cm2", certApp)
	}
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)
	trackCert(t, f.a, "api", certApp, certName, "propose", "c1", certJun27)
	trackCert(t, f.a, "old", certApp, certName, "pinned", "c1", certJun27)

	checkCerts(f.a, certNow)

	asks := issuer.log()
	if len(asks) != 1 || asks[0]["application_id"] != certApp || asks[0]["common_name"] != certName {
		t.Fatalf("asks = %v, want one ask for the one certificate three stacks read", asks)
	}
	if issuer.auths[0] != "Bearer renew-token-0123456789abcdef" {
		t.Fatalf("Authorization = %q", issuer.auths[0])
	}
	for _, id := range []string{"web", "api", "old"} {
		if row := certRow(t, f.a, id); row.LastError != "" {
			t.Errorf("%s: a renewal that was answered is not an error: %q", id, row.LastError)
		}
	}
}

func TestACheckRenewsPinnedRowsToo(t *testing.T) {
	f := newCertFixture(t)
	issuer, url := newRenewIssuer(t, 202, `{"state":"pending","retry_after":5}`)
	addIssuingConnection(t, f.a, f.api, "cm2", url)
	addGitStack(t, f.a, "old", "cm2", certApp)
	trackCert(t, f.a, "old", certApp, certName, "pinned", "c1", certJun27)

	checkCerts(f.a, certNow)

	if asks := issuer.log(); len(asks) != 1 {
		t.Fatalf("asks = %v: a pinned row's certificate must be renewed too", asks)
	}
	if searches := f.api.searchLog(); len(searches) != 0 {
		t.Fatalf("a pinned row is not looked up: %+v", searches)
	}
	if row := certRow(t, f.a, "old"); row.CheckedAt != "" || row.LastError != "" {
		t.Fatalf("a pinned row stays unchecked: %+v", row)
	}
}

func TestACheckNeverAsksWithoutAnIssuer(t *testing.T) {
	f := newCertFixture(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	addGitStack(t, f.a, "web", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", certJun27)

	checkCerts(f.a, certNow)

	if row := certRow(t, f.a, "web"); row.LastError != "" || row.CheckedAt == "" {
		t.Fatalf("a connection with no issuer is checked as before: %+v", row)
	}
}

func TestACheckNeverAsksForAPathTheStackMayNotRead(t *testing.T) {
	f := newCertFixture(t)
	issuer, url := newRenewIssuer(t, 200, `{"state":"ready"}`)
	addIssuingConnection(t, f.a, f.api, "cm2", url)
	addGitStack(t, f.a, "web", "cm2", certApp) // allowed to read certApp only
	trackCert(t, f.a, "web", certApp2, certName, "propose", "c1", certJun27)
	addGitStack(t, f.a, "old", "cm2", certApp)
	trackCert(t, f.a, "old", certApp2, certName, "pinned", "c1", certJun27)

	checkCerts(f.a, certNow)

	if asks := issuer.log(); len(asks) != 0 {
		t.Fatalf("a path outside the stack's allowed paths reached the issuer: %v", asks)
	}
}

func TestARenewalFailureIsKeptOnCheckedRowsOnly(t *testing.T) {
	f := newCertFixture(t)
	issuer, url := newRenewIssuer(t, 422, `{"state":"failed","reason":"AD CS said no"}`)
	addIssuingConnection(t, f.a, f.api, "cm2", url)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	addGitStack(t, f.a, "web", "cm2", certApp)
	addGitStack(t, f.a, "old", "cm2", certApp)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", certJun27)
	trackCert(t, f.a, "old", certApp, certName, "pinned", "c1", certJun27)

	checkCerts(f.a, certNow)

	if len(issuer.log()) != 1 {
		t.Fatalf("asks = %v", issuer.log())
	}
	web := certRow(t, f.a, "web")
	if !strings.Contains(web.LastError, "renewal request") || !strings.Contains(web.LastError, "AD CS said no") {
		t.Fatalf("web.LastError = %q", web.LastError)
	}
	if web.AvailableID != "c1" {
		t.Errorf("what the lookup found must stay: %+v", web)
	}
	if old := certRow(t, f.a, "old"); old.LastError != "" || old.CheckedAt != "" {
		t.Fatalf("a pinned row stays as it was: %+v", old)
	}

	// the issuer recovers: the next tick clears the error with the next lookup
	issuer.mu.Lock()
	issuer.status, issuer.body = 200, `{"state":"ready"}`
	issuer.mu.Unlock()
	checkCerts(f.a, certNow)
	if row := certRow(t, f.a, "web"); row.LastError != "" {
		t.Fatalf("the error should clear once the issuer answers: %q", row.LastError)
	}
}
