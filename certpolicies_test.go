package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/identity"
	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Certificate policies from a deployment's side: the references it resolves
// become rows, the certificate it used is recorded as applied only once it
// succeeded, and a renewal found later is applied by the next deployment. And
// from the page's side: the policy selector, the Apply button and the panel.

// certFlow is a Git stack "blog" on a host whose agent certificate is
// resolveTestCert, bound to a Certificate Manager (the fake) that lets it read
// certApp.
type certFlow struct {
	a      *app
	api    *fakeCertAPI
	hostID string
}

func newCertFlow(t *testing.T, prefixes ...string) *certFlow {
	t.Helper()
	a := newVulnFixture(t).a
	a.tunnels = newTunnelRegistry()
	a.notifyState = newNotifyState()
	a.resolver = secrets.NewResolver(secrets.SOPSProvider(), secrets.InfisicalCertProvider())
	host, _, err := a.store.UpsertHostByFingerprint("h", identity.Fingerprint(resolveTestCert))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.store.CreateStack(store.Stack{ID: "blog", Name: "blog", SourceType: "git", Branch: "main", Trigger: "manual", Host: host.ID}); err != nil {
		t.Fatal(err)
	}
	api := newFakeCertAPI(t)
	addCertConnection(t, a, api, "cm1", "client-1")
	if len(prefixes) == 0 {
		prefixes = []string{certApp}
	}
	if err := a.store.SetSecretBinding(store.SecretBinding{StackID: "blog", Type: "infisicalcert", ConnectionID: "cm1", Prefixes: prefixes}); err != nil {
		t.Fatal(err)
	}
	return &certFlow{a: a, api: api, hostID: host.ID}
}

// deploy queues a deployment of blog and has the agent claim it.
func (f *certFlow) deploy(t *testing.T) string {
	t.Helper()
	if _, err := f.a.store.EnqueueDeployment("blog", f.hostID, "manual", "up"); err != nil {
		t.Fatal(err)
	}
	return f.claim(t)
}

func (f *certFlow) claim(t *testing.T) string {
	t.Helper()
	dep, ok, err := f.a.store.ClaimNextDeployment(f.hostID)
	if err != nil || !ok {
		t.Fatalf("claim: ok=%v err=%v", ok, err)
	}
	return dep.ID
}

func (f *certFlow) resolve(t *testing.T, depID, refs string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"deployment_id": depID, "refs_base64": base64.StdEncoding.EncodeToString([]byte(refs))})
	req := httptest.NewRequest("POST", "/agent/resolve", bytes.NewReader(body))
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: resolveTestCert}}}
	w := httptest.NewRecorder()
	f.a.resolveHandler(w, req)
	return w
}

func (f *certFlow) report(t *testing.T, depID, status string) {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"status": status, "output": ""})
	req := httptest.NewRequest("POST", "/agent/deployments/"+depID+"/result", bytes.NewReader(body))
	req.SetPathValue("id", depID)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: resolveTestCert}}}
	w := httptest.NewRecorder()
	f.a.deploymentResultHandler(w, req)
	if w.Code != http.StatusNoContent {
		t.Fatalf("result: %d %s", w.Code, w.Body)
	}
}

func certRefs(fields ...string) string {
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("TLS_" + strings.ToUpper(f) + ": ref+infisicalcert://" + certApp + "/" + certName + "#/" + f + "\n")
	}
	return b.String()
}

func (f *certFlow) rows(t *testing.T) []store.CertPolicy {
	t.Helper()
	rows, err := f.a.store.ListCertPoliciesForStack("blog")
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestADeploymentAppliesTheCertificateItUsedOnlyOnceItSucceeded(t *testing.T) {
	f := newCertFlow(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	dep := f.deploy(t)

	if w := f.resolve(t, dep, certRefs("cert", "key")); w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	got, _ := f.a.store.ListDeploymentCerts(dep)
	if len(got) != 1 || got[0].CertID != "c1" || !got[0].NotAfter.Equal(certJun27) || got[0].Path != certApp+"/"+certName {
		t.Fatalf("what the deployment used = %+v", got)
	}
	if rows := f.rows(t); len(rows) != 0 {
		t.Fatalf("a deployment that has not succeeded yet has no row: %+v", rows)
	}
	if n := len(f.api.searchLog()); n != 1 {
		t.Errorf("searches = %d, want 1: two fields of one certificate, and recording it, share one search", n)
	}

	// Infisical renews the certificate while the deployment is still going
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	f.report(t, dep, "succeeded")

	rows := f.rows(t)
	if len(rows) != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	p := rows[0]
	if p.Policy != "pinned" || p.CheckedAt != "" || p.AppliedID != "c1" || !p.AppliedNotAfter.Equal(certJun27) || p.Path != certApp+"/"+certName {
		t.Errorf("a new reference starts pinned and applied with the certificate the deploy used, not the one issued since: %+v", p)
	}
	if left, _ := f.a.store.ListDeploymentCerts(dep); len(left) != 0 {
		t.Errorf("remembered after the result = %+v", left)
	}
	if reads := f.api.readLog(); len(reads) != 1 || !strings.HasPrefix(reads[0], "bundle of c1") {
		t.Errorf("the deploy reads its certificate once: %q", reads)
	}
}

func TestAFailedDeploymentAppliesNothing(t *testing.T) {
	f := newCertFlow(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))

	// a first deployment that fails leaves no row: nothing is running yet
	first := f.deploy(t)
	f.resolve(t, first, certRefs("cert"))
	f.report(t, first, "failed")
	if rows := f.rows(t); len(rows) != 0 {
		t.Fatalf("rows after a failed first deployment = %+v", rows)
	}
	if left, _ := f.a.store.ListDeploymentCerts(first); len(left) != 0 {
		t.Errorf("remembered = %+v", left)
	}

	ok := f.deploy(t)
	f.resolve(t, ok, certRefs("cert"))
	f.report(t, ok, "succeeded")

	// the next one resolves the renewal and fails: the stack still runs c1
	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	failed := f.deploy(t)
	f.resolve(t, failed, certRefs("cert"))
	f.report(t, failed, "failed")
	rows := f.rows(t)
	if len(rows) != 1 || rows[0].AppliedID != "c1" || !rows[0].AppliedNotAfter.Equal(certJun27) {
		t.Errorf("rows = %+v, want c1 still applied", rows)
	}
}

func TestAResolutionThatFailsRecordsNothing(t *testing.T) {
	f := newCertFlow(t, certApp2) // not allowed to read certApp
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	dep := f.deploy(t)

	w := f.resolve(t, dep, certRefs("cert"))
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "outside the prefixes") {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	if got, _ := f.a.store.ListDeploymentCerts(dep); len(got) != 0 {
		t.Errorf("remembered = %+v", got)
	}
	if n := len(f.api.searchLog()); n != 0 {
		t.Errorf("searches = %d for a path the stack may not read", n)
	}
}

func TestEveryCertificateReferenceIsOneRowWhateverTheFieldAndTheCase(t *testing.T) {
	f := newCertFlow(t)
	f.api.set(certApp,
		activeCert("c1", certName, certJun27),
		activeCert("b1", "blog.example.com", certJun27),
	)
	refs := certRefs("fullchain", "key") +
		"TLS_CHAIN: ref+infisicalcert://" + certApp + "/API.EXAMPLE.COM#/chain\n" + // the same certificate, spelled otherwise
		"OWN_CERT: ref+infisicalcert://" + certApp + "/{stack}.example.com#/cert\n" // {stack} is the stack's id
	dep := f.deploy(t)
	if w := f.resolve(t, dep, refs); w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	f.report(t, dep, "succeeded")

	rows := f.rows(t)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v, want one for api.example.com and one for blog.example.com", rows)
	}
	if rows[0].CommonName != "api.example.com" || rows[1].CommonName != "blog.example.com" {
		t.Errorf("rows = %+v", rows)
	}
	if rows[1].Path != certApp+"/blog.example.com" || rows[1].AppliedID != "b1" {
		t.Errorf("{stack} is replaced by the stack's id, and the row says which certificate it used: %+v", rows[1])
	}
	if rows[0].AppliedID != "c1" {
		t.Errorf("rows[0] = %+v", rows[0])
	}
}

func TestADeploymentWithoutTheReferenceDropsItsRow(t *testing.T) {
	f := newCertFlow(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	first := f.deploy(t)
	f.resolve(t, first, certRefs("cert"))
	f.report(t, first, "succeeded")
	if len(f.rows(t)) != 1 {
		t.Fatal("setup")
	}

	// the reference left secrets.refs.yaml: the next successful deployment has none
	second := f.deploy(t)
	if w := f.resolve(t, second, ""); w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	f.report(t, second, "succeeded")
	if rows := f.rows(t); len(rows) != 0 {
		t.Errorf("rows = %+v", rows)
	}
}

func TestATeardownKeepsTheRows(t *testing.T) {
	f := newCertFlow(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	dep := f.deploy(t)
	f.resolve(t, dep, certRefs("cert"))
	f.report(t, dep, "succeeded")

	if _, err := f.a.store.EnqueueDeployment("blog", f.hostID, "manual", "down"); err != nil {
		t.Fatal(err)
	}
	down := f.claim(t)
	f.report(t, down, "succeeded")
	if rows := f.rows(t); len(rows) != 1 || rows[0].AppliedID != "c1" {
		t.Errorf("undeploying forgets nothing about the policy: %+v", rows)
	}
}

// The whole point: Infisical renews, the check sees it, an auto policy deploys,
// and that deployment is what moves the applied certificate.
func TestARenewalIsDeployedAndThenAppliedByTheNextDeployment(t *testing.T) {
	f := newCertFlow(t)
	f.a.keys.SetNotificationTarget("generic", "http://127.0.0.1:1/unused")
	f.api.set(certApp, activeCert("c1", certName, certJun27))

	first := f.deploy(t)
	f.resolve(t, first, certRefs("cert", "key"))
	f.report(t, first, "succeeded")

	code, loc := call(f.a.setCertPolicyHandler, "/stacks/blog/certificates/policy",
		url.Values{"application": {certApp}, "common_name": {certName}, "policy": {"auto"}}, map[string]string{"id": "blog"})
	if code != http.StatusSeeOther || redirectParam(t, loc, "error") != "" {
		t.Fatalf("policy: %d %s", code, loc)
	}

	checkCerts(f.a, certNow)
	if latest, _, _ := f.a.store.LatestDeploymentForStack("blog"); latest.ID != first {
		t.Fatalf("nothing is newer yet, nothing is deployed: %+v", latest)
	}

	f.api.set(certApp, activeCert("c1", certName, certJun27), activeCert("c2", certName, certJun28))
	checkCerts(f.a, certNow)
	queued, _, _ := f.a.store.LatestDeploymentForStack("blog")
	if queued.ID == first || queued.Trigger != "cert-update" || queued.Status != "queued" {
		t.Fatalf("the renewal queues a cert-update deployment: %+v", queued)
	}
	if row := f.rows(t)[0]; row.AppliedID != "c1" || !row.NewerAvailable() {
		t.Fatalf("until it succeeds the stack still runs c1: %+v", row)
	}

	second := f.claim(t)
	if second != queued.ID {
		t.Fatalf("claimed %s, queued %s", second, queued.ID)
	}
	f.resolve(t, second, certRefs("cert", "key"))
	f.report(t, second, "succeeded")

	row := f.rows(t)[0]
	if row.AppliedID != "c2" || !row.AppliedNotAfter.Equal(certJun28) || row.Policy != "auto" || row.NewerAvailable() {
		t.Errorf("the deployment applied the renewal: %+v", row)
	}
	checkCerts(f.a, certNow)
	if latest, _, _ := f.a.store.LatestDeploymentForStack("blog"); latest.ID != second {
		t.Errorf("nothing newer than what runs: no further deployment: %+v", latest)
	}
}

// --- the stack page ---

func certPolicyApp(t *testing.T) *certFixture {
	t.Helper()
	f := newCertFixture(t)
	addGitStack(t, f.a, "web", "cm1", certApp)
	return f
}

func postCertPolicy(f *certFixture, stackID string, form url.Values) *httptest.ResponseRecorder {
	return postPath(f.a.setCertPolicyHandler, "/stacks/"+stackID+"/certificates/policy", form, map[string]string{"id": stackID})
}

func TestSettingACertificatePolicy(t *testing.T) {
	f := certPolicyApp(t)
	trackCert(t, f.a, "web", certApp, certName, "pinned", "c1", certJun27)
	form := func(policy string) url.Values {
		return url.Values{"application": {certApp}, "common_name": {certName}, "policy": {policy}}
	}

	w := postCertPolicy(f, "web", form("auto"))
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/stacks/web") {
		t.Fatalf("response: %d %s", w.Code, w.Header().Get("Location"))
	}
	if row := certRow(t, f.a, "web"); row.Policy != "auto" {
		t.Errorf("policy = %q", row.Policy)
	}
	entries := mustAudit(t, f.a)
	if len(entries) != 1 || entries[0].Action != "stack.cert_policy_change" || entries[0].Target != "web" || entries[0].Detail != "api.example.com -> auto" {
		t.Errorf("audit = %+v", entries)
	}

	if w := postCertPolicy(f, "web", form("propose")); w.Code != http.StatusSeeOther || certRow(t, f.a, "web").Policy != "propose" {
		t.Errorf("propose: %d", w.Code)
	}
	// the common name is not case sensitive, like the provider's match
	upper := url.Values{"application": {strings.ToUpper(certApp)}, "common_name": {"API.Example.COM"}, "policy": {"pinned"}}
	if w := postCertPolicy(f, "web", upper); w.Code != http.StatusSeeOther || certRow(t, f.a, "web").Policy != "pinned" {
		t.Errorf("another case: %d", w.Code)
	}

	for name, tc := range map[string]struct {
		stack string
		form  url.Values
		want  int
	}{
		"an invalid policy":        {"web", form("sometimes"), http.StatusBadRequest},
		"no policy":                {"web", form(""), http.StatusBadRequest},
		"a stack nobody has":       {"ghost", form("auto"), http.StatusNotFound},
		"a certificate nobody has": {"web", url.Values{"application": {certApp}, "common_name": {"other.example.com"}, "policy": {"auto"}}, http.StatusNotFound},
		"no certificate at all":    {"web", url.Values{"policy": {"auto"}}, http.StatusNotFound},
	} {
		if w := postCertPolicy(f, tc.stack, tc.form); w.Code != tc.want {
			t.Errorf("%s: status = %d, want %d", name, w.Code, tc.want)
		}
	}
	if n := len(mustAudit(t, f.a)); n != 3 {
		t.Errorf("only the three accepted changes are audited: %d entries", n)
	}
}

func TestACertificateWithAWildcardNameCanBeSet(t *testing.T) {
	f := certPolicyApp(t)
	trackCert(t, f.a, "web", certApp, "*.example.com", "pinned", "c1", certJun27)
	w := postCertPolicy(f, "web", url.Values{"application": {certApp}, "common_name": {"*.example.com"}, "policy": {"propose"}})
	if w.Code != http.StatusSeeOther || certRow(t, f.a, "web").Policy != "propose" {
		t.Errorf("wildcard: %d, %+v", w.Code, certRow(t, f.a, "web"))
	}
}

func TestAnotherStacksCertificateIsNotChanged(t *testing.T) {
	f := certPolicyApp(t)
	addGitStack(t, f.a, "db", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "pinned", "c1", certJun27)
	trackCert(t, f.a, "db", certApp, certName, "pinned", "c1", certJun27)
	postCertPolicy(f, "web", url.Values{"application": {certApp}, "common_name": {certName}, "policy": {"auto"}})
	if certRow(t, f.a, "db").Policy != "pinned" || certRow(t, f.a, "web").Policy != "auto" {
		t.Error("a policy belongs to one stack")
	}
}

func applyCert(f *certFixture, stackID string) *httptest.ResponseRecorder {
	return postPath(f.a.applyCertUpdateHandler, "/stacks/"+stackID+"/certificates/apply", url.Values{}, map[string]string{"id": stackID})
}

func TestApplyingAProposedCertificateQueuesACertUpdate(t *testing.T) {
	f := certPolicyApp(t)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", certJun27)
	f.a.store.SetCertAvailable("web", certApp, certName, "c2", certJun28)

	w := applyCert(f, "web")
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Location"), "Update+queued") {
		t.Fatalf("response: %d %s", w.Code, w.Header().Get("Location"))
	}
	dep := mustLatest(t, f.a, "web")
	if dep.Trigger != "cert-update" || dep.Status != "queued" || dep.Action != "up" {
		t.Errorf("deployment = %+v", dep)
	}
	entries := mustAudit(t, f.a)
	if len(entries) != 1 || entries[0].Action != "stack.cert_update_apply" || entries[0].Target != "web" || entries[0].Detail != "api.example.com" {
		t.Errorf("audit = %+v", entries)
	}

	// one is already waiting: nothing more is queued
	applyCert(f, "web")
	if again := mustLatest(t, f.a, "web"); again.ID != dep.ID {
		t.Errorf("a second deployment was queued: %+v", again)
	}
	if n := len(mustAudit(t, f.a)); n != 1 {
		t.Errorf("audit entries = %d", n)
	}

	if w := applyCert(f, "ghost"); w.Code != http.StatusNotFound {
		t.Errorf("unknown stack: %d", w.Code)
	}
}

func TestApplyNeedsAHost(t *testing.T) {
	f := newCertFixture(t)
	if err := f.a.store.CreateStack(store.Stack{ID: "nohost", Name: "nohost", SourceType: "git", Branch: "main", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	if w := applyCert(f, "nohost"); w.Code != http.StatusBadRequest {
		t.Errorf("a stack with no host: %d", w.Code)
	}
}

func certPage(t *testing.T, f *certFixture, stackID string) string {
	t.Helper()
	req := httptest.NewRequest("GET", "/stacks/"+stackID, nil)
	req.SetPathValue("id", stackID)
	w := httptest.NewRecorder()
	f.a.stackViewHandler(w, req.WithContext(context.WithValue(req.Context(), roleCtxKey, "admin")))
	if w.Code != 200 {
		t.Fatalf("stack page: %d\n%.400s", w.Code, w.Body.String())
	}
	return w.Body.String()
}

func TestTheStackPageShowsTheCertificatesPanelOnlyForAStackThatHasThem(t *testing.T) {
	f := certPolicyApp(t)
	addGitStack(t, f.a, "plain", "cm1", certApp)
	if page := certPage(t, f, "web"); strings.Contains(page, `id="certificates"`) {
		t.Error("a stack with no certificate reference has no Certificates panel")
	}

	trackCert(t, f.a, "web", certApp, certName, "pinned", "c1d2e3f4-aaaa", certJun27)
	page := certPage(t, f, "web")
	for _, want := range []string{`id="certificates"`, "<h2>Certificates</h2>", certName, "application " + certApp, "2027-06-01",
		`name="application" value="` + certApp + `"`, `name="common_name" value="` + certName + `"`,
		`action="/stacks/web/certificates/policy"`, "c1d2e3f4", "not checked"} {
		if !strings.Contains(page, want) {
			t.Errorf("the panel of a pinned certificate has no %q", want)
		}
	}
	if strings.Contains(page, "New certificate available") || strings.Contains(page, "/certificates/apply") {
		t.Error("nothing to apply on a pinned row")
	}
	if strings.Contains(certPage(t, f, "plain"), `id="certificates"`) {
		t.Error("another stack's certificates are not shown")
	}
}

func TestTheCertificatesPanelFlagsARenewalAndAnError(t *testing.T) {
	f := certPolicyApp(t)
	addGitStack(t, f.a, "db", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "propose", "c1", certJun27)
	f.a.store.SetCertAvailable("web", certApp, certName, "c2", certJun28)
	trackCert(t, f.a, "db", certApp, certName, "auto", "c1", certJun27)
	f.a.store.SetCertCheckError("db", certApp, certName, "permission denied by Infisical <for> the certificates")

	web := certPage(t, f, "web")
	for _, want := range []string{"New certificate available", "2028-06-01", `action="/stacks/web/certificates/apply"`, ">Apply</button>", `<option value="propose" selected>`} {
		if !strings.Contains(web, want) {
			t.Errorf("a renewal waiting: the panel has no %q", want)
		}
	}
	if strings.Contains(web, "Check failed") {
		t.Error("web has no error")
	}

	db := certPage(t, f, "db")
	if !strings.Contains(db, "Check failed") || !strings.Contains(db, "permission denied by Infisical &lt;for&gt; the certificates") {
		t.Errorf("the error of the last check is shown, escaped:\n%s", db)
	}
	if strings.Contains(db, "New certificate available") {
		t.Error("db has no renewal")
	}
}

func TestTheCertificatesPanelWarnsOfAnExpiryOnlyForAWatchedRow(t *testing.T) {
	f := certPolicyApp(t)
	addGitStack(t, f.a, "db", "cm1", certApp)
	soon := time.Now().Add(5 * 24 * time.Hour)
	for _, id := range []string{"web", "db"} {
		trackCert(t, f.a, id, certApp, certName, "propose", "c1", soon)
	}
	f.a.store.SetCertAvailable("web", certApp, certName, "c1", soon) // checked: nothing newer
	f.a.store.SetCertPolicy("db", certApp, certName, "pinned")

	if page := certPage(t, f, "web"); !strings.Contains(page, "Expires soon") || !strings.Contains(page, "expires in 4 days") {
		t.Errorf("a watched certificate near its end is flagged:\n%s", page)
	}
	if page := certPage(t, f, "db"); strings.Contains(page, "Expires soon") {
		t.Error("a pinned row is not watched, so it is not flagged as if it had been checked")
	}
}
