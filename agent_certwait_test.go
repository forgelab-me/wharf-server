package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/secrets"
)

// stubIssuingProvider is a certificate provider whose certificate does not
// exist until ready is set, with an issuer that answers what the test scripts.
type stubIssuingProvider struct {
	mu       sync.Mutex
	ready    bool
	state    secrets.IssueState
	issueErr error
	asks     int
}

func (*stubIssuingProvider) Scheme() string { return "stubcert" }

func (p *stubIssuingProvider) Resolve(_ context.Context, _ *secrets.Job, ref secrets.Ref) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.ready {
		return "", &secrets.MissingCertError{CommonName: "login.example.lan", Where: "application app", CanIssue: true}
	}
	return "PEM-" + ref.Field, nil
}

// Issue asks once per job, as the real provider does however many fields of
// the certificate are read.
func (p *stubIssuingProvider) Issue(_ context.Context, job *secrets.Job, _ secrets.Ref) (secrets.IssueState, error) {
	v, err := job.Memo("stub|issue", func() (any, error) {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.asks++
		return p.state, p.issueErr
	})
	if err != nil {
		return secrets.IssueState{}, err
	}
	return v.(secrets.IssueState), nil
}

func (p *stubIssuingProvider) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.asks
}

func (p *stubIssuingProvider) setReady() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.ready, p.state = true, secrets.IssueState{State: secrets.IssueReady}
}

const stubCertRefs = "TLS_CERT: ref+stubcert://app/login.example.lan#/cert\nTLS_KEY: ref+stubcert://app/login.example.lan#/key\n"

// waitFixture is a resolve fixture whose host runs a given agent version and
// whose only provider is the stub.
func waitFixture(t *testing.T, agentVersion string, state secrets.IssueState) (*resolveFixture, *stubIssuingProvider) {
	t.Helper()
	f := newResolveFixture(t)
	stub := &stubIssuingProvider{state: state}
	f.a.resolver = secrets.NewResolver(stub, secrets.SOPSProvider())
	dep, err := f.a.store.GetDeployment(f.depID)
	if err != nil {
		t.Fatal(err)
	}
	f.a.store.SetHostAgentVersion(dep.HostID, agentVersion)
	return f, stub
}

func pendingState(retry time.Duration) secrets.IssueState {
	return secrets.IssueState{State: secrets.IssuePending, RetryAfter: retry}
}

func occurrences(actions []string, action string) int {
	n := 0
	for _, a := range actions {
		if a == action {
			n++
		}
	}
	return n
}

func TestResolveHandlerAnswers202WhileACertificateIsBeingIssued(t *testing.T) {
	f, stub := waitFixture(t, minAgentForCertWait, pendingState(7*time.Second))

	before := time.Now()
	w := f.call(t, f.depID, stubCertRefs, resolveTestCert)
	if w.Code != http.StatusAccepted {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if w.Header().Get("Retry-After") != "7" {
		t.Fatalf("Retry-After = %q", w.Header().Get("Retry-After"))
	}
	var got struct {
		Pending []struct {
			Keys    []string `json:"keys"`
			Message string   `json:"message"`
		} `json:"pending"`
		RetryAfter int    `json:"retry_after"`
		GiveUpAt   string `json:"give_up_at"`
		Env        any    `json:"env"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.RetryAfter != 7 || len(got.Pending) != 1 || strings.Join(got.Pending[0].Keys, ",") != "TLS_CERT,TLS_KEY" ||
		!strings.Contains(got.Pending[0].Message, "login.example.lan") || got.Env != nil {
		t.Fatalf("body = %s", w.Body)
	}
	giveUp, err := time.Parse(time.RFC3339, got.GiveUpAt)
	if err != nil || giveUp.Before(before.Add(certWaitMax-time.Minute)) || giveUp.After(before.Add(certWaitMax+time.Minute)) {
		t.Fatalf("give_up_at = %q (%v), want about %s from now", got.GiveUpAt, err, certWaitMax)
	}
	if stub.asked() != 1 {
		t.Fatalf("issuer asked %d times", stub.asked())
	}
}

func TestResolveHandlerKeepsTheSameDeadlineAndAuditsTheRequestOnce(t *testing.T) {
	f, _ := waitFixture(t, minAgentForCertWait, pendingState(0))
	var first, second struct {
		GiveUpAt   string `json:"give_up_at"`
		RetryAfter int    `json:"retry_after"`
	}
	json.Unmarshal(f.call(t, f.depID, stubCertRefs, resolveTestCert).Body.Bytes(), &first)
	time.Sleep(1100 * time.Millisecond) // RFC 3339 has a resolution of a second
	w := f.call(t, f.depID, stubCertRefs, resolveTestCert)
	json.Unmarshal(w.Body.Bytes(), &second)
	if w.Code != http.StatusAccepted || first.GiveUpAt != second.GiveUpAt {
		t.Fatalf("the deadline moved: %q then %q", first.GiveUpAt, second.GiveUpAt)
	}
	if first.RetryAfter != int(defaultCertRetry/time.Second) {
		t.Fatalf("retry_after = %d, want the default", first.RetryAfter)
	}
	actions := f.auditActions(t)
	if occurrences(actions, "secrets.cert_requested") != 1 {
		t.Fatalf("audit = %v, want one cert_requested for two attempts", actions)
	}
	entries, _ := f.a.store.ListAudit(10)
	for _, e := range entries {
		if e.Action == "secrets.cert_requested" && !strings.Contains(e.Detail, "login.example.lan") {
			t.Fatalf("the audit entry should name the certificate: %+v", e)
		}
	}
}

func TestResolveHandlerGoesOnOnceTheCertificateExists(t *testing.T) {
	f, stub := waitFixture(t, minAgentForCertWait, pendingState(time.Second))
	if w := f.call(t, f.depID, stubCertRefs, resolveTestCert); w.Code != http.StatusAccepted {
		t.Fatalf("status = %d", w.Code)
	}
	stub.setReady()
	w := f.call(t, f.depID, stubCertRefs, resolveTestCert)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	var got struct {
		Env map[string]string `json:"env"`
	}
	json.Unmarshal(w.Body.Bytes(), &got)
	if got.Env["TLS_CERT"] != "PEM-cert" || got.Env["TLS_KEY"] != "PEM-key" {
		t.Fatalf("env = %v", got.Env)
	}
	if len(f.a.certWaits.first) != 0 {
		t.Fatal("the wait of a deployment that went on must be forgotten")
	}
	if occurrences(f.auditActions(t), "secrets.resolve") != 1 {
		t.Fatalf("audit = %v", f.auditActions(t))
	}
}

func TestResolveHandlerGivesUpAfterTheWait(t *testing.T) {
	old := certWaitMax
	certWaitMax = 50 * time.Millisecond
	t.Cleanup(func() { certWaitMax = old })

	f, _ := waitFixture(t, minAgentForCertWait, pendingState(time.Second))
	if w := f.call(t, f.depID, stubCertRefs, resolveTestCert); w.Code != http.StatusAccepted {
		t.Fatalf("status = %d", w.Code)
	}
	time.Sleep(80 * time.Millisecond)
	w := f.call(t, f.depID, stubCertRefs, resolveTestCert)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "timed out") ||
		!strings.Contains(w.Body.String(), "login.example.lan") {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if occurrences(f.auditActions(t), "secrets.cert_wait_timeout") != 1 {
		t.Fatalf("audit = %v", f.auditActions(t))
	}
	if len(f.a.certWaits.first) != 0 {
		t.Fatal("a wait that ended must be forgotten")
	}
}

func TestResolveHandlerNeverMakesAnOldAgentWait(t *testing.T) {
	for _, version := range []string{"", "0.12.1"} {
		f, stub := waitFixture(t, version, pendingState(time.Second))
		w := f.call(t, f.depID, stubCertRefs, resolveTestCert)
		if w.Code != http.StatusUnprocessableEntity {
			t.Fatalf("agent %q: status = %d, want 422, never 202", version, w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, "login.example.lan") || !strings.Contains(body, minAgentForCertWait) {
			t.Errorf("agent %q: the message should name the certificate and the agent to update to:\n%s", version, body)
		}
		if stub.asked() != 0 {
			t.Errorf("agent %q: the issuer was asked for a deployment that cannot wait", version)
		}
	}
}

func TestResolveHandlerAsksNothingWhenAnotherReferenceFails(t *testing.T) {
	f, stub := waitFixture(t, minAgentForCertWait, pendingState(time.Second))
	w := f.call(t, f.depID, stubCertRefs+"NOPE: ref+sops://secrets.enc.yaml#/NOT_THERE\n", resolveTestCert)
	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if stub.asked() != 0 {
		t.Fatal("a deployment that fails anyway must not make the issuer issue")
	}
}

func TestResolveHandlerReportsAnIssuerFailure(t *testing.T) {
	f, _ := waitFixture(t, minAgentForCertWait, pendingState(time.Second))
	f.a.resolver = secrets.NewResolver(&stubIssuingProvider{issueErr: errors.New("the certificate issuer refused to issue \"x\": nope")})
	w := f.call(t, f.depID, stubCertRefs, resolveTestCert)
	if w.Code != http.StatusUnprocessableEntity || !strings.Contains(w.Body.String(), "refused to issue") {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body)
	}
	if occurrences(f.auditActions(t), "secrets.resolve_failed") != 1 {
		t.Fatalf("audit = %v", f.auditActions(t))
	}
}

func TestCertWaitTrackerForgetsDeploymentsThatNeverCameBack(t *testing.T) {
	var tr certWaitTracker
	now := time.Now()
	tr.begin("gone", now.Add(-3*certWaitMax))
	if _, isNew := tr.begin("other", now); !isNew {
		t.Fatal("first wait of a deployment must be new")
	}
	if _, ok := tr.first["gone"]; ok {
		t.Fatal("a deployment that left long ago is still remembered")
	}
	if first, isNew := tr.begin("other", now.Add(time.Minute)); isNew || !first.Equal(now) {
		t.Fatalf("second attempt: first=%v new=%v", first, isNew)
	}
}

func TestAWaitingDeploymentShowsItOnTheStackPageAndInTheList(t *testing.T) {
	f, _ := waitFixture(t, minAgentForCertWait, pendingState(time.Second))
	dep, err := f.a.store.GetDeployment(f.depID)
	if err != nil {
		t.Fatal(err)
	}
	if _, waiting := f.a.deploymentWaiting(dep); waiting {
		t.Fatal("a deployment that waits for nothing must not say so")
	}
	if w := f.call(t, f.depID, stubCertRefs, resolveTestCert); w.Code != http.StatusAccepted {
		t.Fatalf("status = %d", w.Code)
	}

	info, waiting := f.a.deploymentWaiting(dep)
	if !waiting || !strings.Contains(info.Message(), "login.example.lan") || !info.GiveUpAt.After(info.Since) {
		t.Fatalf("info = %+v, waiting = %v", info, waiting)
	}

	// the poll target the stack page's script reads
	req := httptest.NewRequest("GET", "/stacks/blog/deployment-status", nil)
	req.SetPathValue("id", "blog")
	rec := httptest.NewRecorder()
	f.a.deploymentStatusHandler(rec, req)
	var got struct {
		Status, Waiting string
	}
	json.Unmarshal(rec.Body.Bytes(), &got)
	if got.Status != "running" || !strings.Contains(got.Waiting, "login.example.lan") {
		t.Fatalf("deployment-status = %s", rec.Body)
	}

	// the stacks list
	class, label := stackState(lastStatusWaiting, 0, 0)
	if class != "warn" || label != "waiting for certificate" {
		t.Fatalf("stackState = %q %q", class, label)
	}
	f.a.vuln = newVulnEngine(f.a, t.TempDir())
	rows, err := f.a.stackRows()
	if err != nil || len(rows) != 1 || rows[0].StateLabel != "waiting for certificate" {
		t.Fatalf("rows = %+v, %v", rows, err)
	}

	// once it goes on, it is "running" again, then done
	f.a.certWaits.end(f.depID)
	if _, waiting := f.a.deploymentWaiting(dep); waiting {
		t.Fatal("a wait that ended must not show")
	}
	rec = httptest.NewRecorder()
	f.a.deploymentStatusHandler(rec, req)
	if strings.Contains(rec.Body.String(), "waiting") {
		t.Fatalf("deployment-status = %s", rec.Body)
	}
}

func TestAFinishedDeploymentNeverShowsAsWaiting(t *testing.T) {
	f, _ := waitFixture(t, minAgentForCertWait, pendingState(time.Second))
	if w := f.call(t, f.depID, stubCertRefs, resolveTestCert); w.Code != http.StatusAccepted {
		t.Fatalf("status = %d", w.Code)
	}
	if err := f.a.store.CompleteDeployment(f.depID, "failed", "agent died"); err != nil {
		t.Fatal(err)
	}
	dep, _ := f.a.store.GetDeployment(f.depID)
	if _, waiting := f.a.deploymentWaiting(dep); waiting {
		t.Fatal("a deployment that is over is not waiting, whatever the tracker still remembers")
	}
}
