package main

import (
	"runtime"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

const (
	gateApplied = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	gateLatest  = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// gateFixture is a stack with one "auto" policy that holds back a worse image,
// scanning on, and the scan engine's start replaced by a counter.
func gateFixture(t *testing.T) (a *app, policy func() store.ImagePolicy, scansStarted *int) {
	t.Helper()
	a = auditApp(t)
	a.vuln = newVulnEngine(a, t.TempDir())
	if err := a.store.SetVulnSettingsChoice(true, "trivy"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.CreateStack(store.Stack{ID: "web", Name: "web", SourceType: "git", Branch: "main", Trigger: "manual", Host: "h1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.store.UpsertImagePolicy("web", "nginx", "nginx:1.27"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetImagePolicy("web", "nginx", "auto"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetImageBlockMode("web", "nginx", "worse"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetAppliedDigest("web", "nginx", gateApplied); err != nil {
		t.Fatal(err)
	}

	started := 0
	scansStarted = &started
	old := startGateScan
	startGateScan = func(*app) { started++ }
	t.Cleanup(func() { startGateScan = old })

	policy = func() store.ImagePolicy {
		ps, _ := a.store.ListImagePoliciesForStack("web")
		return ps[0]
	}
	return a, policy, scansStarted
}

func putScan(t *testing.T, a *app, digest string, fixableCritical, fixableHigh int) {
	t.Helper()
	if err := a.store.UpsertImageScan(store.ImageScan{
		Scanner: "trivy", Digest: digest, Platform: "linux/" + runtime.GOARCH, Status: "ok",
		FixableCritical: fixableCritical, FixableHigh: fixableHigh,
	}); err != nil {
		t.Fatal(err)
	}
}

func gateAuditActions(a *app) []string {
	entries, _ := a.store.ListAudit(50)
	var out []string
	for _, e := range entries {
		out = append(out, e.Action)
	}
	return out
}

func TestTheGateHoldsBackAWorseImageOnceAndLetsABetterOneThrough(t *testing.T) {
	a, policy, started := gateFixture(t)
	putScan(t, a, gateApplied, 0, 1)
	putScan(t, a, gateLatest, 2, 1)

	if updateGateAllows(a, policy(), gateLatest) {
		t.Fatal("a worse image must be held back")
	}
	p := policy()
	if p.BlockedDigest != gateLatest || !strings.Contains(p.BlockedReason, "fixable critical 0 → 2") {
		t.Errorf("the block is recorded with its reason: %+v", p)
	}
	if *started != 0 {
		t.Error("nothing to scan: both images already have a result")
	}

	// the next pass says nothing more about the same digest
	if updateGateAllows(a, policy(), gateLatest) {
		t.Fatal("still held back")
	}
	blocked := 0
	for _, act := range gateAuditActions(a) {
		if act == "stack.image_update_blocked" {
			blocked++
		}
	}
	if blocked != 1 {
		t.Errorf("one block, one audit line, got %d: %v", blocked, gateAuditActions(a))
	}

	// the same policy, a new digest that is no worse: through, and the block is forgotten
	const better = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	putScan(t, a, better, 0, 1)
	if !updateGateAllows(a, policy(), better) {
		t.Fatal("an image no worse than the running one goes through")
	}
	if policy().BlockedDigest != "" {
		t.Error("a block that no longer applies is cleared")
	}
}

func TestTheGateWaitsForAMissingScanAndStartsOne(t *testing.T) {
	a, policy, started := gateFixture(t)
	putScan(t, a, gateApplied, 0, 0)

	if updateGateAllows(a, policy(), gateLatest) {
		t.Fatal("an update that has not been scanned is not applied yet")
	}
	if *started != 1 {
		t.Errorf("the missing scan is started, got %d start(s)", *started)
	}
	if policy().BlockedDigest != "" {
		t.Error("waiting is not a block")
	}
}

func TestTheGateFailsOpenWithoutAScanner(t *testing.T) {
	a, policy, _ := gateFixture(t)
	if err := a.store.SetVulnSettingsChoice(false, "trivy"); err != nil {
		t.Fatal(err)
	}
	if !updateGateAllows(a, policy(), gateLatest) {
		t.Fatal("scanning off: the update goes through")
	}
	found := false
	for _, act := range gateAuditActions(a) {
		found = found || act == "stack.image_update_ungated"
	}
	if !found {
		t.Errorf("and the audit log says the gate could not judge: %v", gateAuditActions(a))
	}
	// said once, not at every pass
	updateGateAllows(a, policy(), gateLatest)
	n := 0
	for _, act := range gateAuditActions(a) {
		if act == "stack.image_update_ungated" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("one line per digest, got %d", n)
	}
}

func TestAPolicyWithoutTheGateIsNeverHeldBack(t *testing.T) {
	a, policy, started := gateFixture(t)
	if err := a.store.SetImageBlockMode("web", "nginx", "never"); err != nil {
		t.Fatal(err)
	}
	putScan(t, a, gateApplied, 0, 0)
	putScan(t, a, gateLatest, 9, 9)
	if !updateGateAllows(a, policy(), gateLatest) || *started != 0 {
		t.Error("gate off: no check, no scan")
	}
}

func TestApplyingTheDigestClearsItsBlock(t *testing.T) {
	a, policy, _ := gateFixture(t)
	if _, err := a.store.SetImageBlocked("web", "nginx", gateLatest, "worse"); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SetAppliedDigest("web", "nginx", gateLatest); err != nil {
		t.Fatal(err)
	}
	if p := policy(); p.BlockedDigest != "" || p.BlockedReason != "" {
		t.Errorf("once applied, it is no longer held back: %+v", p)
	}
}

func TestComposeLabelsOwnTheirSettingsAndReleaseThemWhenRemoved(t *testing.T) {
	a, policy, _ := gateFixture(t)

	err := a.store.ApplyImageLabels("web", "nginx", store.ImageLabels{Policy: "propose", Window: "02:00-05:00", Block: "never"})
	if err != nil {
		t.Fatal(err)
	}
	p := policy()
	if p.Policy != "propose" || p.Window != "02:00-05:00" || p.BlockMode != "never" {
		t.Errorf("the labels set the values: %+v", p)
	}
	if !p.IsManaged("policy") || !p.IsManaged("window") || !p.IsManaged("block") {
		t.Errorf("and own them: %q", p.Managed)
	}

	// the window label disappears: the value stays, the lock goes
	if err := a.store.ApplyImageLabels("web", "nginx", store.ImageLabels{Policy: "propose", Block: "never", Note: "oops"}); err != nil {
		t.Fatal(err)
	}
	p = policy()
	if p.Window != "02:00-05:00" || p.IsManaged("window") || !p.IsManaged("policy") {
		t.Errorf("removed label: value kept, no longer managed: %+v", p)
	}
	if p.LabelsNote != "oops" {
		t.Errorf("the note is kept for the page: %q", p.LabelsNote)
	}

	// no label at all: everything is the UI's again
	if err := a.store.ApplyImageLabels("web", "nginx", store.ImageLabels{}); err != nil {
		t.Fatal(err)
	}
	if p = policy(); p.Managed != "" || p.LabelsNote != "" {
		t.Errorf("nothing managed, no stale note: %+v", p)
	}
}
