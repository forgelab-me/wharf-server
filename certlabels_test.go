package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTheCertificatePolicyLabelIsReadFromAnyServiceInEitherLabelForm(t *testing.T) {
	for name, tc := range map[string]struct {
		compose, want string
		notes         []string // substrings, one per expected note
	}{
		"a map":                          {"services:\n  traefik:\n    labels:\n      wharf.cert.policy: auto\n", "auto", nil},
		"a list":                         {"services:\n  traefik:\n    labels:\n      - wharf.cert.policy=propose\n      - traefik.enable=true\n", "propose", nil},
		"another service than the first": {"services:\n  a: {image: x}\n  b:\n    labels: {wharf.cert.policy: pinned}\n", "pinned", nil},
		"two services that agree":        {"services:\n  a:\n    labels: {wharf.cert.policy: auto}\n  b:\n    labels: {wharf.cert.policy: auto}\n", "auto", nil},
		"none":                           {"services:\n  a:\n    labels: {traefik.enable: \"true\"}\n", "", nil},
		"no labels at all":               {"services:\n  a: {image: x}\n", "", nil},
		"a value that is not a policy":   {"services:\n  a:\n    labels: {wharf.cert.policy: sometimes}\n", "", []string{`"sometimes" is not pinned, auto or propose`}},
		"a label nobody knows":           {"services:\n  a:\n    labels: {wharf.cert.polcy: auto}\n", "", []string{"wharf.cert.polcy: unknown label"}},
		"a good one beside a typo":       {"services:\n  a:\n    labels: {wharf.cert.policy: auto, wharf.cert.window: x}\n", "auto", []string{"wharf.cert.window: unknown label"}},
		"two services that disagree":     {"services:\n  a:\n    labels: {wharf.cert.policy: auto}\n  b:\n    labels: {wharf.cert.policy: pinned}\n", "", []string{"services disagree (pinned on b; auto on a), so none is used"}},
		"an image label is not this one": {"services:\n  a:\n    labels: {wharf.update.policy: auto}\n", "", nil},
	} {
		got, notes, err := parseCertLabel(tc.compose)
		if err != nil || got != tc.want || len(notes) != len(tc.notes) {
			t.Errorf("%s: %q %v %v, want %q %v", name, got, notes, err, tc.want, tc.notes)
			continue
		}
		for i, n := range tc.notes {
			if !strings.Contains(notes[i], n) {
				t.Errorf("%s: note %d = %q, want it to contain %q", name, i, notes[i], n)
			}
		}
	}
	if _, _, err := parseCertLabel("services: [not a map"); err == nil {
		t.Error("a file that cannot be read says so, so the caller leaves the rows alone")
	}
}

func TestTheLabelTakesTheSettingFromThePageAndLocksIt(t *testing.T) {
	f := certPolicyApp(t)
	trackCert(t, f.a, "web", certApp, certName, "pinned", "c1", certJun27)

	f.a.applyCertLabels("web", "services:\n  traefik:\n    labels:\n      wharf.cert.policy: auto\n")
	row := certRow(t, f.a, "web")
	if row.Policy != "auto" || !row.IsManaged("policy") || row.LabelsNote != "" {
		t.Fatalf("the label wins and locks the setting: %+v", row)
	}
	// the page cannot change what the file owns, and says where to change it
	w := postCertPolicy(f, "web", url.Values{"application": {certApp}, "common_name": {certName}, "policy": {"pinned"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "wharf.cert.policy") {
		t.Errorf("a locked setting: %d %s", w.Code, w.Body.String())
	}
	if certRow(t, f.a, "web").Policy != "auto" {
		t.Error("and it stays what the file says")
	}

	// the file changes its mind: the next deployment follows
	f.a.applyCertLabels("web", "services:\n  traefik:\n    labels:\n      wharf.cert.policy: propose\n")
	if row := certRow(t, f.a, "web"); row.Policy != "propose" || !row.IsManaged("policy") {
		t.Errorf("a new value: %+v", row)
	}

	// the label goes: the setting is the page's again, with the value it last had
	f.a.applyCertLabels("web", "services:\n  traefik:\n    image: traefik\n")
	row = certRow(t, f.a, "web")
	if row.Policy != "propose" || row.IsManaged("policy") {
		t.Errorf("handed back: %+v", row)
	}
	if w := postCertPolicy(f, "web", url.Values{"application": {certApp}, "common_name": {certName}, "policy": {"pinned"}}); w.Code != http.StatusSeeOther || certRow(t, f.a, "web").Policy != "pinned" {
		t.Errorf("the page may change it again: %d", w.Code)
	}
}

func TestALabelThatCannotBeUsedChangesNothingAndSaysWhy(t *testing.T) {
	f := certPolicyApp(t)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)

	f.a.applyCertLabels("web", "services:\n  a:\n    labels: {wharf.cert.policy: sometimes}\n")
	row := certRow(t, f.a, "web")
	if row.Policy != "auto" || row.IsManaged("policy") || !strings.Contains(row.LabelsNote, "sometimes") {
		t.Errorf("a typo must neither lock nor change anything: %+v", row)
	}
	// a compose file that cannot be read leaves the rows exactly as they were
	f.a.applyCertLabels("web", "services: [not a map")
	if row2 := certRow(t, f.a, "web"); row2.LabelsNote != row.LabelsNote || row2.Policy != "auto" {
		t.Errorf("unreadable: %+v", row2)
	}
	// and the note goes away with the typo
	f.a.applyCertLabels("web", "services:\n  a:\n    image: x\n")
	if row := certRow(t, f.a, "web"); row.LabelsNote != "" {
		t.Errorf("the note is not kept: %+v", row)
	}
}

func TestPinningByLabelForgetsWhatTheChecksFoundAndOnlyThisStackIsTouched(t *testing.T) {
	f := certPolicyApp(t)
	addGitStack(t, f.a, "other", "cm1", certApp)
	trackCert(t, f.a, "web", certApp, certName, "auto", "c1", certJun27)
	trackCert(t, f.a, "other", certApp, certName, "auto", "c1", certJun27)
	if err := f.a.store.SetCertAvailable("web", certApp, certName, "c2", certJun27.AddDate(1, 0, 0)); err != nil {
		t.Fatal(err)
	}

	f.a.applyCertLabels("web", "services:\n  a:\n    labels: {wharf.cert.policy: pinned}\n")
	row := certRow(t, f.a, "web")
	if row.Policy != "pinned" || row.AvailableID != "" || row.CheckedAt != "" {
		t.Errorf("pinned by label is pinned like on the page: %+v", row)
	}
	if o := certRow(t, f.a, "other"); o.Policy != "auto" || o.IsManaged("policy") {
		t.Errorf("another stack is not touched: %+v", o)
	}
}

func TestTheStackPageShowsALockedSelectorAndTheNote(t *testing.T) {
	f := certPolicyApp(t)
	trackCert(t, f.a, "web", certApp, certName, "pinned", "c1", certJun27)

	page := func() string {
		return get(f.a.stackViewHandler, "/stacks/web", map[string]string{"id": "web"}).Body.String()
	}
	if p := page(); strings.Contains(p, "set by the compose file") || strings.Contains(p, "Defined by the compose file (wharf.cert.policy)") {
		t.Error("nothing is locked before a label")
	}
	f.a.applyCertLabels("web", "services:\n  a:\n    labels: {wharf.cert.policy: auto, wharf.cert.x: 1}\n")
	p := page()
	for _, want := range []string{"set by the compose file", "Defined by the compose file (wharf.cert.policy)", "wharf.cert.x: unknown label"} {
		if !strings.Contains(p, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
}

// The whole path: a deployment that succeeds reads the refs, creates the rows,
// and then the label of its compose file applies to them.
func TestADeploymentThatSucceedsAppliesTheLabelToTheCertificatesItRead(t *testing.T) {
	f := newCertFlow(t)
	f.api.set(certApp, activeCert("c1", certName, certJun27))
	compose := "services:\n  traefik:\n    image: traefik:v3\n    labels:\n      wharf.cert.policy: auto\n"

	report := func(depID, status, composeContent string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"status": status, "output": "", "compose_content": composeContent})
		req := httptest.NewRequest("POST", "/agent/deployments/"+depID+"/result", bytes.NewReader(body))
		req.SetPathValue("id", depID)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: resolveTestCert}}}
		w := httptest.NewRecorder()
		f.a.deploymentResultHandler(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("result: %d %s", w.Code, w.Body)
		}
	}

	dep := f.deploy(t)
	if w := f.resolve(t, dep, certRefs("cert", "key")); w.Code != http.StatusOK {
		t.Fatalf("resolve: %d %s", w.Code, w.Body)
	}
	report(dep, "failed", compose)
	if rows := f.rows(t); len(rows) != 0 {
		t.Fatalf("a failed deployment leaves nothing: %+v", rows)
	}

	dep = f.deploy(t)
	f.resolve(t, dep, certRefs("cert", "key"))
	report(dep, "succeeded", compose)
	rows := f.rows(t)
	if len(rows) != 1 || rows[0].Policy != "auto" || !rows[0].IsManaged("policy") {
		t.Fatalf("the first deployment already follows the label: %+v", rows)
	}

	// a deployment without the label gives the setting back, keeping the value
	dep = f.deploy(t)
	f.resolve(t, dep, certRefs("cert", "key"))
	report(dep, "succeeded", "services:\n  traefik:\n    image: traefik:v3\n")
	if rows := f.rows(t); rows[0].Policy != "auto" || rows[0].IsManaged("policy") {
		t.Errorf("handed back: %+v", rows[0])
	}
}
