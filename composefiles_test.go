package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/identity"
	"github.com/forgelab-me/wharf-server/internal/store"
)

func TestSplitAndNormalizeComposePaths(t *testing.T) {
	cases := []struct {
		in   string
		want []string
		norm string
	}{
		{"docker-compose.yml", []string{"docker-compose.yml"}, "docker-compose.yml"},
		{" a.yaml , deploy/b.yaml ,", []string{"a.yaml", "deploy/b.yaml"}, "a.yaml,deploy/b.yaml"},
		{"", nil, ""},
		{" , ,", nil, ""},
	}
	for _, c := range cases {
		if got := actions.SplitComposePaths(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("actions.SplitComposePaths(%q) = %v, want %v", c.in, got, c.want)
		}
		if got := actions.NormalizeComposePaths(c.in); got != c.norm {
			t.Errorf("actions.NormalizeComposePaths(%q) = %q, want %q", c.in, got, c.norm)
		}
	}
}

func TestValidateComposePaths(t *testing.T) {
	many := make([]string, actions.MaxComposeFiles+1)
	for i := range many {
		many[i] = "f" + string(rune('a'+i)) + ".yaml"
	}
	cases := []struct {
		in      string
		wantErr string // "" = valid
	}{
		{"compose.yaml", ""},
		{"compose.yaml,compose.prod.yaml", ""},
		{"compose.yaml,deploy/override.yaml", ""},
		{"", "can't be empty"},
		{" , ", "can't be empty"},
		{"a.yaml,a.yaml", "listed twice"},
		{"a.yaml,/etc/passwd", "relative"},
		{"a.yaml,../b.yaml", ".."},
		{"a.yaml,-f", `start with "-"`},
		{strings.Join(many, ","), "at most"},
	}
	for _, c := range cases {
		err := actions.ValidateComposePaths(c.in)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%q refused: %v", c.in, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%q: err = %v, want one containing %q", c.in, err, c.wantErr)
		}
	}
}

func TestIgnoredServices(t *testing.T) {
	compose := `
services:
  web:
    image: nginx
  migrate:
    image: app
    labels:
      wharf.ignore: state
  seed:
    image: app
    labels:
      - wharf.ignore=state
      - other=x
  typo:
    image: app
    labels:
      wharf.ignore: yes-please
  plain:
    image: app
    labels:
      wharf.update.policy: auto
`
	got, err := ignoredServices(compose)
	if err != nil || !reflect.DeepEqual(got, []string{"migrate", "seed"}) {
		t.Fatalf("got %v, err %v; an unknown value must not hide a service", got, err)
	}
	if got, _ := ignoredServices("services: {}"); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
	if _, err := ignoredServices("services: [unclosed"); err == nil {
		t.Fatal("a broken document must say so")
	}
}

func TestStackStateLeavesOutIgnoredServices(t *testing.T) {
	stacks := []store.Stack{{ID: "shop", Name: "shop", IgnoredServices: "migrate"}}
	by := map[string][]store.HostContainer{"shop": {
		{HostID: "h1", ContainerID: "c1", Name: "shop-web-1", ServiceName: "web", State: "running", StackID: "shop"},
		{HostID: "h1", ContainerID: "c2", Name: "shop-migrate-1", ServiceName: "migrate", State: "exited", StackID: "shop"},
	}}
	rows := buildStackRows(stacks, by, map[string]string{"shop": "succeeded"},
		func(string) string { return "nas" }, func(string) string { return "" }, nil)
	row := rows[0]
	if row.Running != 1 || row.Total != 1 || row.StateClass != "ok" || row.StateLabel != "running 1/1" {
		t.Fatalf("row = %+v, want the finished job left out of the count", row)
	}
	if len(row.Cards) != 2 {
		t.Fatalf("an ignored container is still shown: %d cards", len(row.Cards))
	}
	for _, c := range row.Cards {
		if c.Ignored != (c.Service == "migrate") {
			t.Errorf("card %s: Ignored = %v", c.Service, c.Ignored)
		}
	}

	// without the label the same containers read as a partial stack
	stacks[0].IgnoredServices = ""
	if row := buildStackRows(stacks, by, nil, func(string) string { return "" }, func(string) string { return "" }, nil)[0]; row.StateLabel != "partial 1/2" {
		t.Fatalf("label = %q", row.StateLabel)
	}
}

func TestSettingTheSourceAcceptsSeveralFilesAndStoresThemTidily(t *testing.T) {
	a := sourceFixture(t)
	w := postSource(a, "traefik", "admin", sourceForm("main", " docker-compose.yml , deploy/prod.yml "))
	if strings.Contains(location(t, w), "error=") {
		t.Fatalf("refused: %s", location(t, w))
	}
	if got := mustGetStack(t, a, "traefik").ComposePath; got != "docker-compose.yml,deploy/prod.yml" {
		t.Fatalf("stored %q", got)
	}
	entries, _ := a.store.ListAudit(1)
	if len(entries) != 1 || !strings.Contains(entries[0].Detail, "docker-compose.yml → docker-compose.yml,deploy/prod.yml") {
		t.Fatalf("audit = %+v", entries)
	}

	// the same list written differently is not a change
	w = postSource(a, "traefik", "admin", sourceForm("main", "docker-compose.yml,deploy/prod.yml"))
	if !strings.Contains(location(t, w), "Source unchanged") {
		t.Fatalf("location = %s", location(t, w))
	}

	for _, bad := range []string{"a.yml,a.yml", "a.yml,../x.yml", ""} {
		w = postSource(a, "traefik", "admin", sourceForm("main", bad))
		if !strings.Contains(location(t, w), "error=") {
			t.Errorf("%q was accepted", bad)
		}
	}
	if got := mustGetStack(t, a, "traefik").ComposePath; got != "docker-compose.yml,deploy/prod.yml" {
		t.Fatalf("a refused edit changed the stack: %q", got)
	}
}

// claimCommand queues a deployment of "blog" for the fixture's host and has the
// agent claim it, returning the response and the deployment's final output.
func claimCommand(t *testing.T, f *resolveFixture, host store.Host) (*httptest.ResponseRecorder, string) {
	t.Helper()
	dep, err := f.a.store.EnqueueDeployment("blog", host.ID, "manual", "up")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "/agent/commands", nil)
	req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: resolveTestCert}}}
	w := httptest.NewRecorder()
	f.a.commandsHandler(w, req)
	got, _ := f.a.store.GetDeployment(dep.ID)
	return w, got.Output
}

func TestCommandsHandlerSendsEveryComposeFileAndGatesOldAgents(t *testing.T) {
	f := newResolveFixture(t)
	st := f.a.store
	host, err := st.GetHostByFingerprint(identity.Fingerprint(resolveTestCert))
	if err != nil {
		t.Fatal(err)
	}
	// the fixture's stack has no repository credential: give it a dedicated SSH key
	if _, err := f.a.keys.GenerateSSHKeypair("blog"); err != nil {
		t.Fatal(err)
	}
	if err := st.UpdateStackSource("blog", "main", "compose.yaml"); err != nil {
		t.Fatal(err)
	}

	// one file: nothing changes, an old agent is fine, and no list is sent
	st.SetHostAgentVersion(host.ID, "0.12.1")
	w, out := claimCommand(t, f, host)
	if strings.Contains(out, "compose files") {
		t.Fatalf("a single file must not be gated: %q", out)
	}
	if w.Code == http.StatusOK {
		var resp map[string]any
		json.Unmarshal(w.Body.Bytes(), &resp)
		if _, has := resp["compose_paths"]; has || resp["compose_path"] != "compose.yaml" {
			t.Fatalf("single-file response = %v", resp)
		}
	}

	// several files
	if err := st.UpdateStackSource("blog", "main", "compose.yaml,compose.prod.yaml"); err != nil {
		t.Fatal(err)
	}
	for _, version := range []string{"0.12.1", "0.13.0", ""} {
		st.SetHostAgentVersion(host.ID, version)
		w, out := claimCommand(t, f, host)
		if w.Code != http.StatusConflict || !strings.Contains(out, "need agent 0.14.0") {
			t.Errorf("agent %q: status %d, output %q, want a refusal", version, w.Code, out)
		}
	}

	st.SetHostAgentVersion(host.ID, minAgentForComposeFiles)
	w, out = claimCommand(t, f, host)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, output %q", w.Code, out)
	}
	var resp struct {
		ComposePath  string   `json:"compose_path"`
		ComposePaths []string `json:"compose_paths"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp.ComposePath != "compose.yaml" || !reflect.DeepEqual(resp.ComposePaths, []string{"compose.yaml", "compose.prod.yaml"}) {
		t.Fatalf("response = %+v", resp)
	}
}

func TestDeploymentResultRecordsAndClearsIgnoredServices(t *testing.T) {
	f := newResolveFixture(t)
	st := f.a.store

	report := func(content string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"status": "succeeded", "output": "ok", "compose_content": content})
		req := httptest.NewRequest("POST", "/agent/deployments/"+f.depID+"/result", bytes.NewReader(body))
		req.SetPathValue("id", f.depID)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: resolveTestCert}}}
		w := httptest.NewRecorder()
		f.a.deploymentResultHandler(w, req)
		if w.Code != http.StatusNoContent {
			t.Fatalf("status %d: %s", w.Code, w.Body)
		}
	}

	report("services:\n  job:\n    build: .\n    labels:\n      wharf.ignore: state\n  app:\n    build: .\n")
	if got, _ := st.GetStack("blog"); got.IgnoredServices != "job" {
		t.Fatalf("ignored = %q, want job", got.IgnoredServices)
	}
	report("services:\n  job:\n    build: .\n  app:\n    build: .\n")
	if got, _ := st.GetStack("blog"); got.IgnoredServices != "" {
		t.Fatalf("ignored = %q: removing the label must hand the service back", got.IgnoredServices)
	}
}
