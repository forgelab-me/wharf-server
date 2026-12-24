package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// conforming calls a route and checks the answer against the contract.
func conforming(t *testing.T, f *apiFixture, operationID, method, path, token string, body any, status int, out any) {
	t.Helper()
	var raw json.RawMessage
	if resp := f.do(t, method, path, token, body, &raw); resp.StatusCode != status {
		t.Fatalf("%s %s = %d %s", method, path, resp.StatusCode, raw)
	}
	contract(t).conforms(t, operationID, raw)
	if out != nil {
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
	}
}

func TestAPIScriptSetsNotificationsAndScanning(t *testing.T) {
	f := newAPIFixture(t)
	var received []string
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received = append(received, string(body))
	}))
	defer hook.Close()
	token := f.patToken(t, "root", store.ScopeNotificationsRead, store.ScopeNotificationsWrite, store.ScopeScansRead, store.ScopeScansWrite)
	url := hook.URL + "/services/T0KEN"

	call := func(method, path string, body any, status int) {
		t.Helper()
		if got, code := errCode(t, f, method, path, token, body); got != status {
			t.Errorf("%s %s = %d %s, want %d", method, path, got, code, status)
		}
	}
	call("POST", "/api/v1/notifications/test", nil, 409)
	call("PUT", "/api/v1/notifications/target", map[string]string{"kind": "slack"}, 400)
	call("PUT", "/api/v1/notifications/target", map[string]string{"kind": "pager", "url": url}, 400)
	call("PUT", "/api/v1/notifications/target", map[string]string{"kind": "slack", "url": url}, 204)
	// no url keeps the stored one
	call("PUT", "/api/v1/notifications/target", map[string]string{"kind": "discord"}, 204)
	call("POST", "/api/v1/notifications/test", nil, 204)
	if len(received) != 1 || !strings.Contains(received[0], `"content"`) {
		t.Errorf("the webhook received %q", received)
	}
	call("PUT", "/api/v1/notifications/alerts", map[string]bool{"oom": true, "heal": true}, 204)

	var settings json.RawMessage
	conforming(t, f, "getNotifications", "GET", "/api/v1/notifications", token, nil, 200, &settings)
	if s := string(settings); strings.Contains(s, "T0KEN") || !strings.Contains(s, `"kind":"discord"`) || !strings.Contains(s, `"oom":true,"unhealthy":false`) {
		t.Errorf("settings = %s", s)
	}
	call("DELETE", "/api/v1/notifications/target", nil, 204)
	call("POST", "/api/v1/notifications/test", nil, 409)

	// Scanning, without the parts that download anything.
	var scanning apiScanning
	conforming(t, f, "getVulnerabilityScanning", "GET", "/api/v1/vulnerability-scanning", token, nil, 200, &scanning)
	if scanning.Enabled || len(scanning.Scanners) == 0 {
		t.Errorf("scanning = %+v", scanning)
	}
	call("PUT", "/api/v1/vulnerability-scanning", map[string]any{"enabled": true, "scanner": "nope"}, 400)
	conforming(t, f, "setVulnerabilityScanning", "PUT", "/api/v1/vulnerability-scanning", token,
		map[string]any{"enabled": false, "scanner": scanning.Scanners[0].Name}, 200, &scanning)
	if scanning.Scanner != scanning.Scanners[0].Name {
		t.Errorf("chosen = %q", scanning.Scanner)
	}
	call("POST", "/api/v1/vulnerability-scanning/scan", nil, 409)
	call("POST", "/api/v1/vulnerability-scanning/threat-intel/refresh", nil, 409)
	conforming(t, f, "setExploitationData", "PUT", "/api/v1/vulnerability-scanning/threat-intel", token, map[string]bool{"enabled": false}, 200, nil)
	call("DELETE", "/api/v1/vulnerability-scanning/data", nil, 204)

	// an operator holds none of this, whatever the token says
	operator := f.patToken(t, "bob", store.ScopeNotificationsRead, store.ScopeScansRead)
	for _, path := range []string{"/api/v1/notifications", "/api/v1/vulnerability-scanning"} {
		if st, _ := errCode(t, f, "GET", path, operator, nil); st != 403 {
			t.Errorf("operator GET %s = %d", path, st)
		}
	}
}

func TestAPIScriptConnectsAStackToASecretProvider(t *testing.T) {
	f := newAPIFixture(t)
	if err := f.a.store.CreateStack(store.Stack{ID: "shop", Name: "shop", SourceType: "git", Branch: "main", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	token := f.patToken(t, "root", store.ScopeSecretProvidersRead, store.ScopeSecretProvidersWrite)
	const base = "/api/v1/secret-providers"

	provider := func(name, address string, creds map[string]string) map[string]any {
		return map[string]any{"type": "vault", "name": name, "settings": map[string]string{"address": address}, "credentials": creds}
	}
	var made apiSecretProvider
	conforming(t, f, "createSecretProvider", "POST", base, token,
		provider("home", "http://127.0.0.1:1", map[string]string{"token": "s3cret-token"}), 201, &made)
	if !made.HasCredentials || made.Settings["kv_version"] != "2" {
		t.Errorf("made = %+v", made)
	}
	path := base + "/" + made.ID

	// the stored token never goes to another address
	if st, code := errCode(t, f, "PUT", path, token, provider("home", "http://elsewhere.example", nil)); st != 400 || code != "invalid_request" {
		t.Errorf("a new address with the old token = %d %s", st, code)
	}
	var saved apiSecretProvider
	conforming(t, f, "updateSecretProvider", "PUT", path, token, provider("house", "http://127.0.0.1:1", nil), 200, &saved)
	if saved.Name != "house" || !saved.HasCredentials {
		t.Errorf("a rename keeps the token: %+v", saved)
	}
	conforming(t, f, "updateSecretProvider", "PUT", path, token,
		provider("house", "http://127.0.0.1:2", map[string]string{"token": "another"}), 200, nil)

	// nobody answers at that address
	if st, code := errCode(t, f, "POST", path+"/test", token, nil); st != 409 || code != "conflict" {
		t.Errorf("test = %d %s", st, code)
	}

	bindings := "/api/v1/stacks/shop/secret-bindings"
	bind := map[string]any{"mode": "shared", "connection_id": made.ID, "prefixes": []string{"apps/shop"}}
	if st, code := errCode(t, f, "PUT", bindings+"/vault", token, bind); st != 204 {
		t.Fatalf("bind = %d %s", st, code)
	}
	var listed json.RawMessage
	conforming(t, f, "listSecretBindings", "GET", bindings, token, nil, 200, &listed)
	if s := string(listed); !strings.Contains(s, `"mode":"shared"`) || !strings.Contains(s, "apps/shop") {
		t.Errorf("bindings = %s", s)
	}
	conforming(t, f, "listSecretProviders", "GET", base, token, nil, 200, &listed)
	if s := string(listed); strings.Contains(s, "another") || !strings.Contains(s, `"used_by":["shop"]`) {
		t.Errorf("providers = %s", s)
	}
	if st, _ := errCode(t, f, "DELETE", path, token, nil); st != 409 {
		t.Errorf("deleting a used connection = %d", st)
	}

	// a connection of the stack's own, held to the same rule
	own := map[string]any{"mode": "separate", "prefixes": []string{"apps/shop"},
		"settings": map[string]string{"address": "http://127.0.0.1:3"}, "credentials": map[string]string{"token": "mine"}}
	if st, code := errCode(t, f, "PUT", bindings+"/vault", token, own); st != 204 {
		t.Fatalf("separate = %d %s", st, code)
	}
	delete(own, "credentials")
	if st, _ := errCode(t, f, "PUT", bindings+"/vault", token, own); st != 204 {
		t.Errorf("the same settings keep the token = %d", st)
	}
	own["settings"] = map[string]string{"address": "http://elsewhere.example"}
	if st, _ := errCode(t, f, "PUT", bindings+"/vault", token, own); st != 400 {
		t.Errorf("other settings without the token = %d", st)
	}

	for _, c := range []struct {
		method, path string
		status       int
	}{
		{"DELETE", bindings + "/vault", 204},
		{"DELETE", bindings + "/vault", 404},
		{"DELETE", path, 204},
		{"DELETE", path, 404},
	} {
		if st, code := errCode(t, f, c.method, c.path, token, nil); st != c.status {
			t.Errorf("%s %s = %d %s, want %d", c.method, c.path, st, code, c.status)
		}
	}
}

func TestAPIScriptSetsUpdatePolicies(t *testing.T) {
	f := newAPIFixture(t)
	st := f.a.store
	c := seedContainer(t, f)
	if err := st.CreateStack(store.Stack{ID: "shop", Name: "shop", Host: c.HostID, SourceType: "git", Branch: "main", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertImagePolicy("shop", "web", "nginx:1"); err != nil {
		t.Fatal(err)
	}
	writer := f.patToken(t, "alice", store.ScopeStacksRead, store.ScopeStacksWrite)
	deployer := f.patToken(t, "alice", store.ScopeStacksRead, store.ScopeStacksWrite, store.ScopeStacksDeploy)
	const policy = "/api/v1/stacks/shop/images/web/policy"

	// an update that applies by itself is a deployment
	if status, code := errCode(t, f, "PUT", policy, writer, map[string]string{"policy": "auto"}); status != 403 || code != "insufficient_scope" {
		t.Errorf("auto without deploy = %d %s", status, code)
	}
	// a refused change changes nothing
	if status, _ := errCode(t, f, "PUT", policy, writer, map[string]string{"policy": "propose", "window": "banana"}); status != 400 {
		t.Errorf("bad window = %d", status)
	}
	if p, _ := f.a.imagePolicyOf("shop", "web"); p.Policy != "pinned" {
		t.Errorf("policy = %q", p.Policy)
	}
	if status, _ := errCode(t, f, "PUT", policy, deployer, map[string]string{"policy": "auto", "block": "worse"}); status != 204 {
		t.Errorf("auto = %d", status)
	}
	var updates struct {
		Images []apiImagePolicy `json:"images"`
	}
	conforming(t, f, "getStackUpdates", "GET", "/api/v1/stacks/shop/updates", writer, nil, 200, &updates)
	if len(updates.Images) != 1 || updates.Images[0].Policy != "auto" || updates.Images[0].Block != "worse" {
		t.Errorf("updates = %+v", updates)
	}

	if err := st.ApplyImageLabels("shop", "web", store.ImageLabels{Policy: "propose"}); err != nil {
		t.Fatal(err)
	}
	if status, _ := errCode(t, f, "PUT", policy, writer, map[string]string{"policy": "pinned"}); status != 409 {
		t.Errorf("a label-managed policy = %d", status)
	}

	const apply = "/api/v1/stacks/shop/images/web/apply"
	if status, code := errCode(t, f, "POST", apply, writer, nil); status != 403 || code != "insufficient_scope" {
		t.Errorf("apply without deploy = %d %s", status, code)
	}
	var queued struct {
		DeploymentID string `json:"deployment_id"`
	}
	if resp := f.do(t, "POST", apply, deployer, nil, &queued); resp.StatusCode != 202 || queued.DeploymentID == "" {
		t.Fatalf("apply = %d %+v", resp.StatusCode, queued)
	}
	// one at a time, certificates included
	for _, path := range []string{apply, "/api/v1/stacks/shop/certificates/apply"} {
		if status, code := errCode(t, f, "POST", path, deployer, nil); status != 409 || code != "conflict" {
			t.Errorf("%s while deploying = %d %s", path, status, code)
		}
	}
	if status, _ := errCode(t, f, "PUT", "/api/v1/stacks/shop/certificates/policy", writer,
		map[string]string{"application": "a", "common_name": "x.example", "policy": "propose"}); status != 404 {
		t.Errorf("an unknown certificate = %d", status)
	}
}
