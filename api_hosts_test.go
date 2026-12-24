package main

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// answer returns a call's status and its raw body, to look for what must not
// be in it.
func (f *apiFixture) answer(t *testing.T, method, path, token string, body any) (int, string) {
	t.Helper()
	var raw json.RawMessage
	resp := f.do(t, method, path, token, body, &raw)
	return resp.StatusCode, string(raw)
}

func (f *apiFixture) expect(t *testing.T, want int, method, path, token string, body any) string {
	t.Helper()
	got, raw := f.answer(t, method, path, token, body)
	if got != want {
		t.Fatalf("%s %s = %d %s, want %d", method, path, got, raw, want)
	}
	return raw
}

func TestAPIScriptPreparesAHostAndItsAccesses(t *testing.T) {
	f := newAPIFixture(t)
	script := f.patToken(t, "root", store.ScopeHostsRead, store.ScopeHostsWrite, store.ScopeGitRead,
		store.ScopeGitWrite, store.ScopeRegistriesRead, store.ScopeRegistriesWrite)
	s := contract(t)
	conforms := func(operationID, raw string) {
		t.Helper()
		s.conforms(t, operationID, json.RawMessage(raw))
	}

	// A token for the agent, which then enrolls on its own door.
	raw := f.expect(t, http.StatusCreated, "POST", "/api/v1/hosts/enrollment-token", script, nil)
	conforms("createEnrollmentToken", raw)
	var enrollment struct {
		Token string `json:"token"`
	}
	json.Unmarshal([]byte(raw), &enrollment)
	if rec := enroll(f.a, []byte("agent-of-box"), enrollment.Token); rec.Code != http.StatusCreated {
		t.Fatalf("enroll = %d %s", rec.Code, rec.Body)
	}
	// Another agent, without a token, waits to be let in.
	if rec := enroll(f.a, []byte("second-agent"), ""); rec.Code != http.StatusCreated {
		t.Fatalf("second enroll = %d", rec.Code)
	}

	var hosts struct {
		Hosts []apiHost `json:"hosts"`
	}
	f.do(t, "GET", "/api/v1/hosts", script, nil, &hosts)
	var connected, pending string
	for _, h := range hosts.Hosts {
		if h.Status == "pending" {
			pending = h.ID
		} else {
			connected = h.ID
		}
	}
	if connected == "" || pending == "" {
		t.Fatalf("hosts = %+v", hosts.Hosts)
	}

	f.expect(t, http.StatusConflict, "POST", "/api/v1/hosts/"+connected+"/reject", script, nil)
	f.expect(t, http.StatusNoContent, "POST", "/api/v1/hosts/"+pending+"/approve", script, nil)
	f.expect(t, http.StatusNoContent, "POST", "/api/v1/hosts/"+connected+"/rename", script, map[string]string{"name": "NAS"})
	f.expect(t, http.StatusNoContent, "POST", "/api/v1/hosts/"+connected+"/address", script, map[string]string{"address": "192.0.2.10"})
	f.expect(t, http.StatusBadRequest, "POST", "/api/v1/hosts/"+connected+"/address", script, map[string]string{"adress": "x"})
	f.expect(t, http.StatusBadRequest, "POST", "/api/v1/hosts/"+connected+"/rename", script, map[string]string{"name": " "})
	f.expect(t, http.StatusNotFound, "POST", "/api/v1/hosts/ghost/approve", script, nil)
	if h, _ := f.a.store.GetHost(connected); h.Name != "NAS" || h.Address != "192.0.2.10" {
		t.Errorf("host = %+v", h)
	}

	// A refused connection leaves nothing, so the name can be used after all.
	f.expect(t, http.StatusBadRequest, "POST", "/api/v1/git-connections", script,
		map[string]string{"name": "Forge", "auth_kind": "ssh_key", "private_key": "not a key"})
	raw = f.expect(t, http.StatusCreated, "POST", "/api/v1/git-connections", script,
		map[string]string{"name": "Forge", "auth_kind": "ssh_key"})
	conforms("createGitConnection", raw)
	if !strings.Contains(raw, "ssh-rsa ") || strings.Contains(raw, "PRIVATE KEY") {
		t.Errorf("created = %s", raw)
	}
	before := raw
	raw = f.expect(t, http.StatusOK, "POST", "/api/v1/git-connections/forge/regenerate-key", script, nil)
	conforms("regenerateGitKey", raw)
	if raw == before {
		t.Error("the key must have changed")
	}
	f.expect(t, http.StatusConflict, "POST", "/api/v1/git-connections", script, map[string]string{"name": "forge", "auth_kind": "ssh_key"})

	f.expect(t, http.StatusCreated, "POST", "/api/v1/git-connections", script,
		map[string]string{"name": "azure", "auth_kind": "http_password", "username": "me", "password": "git-pat-one"})
	f.expect(t, http.StatusNoContent, "PUT", "/api/v1/git-connections/azure/credential", script, map[string]string{"username": "you"})
	if user, password, _ := f.a.keys.ConnectionHTTPCredential("azure"); user != "you" || password != "git-pat-one" {
		t.Errorf("credential = %q %q", user, password)
	}
	f.expect(t, http.StatusNoContent, "POST", "/api/v1/git-connections/azure/rename", script, map[string]string{"name": "Azure DevOps"})
	raw = f.expect(t, http.StatusOK, "GET", "/api/v1/git-connections", script, nil)
	conforms("listGitConnections", raw)
	if !strings.Contains(raw, "Azure DevOps") || strings.Contains(raw, "git-pat-one") {
		t.Errorf("connections = %s", raw)
	}
	f.expect(t, http.StatusNoContent, "DELETE", "/api/v1/git-connections/azure", script, nil)
	f.expect(t, http.StatusNotFound, "DELETE", "/api/v1/git-connections/azure", script, nil)

	f.expect(t, http.StatusBadRequest, "PUT", "/api/v1/registries/ghcr.io", script, map[string]string{"username": "me"})
	f.expect(t, http.StatusNoContent, "PUT", "/api/v1/registries/ghcr.io", script, map[string]string{"username": "me", "password": "reg-pat-one"})
	f.expect(t, http.StatusNoContent, "PUT", "/api/v1/registries/GHCR.io", script, map[string]string{"username": "you"})
	if user, password, _, _ := f.a.keys.RegistryCredential("ghcr.io"); user != "you" || password != "reg-pat-one" {
		t.Errorf("credential = %q %q", user, password)
	}
	raw = f.expect(t, http.StatusOK, "GET", "/api/v1/registries", script, nil)
	conforms("listRegistries", raw)
	if !strings.Contains(raw, `"ghcr.io"`) || strings.Contains(raw, "reg-pat-one") {
		t.Errorf("registries = %s", raw)
	}
	f.expect(t, http.StatusNoContent, "DELETE", "/api/v1/registries/ghcr.io", script, nil)
	f.expect(t, http.StatusNotFound, "DELETE", "/api/v1/registries/ghcr.io", script, nil)

	events, err := f.a.store.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	var done []string
	for _, e := range events {
		if strings.Contains(e.Detail, "pat-one") {
			t.Errorf("a password is in the audit log: %+v", e)
		}
		done = append(done, e.Action)
	}
	for _, action := range []string{"host.enrollment_token", "host.approve", "host.rename", "host.set_address",
		"git_connection.create", "git_connection.regenerate_key", "git_connection.update_credential",
		"git_connection.rename", "git_connection.delete", "registry.set", "registry.delete"} {
		if !slices.Contains(done, action) {
			t.Errorf("%s is not in the audit log", action)
		}
	}
}

// Holding the scope is not enough: the account's role applies, as on the web.
func TestAPIHostAccessesKeepTheWebRoles(t *testing.T) {
	f := newAPIFixture(t)
	operator := f.patToken(t, "alice", store.AllScopes()...)

	for _, call := range []struct{ method, path string }{
		{"POST", "/api/v1/hosts/enrollment-token"},
		{"POST", "/api/v1/git-connections"},
		{"DELETE", "/api/v1/git-connections/x"},
		{"POST", "/api/v1/git-connections/x/rename"},
		{"PUT", "/api/v1/git-connections/x/credential"},
		{"POST", "/api/v1/git-connections/x/regenerate-key"},
		{"GET", "/api/v1/registries"},
		{"PUT", "/api/v1/registries/ghcr.io"},
		{"DELETE", "/api/v1/registries/ghcr.io"},
	} {
		if code, _ := errCode(t, f, call.method, call.path, operator, nil); code != http.StatusForbidden {
			t.Errorf("an operator on %s %s = %d", call.method, call.path, code)
		}
	}
	// What an operator does on the web stays open.
	f.expect(t, http.StatusOK, "GET", "/api/v1/git-connections", operator, nil)
	f.expect(t, http.StatusNotFound, "POST", "/api/v1/hosts/ghost/approve", operator, nil)
}
