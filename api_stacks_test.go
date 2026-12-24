package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// stacksFixture is the API with one approved host and a script's token holding
// everything it takes to run a stack.
func stacksFixture(t *testing.T) (f *apiFixture, hostID, token string) {
	t.Helper()
	f = newAPIFixture(t)
	hostID = seedContainer(t, f).HostID
	if err := f.a.store.ApproveHost(hostID, "root"); err != nil {
		t.Fatal(err)
	}
	return f, hostID, f.patToken(t, "root", store.ScopeStacksRead, store.ScopeStacksWrite, store.ScopeStacksDeploy)
}

// answers calls a route, checks its status and gives back the body.
func (f *apiFixture) answers(t *testing.T, method, path, token string, body any, want int) string {
	t.Helper()
	var raw json.RawMessage
	var out any
	if want != http.StatusNoContent {
		out = &raw
	}
	resp := f.do(t, method, path, token, body, out)
	if resp.StatusCode != want {
		rest, _ := io.ReadAll(resp.Body)
		t.Fatalf("%s %s = %d, want %d: %s%s", method, path, resp.StatusCode, want, raw, rest)
	}
	return string(raw)
}

// agentRuns does what the host's agent does with the next queued deployment.
func agentRuns(t *testing.T, f *apiFixture, hostID string) {
	t.Helper()
	dep, ok, err := f.a.store.ClaimNextDeployment(hostID)
	if err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if err := f.a.store.CompleteDeployment(dep.ID, "succeeded", ""); err != nil {
		t.Fatal(err)
	}
}

// The whole life of a stack, as a script would drive it.
func TestAPIScriptCreatesAndDeploysAStack(t *testing.T) {
	f, host, token := stacksFixture(t)
	stack := map[string]string{
		"name": "Who Am I", "source": "local", "host": host,
		"compose_content": "services: {web: {image: traefik/whoami}}", "secrets": "API_KEY=s3cret-value",
	}
	created := f.answers(t, "POST", "/api/v1/stacks", token, stack, 201)
	if !strings.Contains(created, `"id":"who-am-i"`) || !strings.Contains(created, `"secret_keys":["API_KEY"]`) {
		t.Errorf("created = %s", created)
	}
	f.answers(t, "POST", "/api/v1/stacks", token, stack, 409)

	var queued struct {
		ID string `json:"deployment_id"`
	}
	if resp := f.do(t, "POST", "/api/v1/stacks/who-am-i/deploy", token, nil, &queued); resp.StatusCode != 202 || queued.ID == "" {
		t.Fatalf("deploy = %d %+v", resp.StatusCode, queued)
	}
	if got := f.answers(t, "GET", "/api/v1/deployments/"+queued.ID, token, nil, 200); !strings.Contains(got, `"status":"queued"`) {
		t.Errorf("deployment = %s", got)
	}
	f.answers(t, "DELETE", "/api/v1/stacks/who-am-i", token, nil, 409)
	agentRuns(t, f, host)
	if got := f.answers(t, "GET", "/api/v1/deployments/"+queued.ID, token, nil, 200); !strings.Contains(got, `"status":"succeeded"`) {
		t.Errorf("deployment = %s", got)
	}
	f.answers(t, "DELETE", "/api/v1/stacks/who-am-i", token, nil, 409) // still deployed

	// An edit keeps the former file, which can be put back.
	f.answers(t, "PUT", "/api/v1/stacks/who-am-i/compose", token, map[string]string{"compose_content": "services: {}"}, 204)
	f.answers(t, "PUT", "/api/v1/stacks/who-am-i/compose", token, map[string]string{"composeContent": "misspelt"}, 400)
	var revisions struct {
		Revisions []apiStackRevision `json:"revisions"`
	}
	f.do(t, "GET", "/api/v1/stacks/who-am-i/revisions", token, nil, &revisions)
	if len(revisions.Revisions) != 1 {
		t.Fatalf("revisions = %+v", revisions)
	}
	restore := "/api/v1/stacks/who-am-i/revisions/" + strconv.FormatInt(revisions.Revisions[0].ID, 10) + "/restore"
	f.answers(t, "POST", restore, token, nil, 204)

	// Secrets go in and never come out.
	f.answers(t, "PUT", "/api/v1/stacks/who-am-i/secrets", token, map[string]string{"secrets": "OTHER=hidden-value"}, 204)
	f.answers(t, "PUT", "/api/v1/stacks/who-am-i/secrets", token, map[string]string{"secrets": " "}, 400)
	got := f.answers(t, "GET", "/api/v1/stacks/who-am-i", token, nil, 200)
	if !strings.Contains(got, "traefik/whoami") || !strings.Contains(got, `"secret_keys":["OTHER"]`) || strings.Contains(got, "hidden-value") {
		t.Errorf("stack = %s", got)
	}
	f.answers(t, "DELETE", "/api/v1/stacks/who-am-i/secrets", token, nil, 204)
	f.answers(t, "POST", "/api/v1/stacks/who-am-i/rename", token, map[string]string{"name": "Whoami"}, 204)

	f.answers(t, "POST", "/api/v1/stacks/who-am-i/undeploy", token, nil, 202)
	agentRuns(t, f, host)
	f.answers(t, "DELETE", "/api/v1/stacks/who-am-i", token, nil, 204)
	f.answers(t, "GET", "/api/v1/stacks/who-am-i", token, nil, 404)

	// The journal says what asked.
	events, err := f.a.store.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range events {
		if strings.HasPrefix(e.Action, "stack.") && strings.Contains(e.Detail, "via token script") {
			seen[e.Action] = true
		}
	}
	for _, action := range []string{"create", "deploy", "compose_update", "revision_restore", "secrets_update", "secrets_clear", "rename", "undeploy", "delete"} {
		if !seen["stack."+action] {
			t.Errorf("no audit entry for stack.%s", action)
		}
	}
}

// Writing alone must never make something run.
func TestAPIGitStackWithoutTheDeployScope(t *testing.T) {
	f, _, token := stacksFixture(t)
	writer := f.patToken(t, "alice", store.ScopeStacksWrite)
	stack := map[string]string{
		"name": "site", "source": "git", "repo": "https://bot:token123@git.example.org/me/site.git", "branch": "main", "compose_path": "compose.yaml",
	}

	stack["trigger"] = "webhook"
	f.answers(t, "POST", "/api/v1/stacks", writer, stack, 403)
	stack["trigger"] = "manual"
	created := f.answers(t, "POST", "/api/v1/stacks", writer, stack, 201)
	if strings.Contains(created, "token123") || !strings.Contains(created, `"repo":"https://git.example.org/me/site.git"`) ||
		!strings.Contains(created, `"deploy_key":"ssh-`) || strings.Contains(created, "webhook_secret") {
		t.Errorf("created = %s", created)
	}
	f.answers(t, "POST", "/api/v1/stacks/site/deploy", writer, nil, 403)
	f.answers(t, "POST", "/api/v1/stacks/site/trigger", writer, map[string]string{"trigger": "webhook"}, 403)

	// The secret of the webhook is told once, by the call that turns it on.
	on := f.answers(t, "POST", "/api/v1/stacks/site/trigger", token, map[string]string{"trigger": "webhook"}, 200)
	if !strings.Contains(on, `"webhook_secret":"`) || !strings.Contains(on, `"webhook_path":"/hooks/site"`) {
		t.Errorf("webhook on = %s", on)
	}
	for _, again := range []string{
		f.answers(t, "POST", "/api/v1/stacks/site/trigger", token, map[string]string{"trigger": "webhook"}, 200),
		f.answers(t, "GET", "/api/v1/stacks/site", token, nil, 200),
	} {
		if strings.Contains(again, "webhook_secret") {
			t.Errorf("the secret came back: %s", again)
		}
	}

	// The source is an administrator's, and a triggered stack's one deploys.
	source := map[string]string{"branch": "release", "compose_path": "compose.yaml"}
	f.answers(t, "POST", "/api/v1/stacks/site/source", writer, source, 403) // operator
	f.answers(t, "POST", "/api/v1/stacks/site/source", f.patToken(t, "root", store.ScopeStacksWrite), source, 403)
	f.answers(t, "POST", "/api/v1/stacks/site/source", token, source, 200)

	// Secrets that would be dropped are refused, not taken.
	stack["name"], stack["secrets"] = "dropped", "A=b"
	f.answers(t, "POST", "/api/v1/stacks", writer, stack, 400)
	delete(stack, "secrets")

	// git would read this as an option, and run what it names.
	stack["name"], stack["repo"] = "evil", "--upload-pack=x"
	f.answers(t, "POST", "/api/v1/stacks", writer, stack, 400)
}
