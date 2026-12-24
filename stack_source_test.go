package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// A Git stack's source -- branch and compose file path -- is editable from its
// page. What these tests hold on to: it is checked like nothing else a form
// sends to a git command, it never redeploys, a local stack has none to edit,
// the audit log says what changed without the repository URL, and the poller
// does not skip a deploy because of the old branch's HEAD.

const sourceTestRepo = "https://ci-user:tok3n-in-url@git.example.invalid/org/infra.git"

// sourceFixture is a Git stack "traefik" (polling, already checked once, at
// sha "old-head") and a local stack "notes".
func sourceFixture(t *testing.T) *app {
	t.Helper()
	a := newVulnFixture(t).a
	a.tunnels = newTunnelRegistry()
	a.resolver = secrets.NewResolver(secrets.SOPSProvider()) // the page lists the stack's secret providers
	for _, st := range []store.Stack{
		{ID: "traefik", Name: "traefik", SourceType: "git", Repo: sourceTestRepo, Branch: "main", ComposePath: "docker-compose.yml",
			Host: "h1", Trigger: "polling", PollSchedule: "*/5 * * * *", SSHPublicKey: "ssh-ed25519 AAAA", PublicKey: "age1xyz", WebhookSecret: "hook"},
		{ID: "notes", Name: "notes", SourceType: "local", Host: "h1", Trigger: "manual", ComposeContent: "services: {}"},
	} {
		if err := a.store.CreateStack(st); err != nil {
			t.Fatal(err)
		}
	}
	if applied, err := a.store.RecordPoll("traefik", "main", "docker-compose.yml", "old-head"); err != nil || !applied {
		t.Fatalf("seed poll: applied=%v err=%v", applied, err)
	}
	return a
}

// postSource drives POST /stacks/{id}/source the way the router does: behind
// requireAdmin, with the session's role and username in the request context.
func postSource(a *app, id, role string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/stacks/"+id+"/source", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("id", id)
	ctx := context.WithValue(req.Context(), roleCtxKey, role)
	ctx = context.WithValue(ctx, usernameCtxKey, "alice")
	w := httptest.NewRecorder()
	requireAdmin(a.setStackSourceHandler)(w, req.WithContext(ctx))
	return w
}

func sourceForm(branch, path string) url.Values {
	return url.Values{"branch": {branch}, "compose_path": {path}}
}

// location is the redirect target with its query decoded, to read the banner.
func location(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	loc, err := url.QueryUnescape(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("unescape %q: %v", w.Header().Get("Location"), err)
	}
	return loc
}

func mustGetStack(t *testing.T, a *app, id string) store.Stack {
	t.Helper()
	st, err := a.store.GetStack(id)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// sameStack compares whole stacks (a Stack holds a slice, so no ==).
func sameStack(a, b store.Stack) bool { return reflect.DeepEqual(a, b) }

func TestChangingTheSourceKeepsTheStackAndDeploysNothing(t *testing.T) {
	a := sourceFixture(t)
	before := mustGetStack(t, a, "traefik")

	w := postSource(a, "traefik", "admin", sourceForm("  release/2  ", "deploy/traefik.yml"))
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(location(t, w), "/stacks/traefik?saved=1") || strings.Contains(location(t, w), "error=") {
		t.Fatalf("a saved source goes back to the stack's page: %d %s", w.Code, location(t, w))
	}

	got := mustGetStack(t, a, "traefik")
	if got.Branch != "release/2" || got.ComposePath != "deploy/traefik.yml" {
		t.Errorf("source = %q %q, want the new values, trimmed", got.Branch, got.ComposePath)
	}
	// everything else a delete-and-recreate used to lose, and everything the form never carries
	want := before
	want.Branch, want.ComposePath = got.Branch, got.ComposePath
	want.LastPolledSHA, want.LastPolledAt, want.SourceChanged = "", "", true
	if !sameStack(got, want) {
		t.Errorf("only the source and the polling state change:\n got %+v\nwant %+v", got, want)
	}
	if got.Repo != sourceTestRepo || got.SSHPublicKey != "ssh-ed25519 AAAA" || got.PublicKey != "age1xyz" || got.Trigger != "polling" || got.WebhookSecret != "hook" {
		t.Errorf("repository, keys and trigger are untouched: %+v", got)
	}
	if dep, ok, _ := a.store.LatestDeploymentForStack("traefik"); ok {
		t.Errorf("saving a source must not deploy: %+v", dep)
	}
}

func TestChangingTheSourceIsAuditedWithoutTheRepositoryURL(t *testing.T) {
	a := sourceFixture(t)

	postSource(a, "traefik", "admin", sourceForm("release", "docker-compose.yml"))
	entries, _ := a.store.ListAudit(10)
	if len(entries) != 1 {
		t.Fatalf("one change, one entry: %+v", entries)
	}
	e := entries[0]
	if e.Username != "alice" || e.Action != "stack.source_update" || e.Target != "traefik" {
		t.Errorf("entry = %+v", e)
	}
	if e.Detail != "branch main → release, path docker-compose.yml (unchanged)" {
		t.Errorf("detail = %q", e.Detail)
	}

	postSource(a, "traefik", "admin", sourceForm("release", "deploy/compose.yml"))
	entries, _ = a.store.ListAudit(10)
	if len(entries) != 2 || entries[0].Detail != "branch release (unchanged), path docker-compose.yml → deploy/compose.yml" {
		t.Errorf("the path alone: %+v", entries)
	}
	for _, e := range entries {
		for _, secret := range []string{"tok3n", "ci-user", "git.example.invalid"} {
			if strings.Contains(e.Detail+e.Target+e.Action, secret) {
				t.Errorf("the audit log carries %q: %+v", secret, e)
			}
		}
	}
}

func TestSavingTheSameSourceChangesNothing(t *testing.T) {
	a := sourceFixture(t)
	before := mustGetStack(t, a, "traefik")

	w := postSource(a, "traefik", "admin", sourceForm("main", "docker-compose.yml"))
	if !strings.Contains(location(t, w), "saved=1") || !strings.Contains(location(t, w), "Source unchanged") {
		t.Errorf("a save that changes nothing says so: %s", location(t, w))
	}
	if got := mustGetStack(t, a, "traefik"); !sameStack(got, before) {
		t.Errorf("the polling state and the flag are not reset by a no-op:\n got %+v\nwant %+v", got, before)
	}
	if entries, _ := a.store.ListAudit(10); len(entries) != 0 {
		t.Errorf("a no-op is not audited: %+v", entries)
	}
}

func TestALocalStackHasNoSourceToChange(t *testing.T) {
	a := sourceFixture(t)

	w := postSource(a, "notes", "admin", sourceForm("main", "compose.yml"))
	if !strings.Contains(location(t, w), "error=") || !strings.Contains(location(t, w), "only a Git stack") {
		t.Fatalf("a local stack is refused with the reason: %d %s", w.Code, location(t, w))
	}
	if got := mustGetStack(t, a, "notes"); got.Branch != "" || got.ComposePath != "" || got.SourceChanged {
		t.Errorf("a local stack is left alone: %+v", got)
	}
	if entries, _ := a.store.ListAudit(10); len(entries) != 0 {
		t.Errorf("a refused change is not audited: %+v", entries)
	}
}

func TestChangingTheSourceOfAnUnknownStackIsNotFound(t *testing.T) {
	a := sourceFixture(t)
	if w := postSource(a, "ghost", "admin", sourceForm("main", "compose.yml")); w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

func TestOnlyAnAdminChangesTheSource(t *testing.T) {
	a := sourceFixture(t)
	before := mustGetStack(t, a, "traefik")

	w := postSource(a, "traefik", "operator", sourceForm("release", "other.yml"))
	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 for an operator", w.Code)
	}
	if got := mustGetStack(t, a, "traefik"); !sameStack(got, before) {
		t.Errorf("a refused request changes nothing: %+v", got)
	}
}

func TestAnInvalidSourceIsRefusedAndNothingIsSaved(t *testing.T) {
	a := sourceFixture(t)
	before := mustGetStack(t, a, "traefik")

	for _, tc := range []struct{ branch, path, msg string }{
		{"", "docker-compose.yml", "branch can't be empty"},
		{"   ", "docker-compose.yml", "branch can't be empty"},
		{"--upload-pack=touch /tmp/x", "docker-compose.yml", `can't start with "-"`},
		{"feature branch", "docker-compose.yml", "can't contain spaces"},
		{"main", "", "compose file path can't be empty"},
		{"main", "../../etc/passwd", "can't leave the repository"},
		{"main", "/etc/passwd", "relative to the repository root"},
		{"main", "-f", `can't start with "-"`},
	} {
		w := postSource(a, "traefik", "admin", sourceForm(tc.branch, tc.path))
		loc := location(t, w)
		if w.Code != http.StatusSeeOther || !strings.Contains(loc, "error=") || !strings.Contains(loc, tc.msg) {
			t.Errorf("%q %q: want a refusal mentioning %q, got %d %s", tc.branch, tc.path, tc.msg, w.Code, loc)
		}
	}
	if got := mustGetStack(t, a, "traefik"); !sameStack(got, before) {
		t.Errorf("a refused source changes nothing: %+v", got)
	}
	if entries, _ := a.store.ListAudit(10); len(entries) != 0 {
		t.Errorf("a refused change is not audited: %+v", entries)
	}
}

func TestValidateGitSource(t *testing.T) {
	for _, ok := range [][2]string{
		{"main", "docker-compose.yml"},
		{"release/2.1", "compose.yaml"},
		{"feature/ÉTÉ-2026", "deploy/prod/compose.yml"},
		{"v1.2.3", "./compose.yml"},
		{"fix_login", "stacks/traefik/docker-compose.traefik.yml"},
		{"a", "a"},
	} {
		if err := actions.ValidateGitSource(ok[0], ok[1]); err != nil {
			t.Errorf("%q %q should be accepted: %v", ok[0], ok[1], err)
		}
	}

	for _, branch := range []string{
		"", "@", "-x", "--upload-pack=x", "/main", "main/", "feat//x", "main.", "a..b", "a@{b", "a b", "a\tb", "a\nb", "a\x7fb",
		"a~b", "a^b", "a:b", "a?b", "a*b", "a[b", `a\b`, ".hidden", "feat/.hidden", "x.lock", "feat/x.lock/y", strings.Repeat("a", 256),
	} {
		if err := actions.ValidateGitSource(branch, "compose.yml"); err == nil {
			t.Errorf("branch %q should be refused", branch)
		}
	}

	for _, path := range []string{
		"", ".", "..", "../compose.yml", "a/../../compose.yml", "a/..", "/compose.yml", "-", "-f", "dir/", "a//b.yml",
		`dir\compose.yml`, "a\x00b", "a\nb", strings.Repeat("a", 1025),
	} {
		if err := actions.ValidateGitSource("main", path); err == nil {
			t.Errorf("path %q should be refused", path)
		}
	}
}

// What the poller remembers is the head of the branch it asked about. After the
// source changes, that head means nothing: the next check must deploy even when
// the new branch resolves to the same commit, and must not mistake the reset
// state for a brand-new stack's baseline check.
func TestAPollAfterASourceChangeDeploys(t *testing.T) {
	a := sourceFixture(t)
	postSource(a, "traefik", "admin", sourceForm("staging", "docker-compose.yml"))
	st := mustGetStack(t, a, "traefik")

	if !pollShouldDeploy(st, "old-head") {
		t.Error("the new branch sits on the commit the old one was seen at: it still has to deploy")
	}
	if !pollShouldDeploy(st, "new-head") {
		t.Error("a different commit deploys, and not as a first check that only records a baseline")
	}

	// the check that deployed it ends the pending change
	applied, err := a.store.RecordPoll(st.ID, st.Branch, st.ComposePath, "new-head")
	if err != nil || !applied {
		t.Fatalf("record poll: applied=%v err=%v", applied, err)
	}
	st = mustGetStack(t, a, "traefik")
	if st.SourceChanged || st.LastPolledSHA != "new-head" || st.LastPolledAt == "" {
		t.Errorf("after the check: %+v", st)
	}
	if pollShouldDeploy(st, "new-head") {
		t.Error("the next check of an unmoved branch does not deploy again")
	}
	if !pollShouldDeploy(st, "newer-head") {
		t.Error("a commit pushed since does")
	}
}

func TestPollShouldDeploy(t *testing.T) {
	for _, tc := range []struct {
		name string
		st   store.Stack
		sha  string
		want bool
	}{
		{"first check of a new stack only records a baseline", store.Stack{}, "abc", false},
		{"unmoved branch", store.Stack{LastPolledSHA: "abc"}, "abc", false},
		{"moved branch", store.Stack{LastPolledSHA: "abc"}, "def", true},
		{"changed source, unmoved sha", store.Stack{LastPolledSHA: "abc", SourceChanged: true}, "abc", true},
		{"changed source, no baseline", store.Stack{SourceChanged: true}, "abc", true},
	} {
		if got := pollShouldDeploy(tc.st, tc.sha); got != tc.want {
			t.Errorf("%s: pollShouldDeploy = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestStackPageOffersTheSourceFormToAdminsOnly(t *testing.T) {
	a := sourceFixture(t)
	target := "/stacks/traefik"
	page := func(role string) string {
		req := httptest.NewRequest("GET", target, nil)
		req.SetPathValue("id", "traefik")
		w := httptest.NewRecorder()
		a.stackViewHandler(w, req.WithContext(context.WithValue(req.Context(), roleCtxKey, role)))
		if w.Code != 200 {
			t.Fatalf("stack page as %s: %d\n%.400s", role, w.Code, w.Body.String())
		}
		return w.Body.String()
	}

	admin := page("admin")
	for _, want := range []string{`action="/stacks/traefik/source"`, `name="branch" form="source-form" value="main"`, `name="compose_path" form="source-form" value="docker-compose.yml"`, "doesn't redeploy"} {
		if !strings.Contains(admin, want) {
			t.Errorf("the admin's page has no %q", want)
		}
	}
	if strings.Contains(admin, "Source changed") {
		t.Error("nothing is pending yet")
	}

	operator := page("operator")
	if strings.Contains(operator, `/stacks/traefik/source`) || strings.Contains(operator, `name="branch"`) {
		t.Error("an operator sees the branch and path, but no form to change them")
	}
	if !strings.Contains(operator, "docker-compose.yml") {
		t.Error("the operator still sees the compose file path")
	}

	postSource(a, "traefik", "admin", sourceForm("release", "docker-compose.yml"))
	for _, role := range []string{"admin", "operator"} {
		if !strings.Contains(page(role), "Source changed — not deployed yet") {
			t.Errorf("the %s is told the new source is not deployed yet", role)
		}
	}

	// a deployment ends the notice
	if _, err := a.store.EnqueueDeployment("traefik", "h1", "manual", "up"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(page("admin"), "Source changed") {
		t.Error("the notice goes once a deployment is queued")
	}
}

func TestLocalStackPageHasNoSourceForm(t *testing.T) {
	a := sourceFixture(t)
	req := httptest.NewRequest("GET", "/stacks/notes", nil)
	req.SetPathValue("id", "notes")
	w := httptest.NewRecorder()
	a.stackViewHandler(w, req.WithContext(context.WithValue(req.Context(), roleCtxKey, "admin")))
	if w.Code != 200 || strings.Contains(w.Body.String(), `/stacks/notes/source`) || strings.Contains(w.Body.String(), `name="branch"`) {
		t.Errorf("a local stack's page: %d, source form present", w.Code)
	}
}

// createStack drives POST /stacks like the new-stack form: a Git stack with a
// dedicated key, manual trigger.
func createStack(a *app, name, source, branch, path string) *httptest.ResponseRecorder {
	return postPath(a.createStackHandler, "/stacks", url.Values{
		"name": {name}, "source": {source}, "repo": {"git@example.invalid:org/x.git"}, "branch": {branch}, "compose_path": {path},
		"trigger": {"manual"}, "compose_content": {"services: {}"},
	}, nil)
}

func TestCreatingAGitStackChecksItsSource(t *testing.T) {
	a := sourceFixture(t)

	for i, tc := range []struct{ branch, path string }{
		{"", "docker-compose.yml"},
		{"--upload-pack=x", "docker-compose.yml"},
		{"main", ""},
		{"main", "../compose.yml"},
	} {
		name := "bad-" + string(rune('a'+i))
		w := createStack(a, name, "git", tc.branch, tc.path)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%q %q: status = %d, want 400", tc.branch, tc.path, w.Code)
		}
		if _, err := a.store.GetStack(name); err == nil {
			t.Errorf("%q %q: the stack must not be created", tc.branch, tc.path)
		}
	}

	w := createStack(a, "padded", "git", "  release  ", " deploy/compose.yml ")
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/stacks/padded" {
		t.Fatalf("a valid source creates the stack: %d %s", w.Code, w.Body.String())
	}
	if got := mustGetStack(t, a, "padded"); got.Branch != "release" || got.ComposePath != "deploy/compose.yml" || got.SourceChanged {
		t.Errorf("stored trimmed, and a new stack has no pending change: %+v", got)
	}
}

// A local stack posts the form's hidden Git fields too; they mean nothing to it
// and must not stop it being created.
func TestCreatingALocalStackIgnoresTheGitFields(t *testing.T) {
	a := sourceFixture(t)
	if w := createStack(a, "scratch", "local", "-nonsense", "../x"); w.Code != http.StatusSeeOther {
		t.Fatalf("a local stack: %d %s", w.Code, w.Body.String())
	}
	if got := mustGetStack(t, a, "scratch"); got.SourceType != "local" {
		t.Errorf("stack = %+v", got)
	}
}

// Editing the source of a stack and creating one with it answer the same way:
// a value one accepts is a value the other accepts.
func TestCreatingAndEditingAcceptTheSameSources(t *testing.T) {
	a := sourceFixture(t)
	n := 0
	for _, tc := range []struct{ branch, path string }{
		{"main", "docker-compose.yml"}, {"release/2.1", "deploy/compose.yaml"}, {"feature/ÉTÉ", "./compose.yml"},
		{"", "compose.yml"}, {"-x", "compose.yml"}, {"a b", "compose.yml"}, {"a..b", "compose.yml"}, {"x.lock", "compose.yml"},
		{"main", ""}, {"main", "/abs.yml"}, {"main", "a/../../b.yml"}, {"main", "dir/"}, {"main", `a\b.yml`},
	} {
		n++
		name := "twin-" + string(rune('a'+n))
		created := createStack(a, name, "git", tc.branch, tc.path).Code == http.StatusSeeOther
		// every edit starts from a source the stack does not already have
		edited := !strings.Contains(location(t, postSource(a, "traefik", "admin", sourceForm(tc.branch, tc.path))), "error=")
		if created != edited {
			t.Errorf("%q %q: creating accepts = %v, editing accepts = %v", tc.branch, tc.path, created, edited)
		}
	}
}
