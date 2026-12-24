package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func TestDeployAndUndeployAStack(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "blog", SourceType: "local", Host: "h1"})
	f.stack(t, store.Stack{ID: "nohost", SourceType: "local"})

	f.done(t, f.post(f.alice, "/stacks/blog/deploy", nil))
	if got := f.lastDeployment(t, "blog"); got != "up manual queued" {
		t.Errorf("deployment = %q", got)
	}
	if got := f.audited(t); got != "alice stack.deploy blog" {
		t.Errorf("audit = %q", got)
	}
	if body := f.get(f.alice, "/stacks/blog/deployment-status").Body.String(); strings.TrimSpace(body) != `{"status":"queued","action":"up"}` {
		t.Errorf("status = %s", body)
	}

	f.done(t, f.post(f.alice, "/stacks/blog/undeploy", nil))
	if got := f.lastDeployment(t, "blog"); got != "down manual queued" {
		t.Errorf("deployment = %q", got)
	}
	if got := f.audited(t); got != "alice stack.undeploy blog" {
		t.Errorf("audit = %q", got)
	}

	// Nowhere to run: nothing is queued.
	if rec := f.post(f.alice, "/stacks/nohost/deploy", nil); rec.Code != 400 {
		t.Errorf("deploy with no host = %d", rec.Code)
	}
	f.refused(t, f.post(f.alice, "/stacks/nohost/undeploy", nil), "no target host")
	if got := f.lastDeployment(t, "nohost"); got != "" {
		t.Errorf("deployment = %q", got)
	}
	if body := f.get(f.alice, "/stacks/nohost/deployment-status").Body.String(); strings.TrimSpace(body) != `{"status":""}` {
		t.Errorf("status of a stack never deployed = %s", body)
	}

	for _, path := range []string{"/stacks/ghost/deploy", "/stacks/ghost/undeploy", "/stacks/ghost/delete"} {
		if rec := f.post(f.alice, path, nil); rec.Code != 404 {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
	// Without a session nothing happens.
	if rec := f.post("", "/stacks/blog/deploy", nil); rec.Header().Get("Location") != "/login" {
		t.Errorf("anonymous deploy = %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

func TestDeleteAStackOnlyOnceNothingRuns(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "blog", SourceType: "local", Host: "h1"})

	finish := func(action string) {
		t.Helper()
		dep, err := f.a.store.EnqueueDeployment("blog", "h1", "manual", action)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.a.store.CompleteDeployment(dep.ID, "succeeded", ""); err != nil {
			t.Fatal(err)
		}
	}

	f.done(t, f.post(f.alice, "/stacks/blog/deploy", nil))
	f.refused(t, f.post(f.alice, "/stacks/blog/delete", nil), "in progress")
	finish("up")
	f.refused(t, f.post(f.alice, "/stacks/blog/delete", nil), "undeploy this stack")
	f.stored(t, "blog") // still there

	finish("down")
	f.done(t, f.post(f.alice, "/stacks/blog/delete", nil))
	if _, err := f.a.store.GetStack("blog"); err == nil {
		t.Error("the stack is still stored")
	}
	if _, err := f.a.keys.Encrypt("blog", []byte("x")); err == nil {
		t.Error("its key is still in the custodian")
	}
	if got := f.audited(t); got != "alice stack.delete blog" {
		t.Errorf("audit = %q", got)
	}
}

func TestEditALocalStackAndRestoreARevision(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "blog", SourceType: "local", ComposeContent: "services: {first: {}}"})
	f.stack(t, store.Stack{ID: "wiki", SourceType: "local", ComposeContent: "services: {wiki: {}}"})
	f.stack(t, store.Stack{ID: "repo", SourceType: "git", Branch: "main"})

	if rec := f.get(f.alice, "/stacks/blog/edit"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "first") {
		t.Errorf("edit form = %d", rec.Code)
	}
	f.done(t, f.post(f.alice, "/stacks/blog/edit", url.Values{"compose_content": {"services: {second: {}}"}}))
	if got := f.stored(t, "blog").ComposeContent; got != "services: {second: {}}" {
		t.Errorf("content = %q", got)
	}
	if got := f.audited(t); got != "alice stack.compose_update blog" {
		t.Errorf("audit = %q", got)
	}
	revs, _ := f.a.store.ListStackRevisions("blog")
	if len(revs) != 1 || revs[0].ComposeContent != "services: {first: {}}" {
		t.Fatalf("revisions = %+v", revs)
	}

	restore := fmt.Sprintf("/stacks/blog/revisions/%d/restore", revs[0].ID)
	f.done(t, f.post(f.alice, restore, nil))
	if got := f.stored(t, "blog").ComposeContent; got != "services: {first: {}}" {
		t.Errorf("restored content = %q", got)
	}
	// Restoring can itself be undone.
	if after, _ := f.a.store.ListStackRevisions("blog"); len(after) != 2 || after[0].ComposeContent != "services: {second: {}}" {
		t.Errorf("revisions = %+v", after)
	}

	// One stack's revision cannot be poured into another.
	if rec := f.post(f.alice, fmt.Sprintf("/stacks/wiki/revisions/%d/restore", revs[0].ID), nil); rec.Code != 404 {
		t.Errorf("another stack's revision = %d", rec.Code)
	}
	if rec := f.post(f.alice, "/stacks/blog/revisions/abc/restore", nil); rec.Code != 400 {
		t.Errorf("a revision that is not a number = %d", rec.Code)
	}
	// A Git stack's compose file lives in its repository.
	if rec := f.get(f.alice, "/stacks/repo/edit"); rec.Code != 400 {
		t.Errorf("edit form of a Git stack = %d", rec.Code)
	}
	for _, path := range []string{"/stacks/repo/edit", "/stacks/repo/revisions/1/restore"} {
		if rec := f.post(f.alice, path, url.Values{"compose_content": {"x"}}); rec.Code != 400 {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
	if got := f.stored(t, "repo").ComposeContent; got != "" {
		t.Errorf("a Git stack got content %q", got)
	}
}

func TestLocalStackSecretsAreWriteOnly(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "blog", SourceType: "local"})
	f.stack(t, store.Stack{ID: "repo", SourceType: "git", Branch: "main"})

	f.done(t, f.post(f.alice, "/stacks/blog/secrets", url.Values{"action": {"save"}, "secrets": {"DB_PASSWORD=hunter2"}}))
	sealed := f.stored(t, "blog").EncryptedSecret
	if len(sealed) == 0 || bytes.Contains(sealed, []byte("hunter2")) {
		t.Fatalf("stored %q, want ciphertext", sealed)
	}
	plain, err := f.a.keys.Decrypt("blog", sealed)
	if err != nil || string(plain) != "DB_PASSWORD=hunter2" {
		t.Fatalf("decrypts to %q, %v", plain, err)
	}
	if page := f.get(f.alice, "/stacks/blog").Body.String(); !strings.Contains(page, "DB_PASSWORD") || strings.Contains(page, "hunter2") {
		t.Error("the page names the keys and never shows a value")
	}

	// A blank save is a misclick, not a wipe.
	if rec := f.post(f.alice, "/stacks/blog/secrets", url.Values{"action": {"save"}, "secrets": {"  "}}); rec.Code != 400 {
		t.Errorf("blank save = %d", rec.Code)
	}
	if len(f.stored(t, "blog").EncryptedSecret) == 0 {
		t.Fatal("a blank save wiped the secrets")
	}
	f.done(t, f.post(f.alice, "/stacks/blog/secrets", url.Values{"action": {"clear"}}))
	if len(f.stored(t, "blog").EncryptedSecret) != 0 {
		t.Error("secrets not removed")
	}
	if got := f.audited(t); got != "alice stack.secrets_clear blog" {
		t.Errorf("audit = %q", got)
	}
	if rec := f.post(f.alice, "/stacks/repo/secrets", url.Values{"secrets": {"A=b"}}); rec.Code != 400 {
		t.Errorf("secrets of a Git stack = %d", rec.Code)
	}
}

func TestChangeAStacksTriggerAndSchedule(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "repo", SourceType: "git", Branch: "main"})
	f.stack(t, store.Stack{ID: "local", SourceType: "local"})
	scheduled := func() bool { _, ok := f.a.polls.entries["repo"]; return ok }
	to := func(trigger string) {
		t.Helper()
		f.done(t, f.post(f.alice, "/stacks/repo/trigger", url.Values{"trigger": {trigger}}))
		if got := f.stored(t, "repo").Trigger; got != trigger {
			t.Fatalf("trigger = %q, want %q", got, trigger)
		}
	}

	to("webhook")
	secret := f.stored(t, "repo").WebhookSecret
	if len(secret) != 64 {
		t.Fatalf("webhook secret = %q", secret)
	}
	to("polling")
	if f.stored(t, "repo").PollSchedule != "*/15 * * * *" || !scheduled() {
		t.Errorf("schedule = %q, scheduled %v", f.stored(t, "repo").PollSchedule, scheduled())
	}

	f.done(t, f.post(f.alice, "/stacks/repo/poll-schedule", url.Values{"poll_schedule": {"0 4 * * *"}}))
	if f.stored(t, "repo").PollSchedule != "0 4 * * *" || len(f.a.cron.Entries()) != 1 {
		t.Errorf("schedule = %q, %d entries", f.stored(t, "repo").PollSchedule, len(f.a.cron.Entries()))
	}
	if got := f.audited(t); got != "alice stack.poll_schedule_change repo 0 4 * * *" {
		t.Errorf("audit = %q", got)
	}
	if rec := f.post(f.alice, "/stacks/repo/poll-schedule", url.Values{"poll_schedule": {"often"}}); rec.Code != 400 {
		t.Errorf("a schedule that is not cron = %d", rec.Code)
	}
	// No credential in the custodian: the check fails quietly, without a network.
	f.done(t, f.post(f.alice, "/stacks/repo/poll-now", nil))

	to("manual")
	if scheduled() || len(f.a.cron.Entries()) != 0 {
		t.Error("the schedule is still registered")
	}
	to("webhook")
	if f.stored(t, "repo").WebhookSecret != secret {
		t.Error("switching back must keep the secret already given to the Git host")
	}
	for _, path := range []string{"/stacks/repo/poll-schedule", "/stacks/repo/poll-now"} {
		if rec := f.post(f.alice, path, url.Values{"poll_schedule": {"0 4 * * *"}}); rec.Code != 400 {
			t.Errorf("%s outside polling = %d", path, rec.Code)
		}
	}
	f.refused(t, f.post(f.alice, "/stacks/repo/trigger", url.Values{"trigger": {"hourly"}}), "invalid trigger")
	f.refused(t, f.post(f.alice, "/stacks/local/trigger", url.Values{"trigger": {"webhook"}}), "only Git stacks")
}

func TestRenameAStack(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "blog", SourceType: "local"})

	f.done(t, f.post(f.alice, "/stacks/blog/rename", url.Values{"name": {"  The blog "}}))
	if got := f.stored(t, "blog").Name; got != "The blog" {
		t.Errorf("name = %q", got)
	}
	f.refused(t, f.post(f.alice, "/stacks/blog/rename", url.Values{"name": {" "}}), "can't be empty")
}

func TestStackWebhook(t *testing.T) {
	f := newWebFixture(t)
	f.stack(t, store.Stack{ID: "repo", SourceType: "git", Branch: "main", Trigger: "webhook", WebhookSecret: "s3cret", Host: "h1"})
	f.stack(t, store.Stack{ID: "manual", SourceType: "git", Branch: "main", Host: "h1"})
	f.stack(t, store.Stack{ID: "nohost", SourceType: "git", Branch: "main", Trigger: "webhook", WebhookSecret: "s3cret"})

	body := `{"ref":"refs/heads/main"}`
	sign := func(secret string) string {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write([]byte(body))
		return "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	// No session and no CSRF token: the caller is a Git host.
	hook := func(id, header, value string) int {
		req := httptest.NewRequest("POST", "/hooks/"+id, strings.NewReader(body))
		if header != "" {
			req.Header.Set(header, value)
		}
		return f.send("", req).Code
	}

	for header, value := range map[string]string{
		"X-Hub-Signature-256": sign("s3cret"),
		"X-Gitlab-Token":      "s3cret",
		"X-Webhook-Secret":    "s3cret",
	} {
		if code := hook("repo", header, value); code != http.StatusNoContent {
			t.Errorf("%s = %d", header, code)
		}
	}
	if got := f.lastDeployment(t, "repo"); got != "up webhook queued" {
		t.Errorf("deployment = %q", got)
	}
	if got := f.audited(t); got != "webhook stack.deploy_webhook repo" {
		t.Errorf("audit = %q", got)
	}

	before, _ := f.a.store.ListRecentDeployments(10)
	for name, c := range map[string]struct {
		id, header, value string
		want              int
	}{
		"wrong signature":  {"repo", "X-Hub-Signature-256", sign("guess"), 401},
		"wrong token":      {"repo", "X-Gitlab-Token", "guess", 401},
		"nothing":          {"repo", "", "", 401},
		"webhook not on":   {"manual", "X-Gitlab-Token", "s3cret", 404},
		"no such stack":    {"ghost", "X-Gitlab-Token", "s3cret", 404},
		"no host assigned": {"nohost", "X-Gitlab-Token", "s3cret", 400},
	} {
		if code := hook(c.id, c.header, c.value); code != c.want {
			t.Errorf("%s = %d, want %d", name, code, c.want)
		}
	}
	if after, _ := f.a.store.ListRecentDeployments(10); len(after) != len(before) {
		t.Errorf("a refused call queued a deployment: %d then %d", len(before), len(after))
	}
}

func TestCreateAStack(t *testing.T) {
	f := newWebFixture(t)

	if rec := f.get(f.alice, "/stacks/new"); rec.Code != 200 {
		t.Errorf("form = %d", rec.Code)
	}

	host, _, err := f.a.store.UpsertHostByFingerprint("nas", "sha256:cafe")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.ApproveHost(host.ID, "root"); err != nil {
		t.Fatal(err)
	}
	local := url.Values{"name": {"My Blog"}, "source": {"local"}, "host": {host.ID},
		"compose_content": {"services: {}"}, "secrets": {"A=hunter2"}}
	rec := f.post(f.alice, "/stacks", local)
	f.done(t, rec)
	st := f.stored(t, "my-blog")
	if rec.Header().Get("Location") != "/stacks/my-blog" || st.SourceType != "local" || st.Trigger != "manual" || st.PublicKey == "" {
		t.Errorf("created %+v at %s", st, rec.Header().Get("Location"))
	}
	if len(st.EncryptedSecret) == 0 || bytes.Contains(st.EncryptedSecret, []byte("hunter2")) {
		t.Error("secrets must be stored encrypted")
	}
	if got := f.audited(t); got != "alice stack.create My Blog local stack, trigger manual" {
		t.Errorf("audit = %q", got)
	}

	f.done(t, f.post(f.alice, "/stacks", url.Values{"name": {"api"}, "source": {"git"}, "trigger": {"polling"},
		"poll_schedule": {"*/5 * * * *"}, "repo": {"git@example.org:me/api.git"}, "branch": {"main"}, "compose_path": {"compose.yaml"}}))
	api := f.stored(t, "api")
	if api.SSHPublicKey == "" || api.WebhookSecret == "" || len(f.a.cron.Entries()) != 1 {
		t.Errorf("git stack = %+v, %d schedules", api, len(f.a.cron.Entries()))
	}

	for name, c := range map[string]struct {
		form url.Values
		want int
	}{
		"no name":                            {url.Values{"name": {" "}}, 400},
		"bad schedule":                       {url.Values{"name": {"x"}, "trigger": {"polling"}, "poll_schedule": {"often"}}, 400},
		"bad branch":                         {url.Values{"name": {"x"}, "source": {"git"}, "repo": {"git@example.org:me/x.git"}, "branch": {"--upload-pack=x"}, "compose_path": {"c.yaml"}}, 400},
		"a repo git would read as an option": {url.Values{"name": {"x"}, "source": {"git"}, "repo": {"--upload-pack=x"}, "branch": {"main"}, "compose_path": {"c.yaml"}}, 400},
		"unknown host":                       {url.Values{"name": {"x"}, "source": {"local"}, "host": {"ghost"}}, 400},
		"unknown connection":                 {url.Values{"name": {"x"}, "source": {"git"}, "repo": {"git@example.org:me/x.git"}, "branch": {"main"}, "compose_path": {"c.yaml"}, "git_connection_id": {"nope"}}, 400},
		"name taken":                         {local, 409},
	} {
		if rec := f.post(f.alice, "/stacks", c.form); rec.Code != c.want {
			t.Errorf("%s = %d, want %d: %s", name, rec.Code, c.want, rec.Body.String())
		}
	}
	if all, _ := f.a.store.ListStacks(); len(all) != 2 {
		t.Errorf("%d stacks stored", len(all))
	}
}
