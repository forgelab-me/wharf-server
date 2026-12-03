package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
)

// UpdateStackSource is the write side of editing a Git stack's branch and
// compose file path in place. The rows that hang off the stack (deployments,
// image policies, secret bindings) and its keys are not touched by it -- that
// is the whole point, they used to go with a delete and recreate -- and what
// the poller remembers about the old source is reset, with a flag that makes
// the next check deploy.

func newPolledStack(t *testing.T, s *Store, id string) {
	t.Helper()
	if err := s.CreateStack(Stack{ID: id, Name: id, SourceType: "git", Repo: "git@example.invalid:org/x.git", Branch: "main", ComposePath: "docker-compose.yml", Host: "h1", Trigger: "polling", PollSchedule: "*/5 * * * *"}); err != nil {
		t.Fatalf("create stack: %v", err)
	}
	if applied, err := s.RecordPoll(id, "main", "docker-compose.yml", "aaaa111"); err != nil || !applied {
		t.Fatalf("record poll: applied=%v err=%v", applied, err)
	}
}

func TestUpdateStackSourceChangesBranchAndPathOnly(t *testing.T) {
	s := newTestStore(t)
	newPolledStack(t, s, "traefik")
	if _, err := s.EnqueueDeployment("traefik", "h1", "manual", "up"); err != nil {
		t.Fatal(err)
	}
	if err := s.UpsertImagePolicy("traefik", "traefik", "traefik:v3"); err != nil {
		t.Fatal(err)
	}
	before, _ := s.GetStack("traefik")

	if err := s.UpdateStackSource("traefik", "release", "deploy/compose.yml"); err != nil {
		t.Fatalf("update source: %v", err)
	}

	got, err := s.GetStack("traefik")
	if err != nil {
		t.Fatal(err)
	}
	if got.Branch != "release" || got.ComposePath != "deploy/compose.yml" {
		t.Errorf("source = %q %q", got.Branch, got.ComposePath)
	}
	if got.Repo != before.Repo || got.Host != before.Host || got.Trigger != "polling" || got.PollSchedule != "*/5 * * * *" || got.Name != "traefik" {
		t.Errorf("the rest of the stack is left alone: %+v", got)
	}
	if _, ok, _ := s.LatestDeploymentForStack("traefik"); !ok {
		t.Error("deployment history stays")
	}
	if pols, _ := s.ListImagePoliciesForStack("traefik"); len(pols) != 1 {
		t.Errorf("image policies stay: %+v", pols)
	}
}

func TestUpdateStackSourceResetsWhatThePollerRemembers(t *testing.T) {
	s := newTestStore(t)
	newPolledStack(t, s, "traefik")
	if st, _ := s.GetStack("traefik"); st.LastPolledSHA != "aaaa111" || st.LastPolledAt == "" || st.SourceChanged {
		t.Fatalf("precondition: %+v", st)
	}

	if err := s.UpdateStackSource("traefik", "release", "docker-compose.yml"); err != nil {
		t.Fatal(err)
	}
	got, _ := s.GetStack("traefik")
	if got.LastPolledSHA != "" || got.LastPolledAt != "" {
		t.Errorf("the old branch's head is forgotten: sha %q at %q", got.LastPolledSHA, got.LastPolledAt)
	}
	if !got.SourceChanged {
		t.Error("the stack is flagged, so the next check deploys instead of recording a baseline")
	}
}

func TestUpdateStackSourceNeedsAGitStack(t *testing.T) {
	s := newTestStore(t)
	if err := s.CreateStack(Stack{ID: "notes", Name: "notes", SourceType: "local", ComposeContent: "services: {}"}); err != nil {
		t.Fatal(err)
	}

	if err := s.UpdateStackSource("notes", "main", "compose.yml"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a local stack has no source: err = %v", err)
	}
	if got, _ := s.GetStack("notes"); got.Branch != "" || got.ComposePath != "" || got.SourceChanged {
		t.Errorf("a local stack is untouched: %+v", got)
	}
	if err := s.UpdateStackSource("ghost", "main", "compose.yml"); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown stack: err = %v", err)
	}
}

// A check that started before the edit holds the old branch's sha. Writing it
// would put back what the edit just reset, and clear the flag with it.
func TestRecordPollIgnoresACheckOfTheOldSource(t *testing.T) {
	s := newTestStore(t)
	newPolledStack(t, s, "traefik")
	if err := s.UpdateStackSource("traefik", "release", "docker-compose.yml"); err != nil {
		t.Fatal(err)
	}

	applied, err := s.RecordPoll("traefik", "main", "docker-compose.yml", "old-branch-head")
	if err != nil || applied {
		t.Fatalf("a check of the old branch: applied=%v err=%v", applied, err)
	}
	got, _ := s.GetStack("traefik")
	if got.LastPolledSHA != "" || !got.SourceChanged {
		t.Errorf("the edit's reset must survive: %+v", got)
	}

	// the same for a path edited alone
	if applied, _ := s.RecordPoll("traefik", "release", "other.yml", "x"); applied {
		t.Error("a check of another compose path is not this stack's")
	}

	applied, err = s.RecordPoll("traefik", "release", "docker-compose.yml", "new-branch-head")
	if err != nil || !applied {
		t.Fatalf("a check of the new source: applied=%v err=%v", applied, err)
	}
	got, _ = s.GetStack("traefik")
	if got.LastPolledSHA != "new-branch-head" || got.SourceChanged {
		t.Errorf("the check of the new source is recorded and ends the pending change: %+v", got)
	}
}

// Whoever queues a deployment -- Deploy now, a webhook, an image update --
// the agent reads the source when it claims it, so it deploys the edited one.
func TestAnUpDeploymentEndsAPendingSourceChange(t *testing.T) {
	s := newTestStore(t)
	newPolledStack(t, s, "traefik")
	if err := s.UpdateStackSource("traefik", "release", "docker-compose.yml"); err != nil {
		t.Fatal(err)
	}

	if _, err := s.EnqueueDeployment("traefik", "h1", "manual", "down"); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetStack("traefik"); !got.SourceChanged {
		t.Error("a teardown deploys nothing: the change is still pending")
	}

	dep, err := s.EnqueueDeployment("traefik", "h1", "manual", "up")
	if err != nil || dep.Action != "up" || dep.Status != "queued" {
		t.Fatalf("enqueue: %+v %v", dep, err)
	}
	if got, _ := s.GetStack("traefik"); got.SourceChanged {
		t.Error("a deployment of the new source ends the pending change")
	}
}

// A database from before the source could be edited has no source_changed
// column: opening it adds the column, and the existing stacks read as unchanged.
func TestOpenAddsTheSourceChangedColumnToAnOlderDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`CREATE TABLE stacks (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, source_type TEXT NOT NULL,
		repo TEXT NOT NULL DEFAULT '', branch TEXT NOT NULL DEFAULT '', compose_path TEXT NOT NULL DEFAULT '',
		compose_content TEXT NOT NULL DEFAULT '', encrypted_secret BLOB, host TEXT NOT NULL DEFAULT '',
		trigger_mode TEXT NOT NULL DEFAULT 'manual', public_key TEXT NOT NULL DEFAULT '', ssh_public_key TEXT NOT NULL DEFAULT '',
		git_connection_id TEXT, webhook_secret TEXT NOT NULL DEFAULT '', poll_schedule TEXT NOT NULL DEFAULT '',
		last_polled_sha TEXT NOT NULL DEFAULT '', last_polled_at TEXT, substituted_env_keys TEXT NOT NULL DEFAULT '',
		created_at TEXT NOT NULL DEFAULT (datetime('now')))`); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(`INSERT INTO stacks (id, name, source_type, branch, compose_path, last_polled_sha) VALUES ('old', 'old', 'git', 'main', 'compose.yml', 'abc')`); err != nil {
		t.Fatal(err)
	}
	raw.Close()

	s, err := Open(path)
	if err != nil {
		t.Fatalf("open an older database: %v", err)
	}
	defer s.Close()
	got, err := s.GetStack("old")
	if err != nil || got.SourceChanged || got.Branch != "main" || got.LastPolledSHA != "abc" {
		t.Fatalf("existing stack after the migration: %+v %v", got, err)
	}
	if err := s.UpdateStackSource("old", "release", "compose.yml"); err != nil {
		t.Errorf("the migrated database can be edited: %v", err)
	}

	// and opening it a second time (the ALTER is idempotent) is fine
	s.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	s2.Close()
}
