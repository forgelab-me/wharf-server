package main

import (
	"net/url"
	"strings"
	"testing"
)

func TestUnlockRemovesStaleLocksByDefaultAndEveryLockOnRequest(t *testing.T) {
	f := newVBFixture(t)
	f.a.store.SetHostAgentVersion(f.host.ID, minAgentForUnlock)
	dest, _ := f.createDest(t, "nas")
	job := f.createJob(t, dest.ID, nil)
	path := map[string]string{"id": job.ID}

	code, loc := call(f.a.unlockVolumeBackupJobHandler, "/x", url.Values{}, path)
	if code != 303 || redirectParam(t, loc, "error") != "" {
		t.Fatalf("unlock: %d %s", code, loc)
	}
	last := len(f.agent.calls) - 1
	if f.agent.calls[last] != "backup_unlock" || f.agent.requests[last].UnlockAll {
		t.Errorf("the default removes stale locks only: %v %+v", f.agent.calls, f.agent.requests[last])
	}

	code, loc = call(f.a.unlockVolumeBackupJobHandler, "/x", url.Values{"all": {"1"}}, path)
	if code != 303 || redirectParam(t, loc, "error") != "" {
		t.Fatalf("unlock all: %d %s", code, loc)
	}
	last = len(f.agent.calls) - 1
	if f.agent.calls[last] != "backup_unlock" || !f.agent.requests[last].UnlockAll {
		t.Errorf("all=1 removes every lock: %v %+v", f.agent.calls, f.agent.requests[last])
	}
}

func TestUnlockEveryLockIsRefusedWhileARunIsInProgress(t *testing.T) {
	f := newVBFixture(t)
	f.a.store.SetHostAgentVersion(f.host.ID, minAgentForUnlock)
	dest, _ := f.createDest(t, "nas")
	job := f.createJob(t, dest.ID, nil)
	path := map[string]string{"id": job.ID}

	if _, err := f.a.startVolumeBackup(job, "manual", "alice"); err != nil {
		t.Fatal(err)
	}
	before := len(f.agent.calls)

	_, loc := call(f.a.unlockVolumeBackupJobHandler, "/x", url.Values{"all": {"1"}}, path)
	if !strings.Contains(redirectParam(t, loc, "error"), "in progress") {
		t.Errorf("removing every lock under a live run must be refused: %s", loc)
	}
	if len(f.agent.calls) != before {
		t.Errorf("nothing may reach the agent: %v", f.agent.calls[before:])
	}
	// stale locks are restic's own call: a live run's lock is not one of them
	if _, loc := call(f.a.unlockVolumeBackupJobHandler, "/x", url.Values{}, path); redirectParam(t, loc, "error") != "" {
		t.Errorf("removing stale locks is safe during a run: %s", loc)
	}
}

func TestUnlockNeedsANewEnoughAgent(t *testing.T) {
	f := newVBFixture(t) // agent 0.9.1
	dest, _ := f.createDest(t, "nas")
	job := f.createJob(t, dest.ID, nil)
	before := len(f.agent.calls)

	_, loc := call(f.a.unlockVolumeBackupJobHandler, "/x", url.Values{}, map[string]string{"id": job.ID})
	if !strings.Contains(redirectParam(t, loc, "error"), minAgentForUnlock) || len(f.agent.calls) != before {
		t.Errorf("an old agent must be refused with a version to update to: %s", loc)
	}
}
