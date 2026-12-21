package main

// The backup endpoint: what the real handler sends is held to the contract too.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func TestAPIBackups(t *testing.T) {
	f := newAPIFixture(t)
	c := seedContainer(t, f)
	spec := contract(t)

	if st, code := errCode(t, f, "GET", "/api/v1/backups", f.login(t, "alice", "read").Token, nil); st != 403 || code != "forbidden" {
		t.Errorf("an operator = %d %s", st, code)
	}
	admin := f.login(t, "root", "read")
	get := func() (controller apiControllerBackup, jobs []apiBackupJob, body string) {
		t.Helper()
		var raw json.RawMessage
		if resp := f.do(t, "GET", "/api/v1/backups", admin.Token, nil, &raw); resp.StatusCode != 200 {
			t.Fatalf("backups = %d %s", resp.StatusCode, raw)
		}
		spec.conforms(t, "getBackups", raw)
		var out struct {
			Controller apiControllerBackup `json:"controller"`
			Jobs       []apiBackupJob      `json:"jobs"`
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatal(err)
		}
		return out.Controller, out.Jobs, string(raw)
	}
	if controller, jobs, _ := get(); controller.Enabled || len(controller.Runs) != 0 || len(jobs) != 0 {
		t.Errorf("nothing set up = %+v %+v", controller, jobs)
	}

	if err := f.a.store.CreateControllerBackupRun(store.ControllerBackupRun{ID: "c1", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.FinishControllerBackupRun("c1", "success", "secret/path.age", 42, ""); err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.CreateBackupDestination(store.BackupDestination{ID: "destination-1", Name: "share", Type: "smb", Config: map[string]string{"server": "nas.internal"}}); err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.CreateBackupJob(store.BackupJob{ID: "j1", Name: "data", HostID: c.HostID, DestinationID: "destination-1", Volumes: []string{"db"}, Mode: "live", Enabled: true}); err != nil {
		t.Fatal(err)
	}
	for _, run := range []struct{ id, kind string }{{"r1", "backup"}, {"r2", "restore"}} {
		if err := f.a.store.CreateBackupRun(store.BackupRun{ID: run.id, JobID: "j1", Kind: run.kind, Trigger: "schedule", Status: "running"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.a.store.FinishBackupRun("r1", "warning", "", "", "", []store.BackupVolumeResult{{Volume: "db", Status: "warning", Message: "a file changed"}}); err != nil {
		t.Fatal(err)
	}

	controller, jobs, body := get()
	if len(controller.Runs) != 1 || controller.Runs[0].Status != "success" || controller.Runs[0].Size != 42 {
		t.Errorf("controller = %+v", controller)
	}
	if len(jobs) != 1 || len(jobs[0].Runs) != 1 || jobs[0].Host != "nas" {
		t.Fatalf("jobs = %+v (a restore is not a backup)", jobs)
	}
	if run := jobs[0].Runs[0]; run.Status != "warning" || run.Message != "db: a file changed" || run.FinishedAt == "" {
		t.Errorf("run = %+v", run)
	}
	for _, hidden := range []string{"nas.internal", "secret/path", "destination-1"} {
		if strings.Contains(body, hidden) {
			t.Errorf("the destination must not be told: %q in %s", hidden, body)
		}
	}
}
