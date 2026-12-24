package main

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/robfig/cron/v3"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// backupBench is a connected host with two volumes, an agent that answers, and
// the token of a script an admin made for backups.
func backupBench(t *testing.T) (f *apiFixture, hostID, token string, agent *fakeBackupAgent) {
	t.Helper()
	f = newAPIFixture(t)
	host, _, err := f.a.store.UpsertHostByFingerprint("nas", "sha256:bench")
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		f.a.store.ApproveHost(host.ID, "root"),
		f.a.store.SetHostAgentVersion(host.ID, "9.9.9"),
		f.a.store.ReplaceHostVolumes(host.ID, []store.HostVolume{
			{HostID: host.ID, Name: "db", Driver: "local", Labels: map[string]string{composeProjectLabel: "blog"}},
			{HostID: host.ID, Name: "uploads", Driver: "local"},
		}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	agent = &fakeBackupAgent{connected: true, replies: map[string][]byte{}, errs: map[string]error{}}
	f.a.volBackups = newVolumeBackups()
	f.a.cron = cron.New(cron.WithParser(cronParser))
	f.a.agentHook = func(string) (backupAgent, bool) { return agent, agent.connected }
	return f, host.ID, f.patToken(t, "root", store.ScopeBackupsRead, store.ScopeBackupsWrite), agent
}

func share(name, password string) map[string]string {
	return map[string]string{"type": "smb", "name": name, "server": "nas.example.lan", "share": "backups", "username": "wharf", "password": password}
}

func TestAPIScriptBacksUpAndRestores(t *testing.T) {
	f, host, token, agent := backupBench(t)

	var dest apiBackupDestination
	if resp := f.do(t, "POST", "/api/v1/backup-destinations", token, share("nas", "s3cret-pw"), &dest); resp.StatusCode != 201 {
		t.Fatalf("destination: %d", resp.StatusCode)
	}
	creds, err := f.a.keys.SecretCredentials(backupCredID(dest.ID))
	if err != nil || creds[credSMBPassword] != "s3cret-pw" || creds[credRepoPassword] == "" {
		t.Fatalf("stored secrets: %v %v", creds, err)
	}
	if dest.Version != "3.0" || dest.Address != `\\nas.example.lan\backups` {
		t.Errorf("destination = %+v", dest)
	}

	var job apiVolumeJob
	spec := map[string]any{"name": "nightly", "host_id": host, "destination_id": dest.ID, "stacks": []string{"blog"},
		"volumes": []string{"uploads"}, "schedule": "0 3 * * *", "retention": map[string]int{"keep_daily": 7}}
	if resp := f.do(t, "POST", "/api/v1/backup-jobs", token, spec, &job); resp.StatusCode != 201 {
		t.Fatalf("job: %d", resp.StatusCode)
	}
	if strings.Join(job.Covers, " ") != "db uploads" || job.Mode != "live" || !job.Enabled || job.Repository != "unknown" || job.Retention.KeepDaily != 7 {
		t.Errorf("job = %+v", job)
	}
	if len(f.a.volBackups.entries) != 1 {
		t.Error("the job is not scheduled")
	}
	base := "/api/v1/backup-jobs/" + job.ID

	if resp := f.do(t, "POST", base+"/init", token, nil, nil); resp.StatusCode != 204 {
		t.Fatalf("init: %d", resp.StatusCode)
	}

	var run apiVolumeRun
	if resp := f.do(t, "POST", base+"/run", token, nil, &run); resp.StatusCode != 202 || run.Status != "running" || run.Kind != "backup" {
		t.Fatalf("run: %d %+v", resp.StatusCode, run)
	}
	snapshot := strings.Repeat("ab", 32)
	if _, err := f.a.store.FinishBackupRun(run.ID, "success", "", "", "", []store.BackupVolumeResult{{Volume: "db", Status: "success", SnapshotID: snapshot}}); err != nil {
		t.Fatal(err)
	}
	if resp := f.do(t, "GET", "/api/v1/backup-runs/"+run.ID, token, nil, &run); resp.StatusCode != 200 || run.Status != "success" || len(run.Volumes) != 1 {
		t.Fatalf("followed run: %d %+v", resp.StatusCode, run)
	}

	agent.replies["backup_snapshots"] = []byte(`{"snapshots":[{"id":"` + strings.Repeat("cd", 32) + `","short_id":"cdcdcdcd","time":"2026-01-01T03:00:00Z"},{"id":"` + snapshot + `","short_id":"abababab","time":"2026-02-01T03:00:00Z"}]}`)
	var list struct {
		Snapshots []apiSnapshot `json:"snapshots"`
	}
	if resp := f.do(t, "GET", base+"/snapshots?volume=db", token, nil, &list); resp.StatusCode != 200 || len(list.Snapshots) != 2 || list.Snapshots[0].ID != snapshot {
		t.Fatalf("snapshots: %d %+v", resp.StatusCode, list)
	}

	var restore apiVolumeRun
	want := map[string]string{"volume": "db", "snapshot": snapshot}
	if resp := f.do(t, "POST", base+"/restore", token, want, &restore); resp.StatusCode != 202 || restore.Kind != "restore" || restore.NewVolume != "db-restored" {
		t.Fatalf("restore: %d %+v", resp.StatusCode, restore)
	}
	sent := agent.requests[len(agent.requests)-1]
	if sent.Snapshot != snapshot || sent.Volume != "db" || sent.NewVolume != "db-restored" {
		t.Errorf("sent to the agent: %+v", sent)
	}

	// what is used stays; once the job is gone the destination can go
	if st, code := errCode(t, f, "DELETE", "/api/v1/backup-destinations/"+dest.ID, token, nil); st != 409 || code != "conflict" {
		t.Errorf("delete a used destination = %d %s", st, code)
	}
	if st, code := errCode(t, f, "DELETE", base, token, nil); st != 409 || code != "conflict" {
		t.Errorf("delete a running job = %d %s", st, code)
	}
	if _, err := f.a.store.FinishBackupRun(restore.ID, "success", "", "", "db-restored", nil); err != nil {
		t.Fatal(err)
	}
	if resp := f.do(t, "DELETE", base, token, nil, nil); resp.StatusCode != 204 {
		t.Fatalf("delete job: %d", resp.StatusCode)
	}
	if resp := f.do(t, "DELETE", "/api/v1/backup-destinations/"+dest.ID, token, nil, nil); resp.StatusCode != 204 {
		t.Fatalf("delete destination: %d", resp.StatusCode)
	}

	entries, err := f.a.store.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range entries {
		actions = append(actions, e.Action)
		if strings.Contains(e.Detail+e.Target, "s3cret-pw") || strings.Contains(e.Detail+e.Target, creds[credRepoPassword]) {
			t.Errorf("a password reached the audit log: %+v", e)
		}
	}
	for _, want := range []string{"destination_create", "job_create", "repository_init", "run", "restore", "job_delete", "destination_delete"} {
		if !strings.Contains(strings.Join(actions, " "), "volume_backup."+want) {
			t.Errorf("no %s in the audit log: %v", want, actions)
		}
	}
}

func TestAPIBackupRefusals(t *testing.T) {
	f, host, token, agent := backupBench(t)
	var dest apiBackupDestination
	f.do(t, "POST", "/api/v1/backup-destinations", token, share("nas", "first-pw"), &dest)
	f.do(t, "POST", "/api/v1/backup-destinations", token, share("other", "other-pw"), nil)
	path := "/api/v1/backup-destinations/" + dest.ID

	// an operator's token holds neither scope
	operator := f.a.store
	_, mine, err := operator.CreateAccessToken("bob", "script", []string{store.ScopeBackupsRead, store.ScopeBackupsWrite}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/backup-jobs", mine, nil); st != 403 {
		t.Errorf("operator = %d", st)
	}

	// a change keeps a password left blank, and a refused one changes nothing
	if st, _ := errCode(t, f, "PUT", path, token, share("renamed", "")); st != 200 {
		t.Errorf("rename = %d", st)
	}
	if st, code := errCode(t, f, "PUT", path, token, share("other", "new-pw")); st != 409 || code != "conflict" {
		t.Errorf("a taken name = %d %s", st, code)
	}
	if creds, _ := f.a.keys.SecretCredentials(backupCredID(dest.ID)); creds[credSMBPassword] != "first-pw" {
		t.Errorf("password = %q", creds[credSMBPassword])
	}
	// the stored password does not follow to another server
	moved := share("renamed", "")
	moved["server"] = "elsewhere.example.lan"
	if st, code := errCode(t, f, "PUT", path, token, moved); st != 400 || code != "invalid_request" {
		t.Errorf("another server without the password = %d %s", st, code)
	}
	if got, _ := f.a.store.GetBackupDestination(dest.ID); got.Config["server"] != "nas.example.lan" {
		t.Errorf("server = %q", got.Config["server"])
	}
	moved["password"] = "first-pw"
	if st, _ := errCode(t, f, "PUT", path, token, moved); st != 200 {
		t.Errorf("another server with the password = %d", st)
	}
	bucket := map[string]string{"type": "s3", "name": "bucket", "endpoint": "https://s3.example.lan", "bucket": "wharf", "access_key": "AKIA", "secret_key": "s3-secret"}
	var s3 apiBackupDestination
	f.do(t, "POST", "/api/v1/backup-destinations", token, bucket, &s3)
	delete(bucket, "secret_key")
	bucket["endpoint"] = "https://elsewhere.example.lan"
	if st, _ := errCode(t, f, "PUT", "/api/v1/backup-destinations/"+s3.ID, token, bucket); st != 400 {
		t.Errorf("another endpoint without the secret key = %d", st)
	}
	wrong := share("renamed", "x")
	wrong["type"] = "s3"
	for name, call := range map[string]struct {
		method, path string
		body         any
		status       int
	}{
		"another type":          {"PUT", path, wrong, 400},
		"no type":               {"POST", "/api/v1/backup-destinations", map[string]string{"name": "x"}, 400},
		"a comma in a password": {"POST", "/api/v1/backup-destinations", share("x", "a,b"), 400},
		"a job of nothing":      {"POST", "/api/v1/backup-jobs", map[string]any{"name": "j", "host_id": host, "destination_id": dest.ID}, 400},
		"a volume not there":    {"POST", "/api/v1/backup-jobs", map[string]any{"name": "j", "host_id": host, "destination_id": dest.ID, "volumes": []string{"nope"}}, 400},
		"a bad schedule":        {"POST", "/api/v1/backup-jobs", map[string]any{"name": "j", "host_id": host, "destination_id": dest.ID, "volumes": []string{"db"}, "schedule": "tonight"}, 400},
		"an unknown job":        {"POST", "/api/v1/backup-jobs/nope/run", nil, 404},
		"an unknown run":        {"GET", "/api/v1/backup-runs/nope", nil, 404},
	} {
		if st, code := errCode(t, f, call.method, call.path, token, call.body); st != call.status {
			t.Errorf("%s = %d %s", name, st, code)
		}
	}

	var job apiVolumeJob
	f.do(t, "POST", "/api/v1/backup-jobs", token, map[string]any{"name": "j", "host_id": host, "destination_id": dest.ID, "volumes": []string{"db"}}, &job)
	base := "/api/v1/backup-jobs/" + job.ID
	if st, _ := errCode(t, f, "GET", base+"/snapshots?volume=uploads", token, nil); st != 404 {
		t.Errorf("snapshots of a volume outside the job = %d", st)
	}
	if st, code := errCode(t, f, "POST", base+"/restore", token, map[string]string{"volume": "db", "snapshot": "latest"}); st != 400 {
		t.Errorf("a bad snapshot = %d %s", st, code)
	}

	// a run that cannot start is refused with the reason, and stays in the history
	agent.connected = false
	if st, code := errCode(t, f, "POST", base+"/run", token, nil); st != 503 || code != "agent_offline" {
		t.Errorf("offline = %d %s", st, code)
	}
	agent.connected = true
	agent.startErr = errors.New("disk full")
	if st, code := errCode(t, f, "POST", base+"/run", token, nil); st != 502 || code != "agent_error" {
		t.Errorf("refused by the agent = %d %s", st, code)
	}
	agent.startErr = nil
	f.a.noteRepo(dest.ID, host, false)
	if st, code := errCode(t, f, "POST", base+"/run", token, nil); st != 409 || code != "conflict" {
		t.Errorf("no repository = %d %s", st, code)
	}
	if runs, _ := f.a.store.ListBackupRuns(job.ID, 10); len(runs) != 3 {
		t.Errorf("%d runs in the history", len(runs))
	}
	agent.errs["backup_unlock"] = errors.New("locked")
	if st, code := errCode(t, f, "POST", base+"/unlock", token, map[string]bool{"all": false}); st != 502 || code != "agent_error" {
		t.Errorf("unlock = %d %s", st, code)
	}
}
