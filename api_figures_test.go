package main

// The stats and backup endpoints, against an agent stood in by a websocket, so
// what the real handlers send is held to the contract too.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// connectFakeAgent opens a tunnel for hostID whose agent answers each command with answer.
func connectFakeAgent(t *testing.T, a *app, hostID string, answer func(action string) (bool, string)) {
	t.Helper()
	connectAgent(t, a, hostID, func(cmd tunnelMessage) (bool, string) { return answer(cmd.Action) })
}

// connectAgent is connectFakeAgent for an answer that depends on the whole command.
func connectAgent(t *testing.T, a *app, hostID string, answer func(cmd tunnelMessage) (bool, string)) {
	t.Helper()
	ready := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		tc := &tunnelConn{conn: conn, pending: map[string]chan tunnelMessage{}}
		a.tunnels.set(hostID, tc)
		close(ready)
		for {
			var msg tunnelMessage
			if wsjson.Read(context.Background(), conn, &msg) != nil {
				return
			}
			tc.pendingMu.Lock()
			reply, ok := tc.pending[msg.RequestID]
			tc.pendingMu.Unlock()
			if ok {
				reply <- msg
			}
		}
	}))
	t.Cleanup(srv.Close)
	agent, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { agent.CloseNow() }) // runs before srv.Close
	go func() {
		for {
			var cmd tunnelMessage
			if wsjson.Read(context.Background(), agent, &cmd) != nil {
				return
			}
			ok, output := answer(cmd)
			if wsjson.Write(context.Background(), agent, tunnelMessage{Type: "command_result", RequestID: cmd.RequestID, OK: ok, Output: output}) != nil {
				return
			}
		}
	}()
	<-ready
}

const fakeStatsLine = `{"Name":"web","CPUPerc":"12.50%","MemUsage":"100MiB / 2GiB","MemPerc":"4.88%","NetIO":"1kB / 2kB","BlockIO":"0B / 0B"}`

func TestAPIStats(t *testing.T) {
	f := newAPIFixture(t)
	c := seedContainer(t, f)
	s := f.login(t, "alice", "read")
	spec := contract(t)

	// Nobody connected: refused.
	for _, path := range []string{"/api/v1/hosts/" + c.HostID + "/stats", "/api/v1/containers/" + c.ContainerID + "/stats"} {
		if st, code := errCode(t, f, "GET", path, s.Token, nil); st != 503 || code != "agent_offline" {
			t.Errorf("%s offline = %d %s", path, st, code)
		}
		if st, _ := errCode(t, f, "GET", path, "", nil); st != 401 {
			t.Errorf("%s without a token = %d", path, st)
		}
	}
	for _, path := range []string{"/api/v1/hosts/nope/stats", "/api/v1/containers/nope/stats"} {
		if st, code := errCode(t, f, "GET", path, s.Token, nil); st != 404 || code != "not_found" {
			t.Errorf("%s = %d %s", path, st, code)
		}
	}

	if err := f.a.store.CreateStack(store.Stack{ID: "st1", Name: "web", Host: c.HostID, SourceType: "git", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	c.StackID = "st1"
	if err := f.a.store.ReplaceHostContainers(c.HostID, []store.HostContainer{c}); err != nil {
		t.Fatal(err)
	}
	if err := f.a.store.SetHostAgentVersion(c.HostID, "0.19.0"); err != nil {
		t.Fatal(err)
	}
	connectFakeAgent(t, f.a, c.HostID, func(action string) (bool, string) {
		switch action {
		case "stats":
			return true, fakeStatsLine
		case "host_stats":
			return true, fakeStatsLine + "\n" + fakeStatsLine + "\n---df---\n\n---info---\n" + `{"MemTotal":8589934592,"NCPU":4}`
		case "stats_many":
			return true, `{"id":"abc123","name":"web","cpu":3.5,"mem_usage":1048576,"mem_limit":2097152}`
		}
		return false, "unknown action"
	})

	get := func(operationID, path string, out any) {
		t.Helper()
		var raw json.RawMessage
		if resp := f.do(t, "GET", path, s.Token, nil, &raw); resp.StatusCode != 200 {
			t.Fatalf("%s = %d %s", path, resp.StatusCode, raw)
		}
		spec.conforms(t, operationID, raw)
		if err := json.Unmarshal(raw, out); err != nil {
			t.Fatal(err)
		}
	}
	var one apiContainerStats
	get("getContainerStats", "/api/v1/containers/"+c.ContainerID+"/stats", &one)
	if one != (apiContainerStats{CPUPercent: 12.5, MemUsedBytes: 100 << 20, MemLimitBytes: 2 << 30}) {
		t.Errorf("container = %+v", one)
	}
	var host apiHostStats
	get("getHostStats", "/api/v1/hosts/"+c.HostID+"/stats", &host)
	if host != (apiHostStats{CPUPercent: 25, CPUCores: 4, MemUsedBytes: 200 << 20, MemTotalBytes: 8 << 30, Containers: 2}) {
		t.Errorf("host = %+v (every container added up)", host)
	}
	var stacks struct {
		Stacks []apiStackStats `json:"stacks"`
	}
	get("listStackStats", "/api/v1/stats/stacks", &stacks)
	if len(stacks.Stacks) != 1 || stacks.Stacks[0] != (apiStackStats{StackID: "st1", State: statsOK, CPUPercent: 3.5, MemUsedBytes: 1 << 20}) {
		t.Errorf("stacks = %+v", stacks.Stacks)
	}
}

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
