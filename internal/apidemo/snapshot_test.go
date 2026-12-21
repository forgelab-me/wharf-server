package apidemo

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"strconv"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite snapshot.json and golden.json")

func pretty(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

func TestSnapshotIsUpToDate(t *testing.T) {
	d, err := Load(Reference)
	if err != nil {
		t.Fatal(err)
	}
	for file, value := range map[string]any{"snapshot.json": d.Snapshot(), "mock.json": d.MockDefinition()} {
		want := pretty(t, value)
		if *update {
			if err := os.WriteFile(file, want, 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		got, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
			t.Fatalf("%s is out of date: the fixtures changed. Run: go test ./internal/apidemo -run 'TestSnapshotIsUpToDate|TestGolden' -update", file)
		}
	}
}

// Moving the snapshot is the same as loading the fixtures at the new date:
// this is what makes the rule a consumer follows safe to follow.
func TestMovingTheSnapshotEqualsLoadingLater(t *testing.T) {
	for _, delta := range []time.Duration{0, 90 * time.Second, 5 * 24 * time.Hour, 400 * 24 * time.Hour, -3 * time.Hour} {
		now := Reference.Add(delta)
		moved, err := FromSnapshot(snapshotJSONForTest(t), now)
		if err != nil {
			t.Fatal(err)
		}
		fresh, err := Load(now)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(moved.Snapshot(), fresh.Snapshot()) {
			a, b := pretty(t, moved.Snapshot()), pretty(t, fresh.Snapshot())
			t.Fatalf("delta %v: moving differs from loading\nmoved:\n%.1500s\nloaded:\n%.1500s", delta, a, b)
		}
	}
}

func snapshotJSONForTest(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("snapshot.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type goldenCase struct {
	Path   string `json:"path"`
	Status int    `json:"status"`
	Body   any    `json:"body"`
}

type goldenFile struct {
	Reference string       `json:"reference"`
	Note      string       `json:"note"`
	Cases     []goldenCase `json:"cases"`
}

func goldenPaths(d *Dataset) []string {
	byName := func(name string) string {
		for _, c := range d.Containers {
			if c.Name == name {
				return c.ID
			}
		}
		panic("no container " + name)
	}
	fifth := d.Events[4].TimeNano
	return []string{
		"/api/v1/hosts",
		"/api/v1/stacks",
		"/api/v1/containers",
		"/api/v1/containers?host=h-nas",
		"/api/v1/containers?stack=monitoring",
		"/api/v1/containers?state=exited",
		"/api/v1/containers?host=h-lab1&stack=web&state=running",
		"/api/v1/containers?host=nobody",
		"/api/v1/containers/" + byName("monitoring-grafana-1"),
		"/api/v1/containers/nope",
		"/api/v1/containers/" + byName("web-storefront-1") + "/logs",
		"/api/v1/containers/" + byName("web-storefront-1") + "/logs?tail=100",
		"/api/v1/containers/" + byName("web-storefront-1") + "/logs?tail=all",
		"/api/v1/containers/" + byName("web-storefront-1") + "/logs?tail=7",
		"/api/v1/containers/" + byName("backups-restic-1") + "/logs",
		"/api/v1/containers/nope/logs",
		"/api/v1/events",
		"/api/v1/events?limit=5",
		"/api/v1/events?host=h-nas&kind=started",
		"/api/v1/events?stack=monitoring",
		"/api/v1/events?limit=5&before=" + strconv.FormatInt(fifth, 10),
		"/api/v1/events?before=abc",
		"/api/v1/events?limit=0",
		"/api/v1/deployments",
		"/api/v1/deployments?limit=3",
		"/api/v1/deployments?limit=0",
		"/api/v1/backups",
		"/api/v1/stats/stacks",
		"/api/v1/hosts/h-lab1/stats",
		"/api/v1/hosts/h-edge/stats",
		"/api/v1/hosts/nope/stats",
		"/api/v1/containers/" + byName("media-jellyfin-1") + "/stats",
		"/api/v1/containers/" + byName("monitoring-grafana-1") + "/stats",
		"/api/v1/containers/" + byName("worker-runner-1") + "/stats",
		"/api/v1/containers/nope/stats",
		"/api/v1/nothing",
	}
}

// golden.json holds what Respond says at the reference instant, so an
// implementation that is not Go can check itself against it.
func TestGolden(t *testing.T) {
	d, err := Load(Reference)
	if err != nil {
		t.Fatal(err)
	}
	var cases []goldenCase
	for _, p := range goldenPaths(d) {
		status, body := d.Respond("GET", p)
		cases = append(cases, goldenCase{Path: p, Status: status, Body: body})
	}
	want := pretty(t, goldenFile{
		Reference: Reference.Format(time.RFC3339),
		Note:      "Answers of GET <path> at the reference instant. Regenerate with: go test ./internal/apidemo -run 'TestSnapshotIsUpToDate|TestGolden' -update",
		Cases:     cases,
	})
	if *update {
		if err := os.WriteFile("golden.json", want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile("golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(got, []byte("\r\n"), []byte("\n")), want) {
		t.Fatal("golden.json is out of date. Run: go test ./internal/apidemo -run 'TestSnapshotIsUpToDate|TestGolden' -update")
	}
	// The snapshot, moved to the reference, must answer the same way.
	moved, err := Embedded(Reference)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		status, body := moved.Respond("GET", c.Path)
		if status != c.Status || !sameJSON(t, body, c.Body) {
			t.Errorf("%s: the snapshot answers differently from the fixtures", c.Path)
		}
	}
}

func sameJSON(t *testing.T, a, b any) bool {
	t.Helper()
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return bytes.Equal(ja, jb)
}

func TestRespondErrors(t *testing.T) {
	d := load(t)
	for path, want := range map[string]struct {
		status int
		code   string
	}{
		"/api/v1/containers/nope":      {404, "not_found"},
		"/api/v1/containers/nope/logs": {404, "not_found"},
		"/api/v1/events?before=abc":    {400, "invalid_request"},
		"/api/v1/events?before=0":      {400, "invalid_request"},
		"/api/v1/deployments?limit=-1": {400, "invalid_request"},
		"/api/v1/unknown":              {404, "not_found"},
		"/hosts":                       {404, "not_found"},
	} {
		status, body := d.Respond("GET", path)
		e, _ := body.(ErrorBody)
		if status != want.status || e.Error.Code != want.code {
			t.Errorf("%s = %d %q, want %d %q", path, status, e.Error.Code, want.status, want.code)
		}
	}
	if status, _ := d.Respond("POST", "/api/v1/hosts"); status != 404 {
		t.Errorf("a POST is not a read: %d", status)
	}
}
