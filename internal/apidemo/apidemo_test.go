package apidemo

import (
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

func load(t *testing.T) *Dataset {
	t.Helper()
	d, err := Load(now)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestEveryReferenceResolves(t *testing.T) {
	// Load fails, naming the culprit, on a dangling host, stack or container.
	d := load(t)
	if len(d.Hosts) == 0 || len(d.Stacks) == 0 || len(d.Containers) == 0 || len(d.Events) == 0 || len(d.Deployments) == 0 {
		t.Fatalf("an empty part: %d hosts %d stacks %d containers %d events %d deployments",
			len(d.Hosts), len(d.Stacks), len(d.Containers), len(d.Events), len(d.Deployments))
	}
}

func TestStackStateFollowsItsContainers(t *testing.T) {
	d := load(t)
	got := map[string]string{}
	for _, s := range d.Stacks {
		got[s.Name] = s.State + " " + s.StateLabel
	}
	want := map[string]string{
		"web": "ok running 2/2", "monitoring": "warn partial 2/3", "worker": "bad down 0/1", "media": "ok running 2/2",
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("stack %s = %q, want %q", name, got[name], w)
		}
	}
}

func TestTheDatasetIsAliveAtAnyDate(t *testing.T) {
	a, _ := Load(now)
	b, _ := Load(now.Add(400 * 24 * time.Hour))
	if a.Events[0].Time == b.Events[0].Time {
		t.Fatal("loading later must move the times")
	}
	// ... while keeping their distance from "now".
	ta, _ := time.Parse(time.RFC3339Nano, a.Events[0].Time)
	tb, _ := time.Parse(time.RFC3339Nano, b.Events[0].Time)
	if now.Sub(ta) != now.Add(400*24*time.Hour).Sub(tb) {
		t.Errorf("the newest event is not the same age: %v vs %v", now.Sub(ta), now.Add(400*24*time.Hour).Sub(tb))
	}
}

func TestEventsNewestFirstAndPaged(t *testing.T) {
	d := load(t)
	all := d.ListEvents(EventFilter{})
	for i := 1; i < len(all); i++ {
		if all[i].TimeNano > all[i-1].TimeNano {
			t.Fatalf("not newest first at %d", i)
		}
	}
	// Paging by the last time_nano ends without repeating or skipping.
	var seen []int64
	before := int64(0)
	for range 50 {
		page := d.ListEvents(EventFilter{Limit: 5, Before: before})
		if len(page) == 0 {
			break
		}
		for _, e := range page {
			seen = append(seen, e.ID)
		}
		before = page[len(page)-1].TimeNano
	}
	if len(seen) != len(all) {
		t.Errorf("paging saw %d events of %d", len(seen), len(all))
	}
	// Two events of the same instant must not make a page loop forever or lose one.
	ids := map[int64]bool{}
	for _, id := range seen {
		if ids[id] {
			t.Errorf("event %d seen twice", id)
		}
		ids[id] = true
	}
	if got := d.ListEvents(EventFilter{Host: "h-nas", Kind: "started"}); len(got) == 0 {
		t.Error("filters keep nothing")
	}
}

func TestFilters(t *testing.T) {
	d := load(t)
	if got := d.ListContainers("h-nas", "", ""); len(got) != 3 {
		t.Errorf("nas has 3 containers, got %d", len(got))
	}
	if got := d.ListContainers("", "monitoring", "exited"); len(got) != 1 || got[0].Name != "monitoring-grafana-1" {
		t.Errorf("exited monitoring = %+v", got)
	}
	if got := d.ListContainers("", "", ""); len(got) != len(d.Containers) {
		t.Error("an empty filter keeps everything")
	}
	if got := d.LatestDeployments(3); len(got) != 3 || got[0].Stack != "worker" {
		t.Errorf("latest deployments = %+v", got)
	}
	if got := d.LatestDeployments(0); len(got) != len(d.Deployments) {
		t.Error("the default limit is 20: all 12 fit")
	}
}

func TestLogs(t *testing.T) {
	d := load(t)
	id := ""
	for _, c := range d.Containers {
		if c.Name == "web-storefront-1" {
			id = c.ID
		}
	}
	all, ok := d.ContainerLogs(id, "2000")
	if !ok || len(all.Lines) != 6 || all.Container != "web-storefront-1" {
		t.Fatalf("logs = %+v ok=%v", all, ok)
	}
	if !strings.Contains(all.Lines[0], "\x1b[36m") {
		t.Error("the colour codes the app must strip are part of the demo")
	}
	if two, _ := d.ContainerLogs(id, "2"); len(two.Lines) != 2 || two.Lines[1] != all.Lines[5] {
		t.Errorf("tail 2 = %+v", two.Lines)
	}
	if _, ok := d.ContainerLogs("nope", "100"); ok {
		t.Error("an unknown container has no logs")
	}
	quiet, ok := d.ContainerLogs(d.Containers[0].ID, "100")
	if !ok || len(quiet.Lines) == 0 {
		t.Error("a container the files say nothing about still answers")
	}
}

func TestDockerSpan(t *testing.T) {
	for in, want := range map[time.Duration]string{
		time.Second: "1 second", 45 * time.Second: "45 seconds", 90 * time.Minute: "1 hour", 5*time.Hour + 20*time.Minute: "5 hours",
		50 * time.Hour: "2 days", 30 * 24 * time.Hour: "4 weeks",
	} {
		if got := dockerSpan(in); got != want {
			t.Errorf("dockerSpan(%v) = %q, want %q", in, got, want)
		}
	}
}
