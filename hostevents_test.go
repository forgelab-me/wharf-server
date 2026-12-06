package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// webhook points the app's notification target at a server that records what it is sent.
type webhook struct {
	mu   sync.Mutex
	text []string
}

func captureNotifications(t *testing.T, a *app) *webhook {
	t.Helper()
	w := &webhook{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var m map[string]string
		_ = json.Unmarshal(body, &m)
		w.mu.Lock()
		w.text = append(w.text, m["text"])
		w.mu.Unlock()
	}))
	t.Cleanup(srv.Close)
	if err := a.keys.SetNotificationTarget("generic", srv.URL); err != nil {
		t.Fatal(err)
	}
	return w
}

// settle waits long enough for the background sends to land, then returns what arrived.
func (w *webhook) settle() []string {
	time.Sleep(250 * time.Millisecond)
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]string(nil), w.text...)
}

// sameMessages says whether got holds exactly one message containing each of
// wants. The messages are sent from separate goroutines, so their order is not
// the order of the events.
func sameMessages(got []string, wants ...string) bool {
	if len(got) != len(wants) {
		return false
	}
	used := make([]bool, len(got))
	for _, w := range wants {
		found := false
		for i, m := range got {
			if !used[i] && strings.Contains(m, w) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func eventsFixture(t *testing.T) (*app, store.Host, *webhook) {
	t.Helper()
	a := newTestNotifyApp(t)
	h, _, err := a.store.UpsertHostByFingerprint("nas-01", "sha256:1")
	if err != nil {
		t.Fatal(err)
	}
	return a, h, captureNotifications(t, a)
}

func report(kind, name string, at time.Time, detail string) hostEventReport {
	return hostEventReport{TimeNano: at.UnixNano(), Kind: kind, ID: "id-" + name, Name: name, StackID: "shop", Service: "web", Detail: detail}
}

func TestApplyEventsStoresTheJournalAndIgnoresReplays(t *testing.T) {
	a, h, _ := eventsFixture(t)
	now := time.Now()
	batch := []hostEventReport{
		report(evStarted, "web-1", now.Add(-2*time.Second), ""),
		report(evCrashed, "web-1", now.Add(-time.Second), "exit 1"),
		{TimeNano: now.UnixNano(), Kind: "made_up", ID: "x", Name: "web-1"}, // unknown kind: dropped
		{Kind: evStarted, ID: "x", Name: "web-1"},                           // no time: dropped
	}
	a.applyEvents(h, batch)
	a.applyEvents(h, batch) // the agent sends it again after a reconnection

	got, err := a.store.ListHostEvents(store.HostEventFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("stored %d events, want 2: %+v", len(got), got)
	}
	if got[0].Kind != evCrashed || got[0].HostName != "nas-01" || got[0].Detail != "exit 1" || got[0].StackID != "shop" {
		t.Fatalf("newest event = %+v", got[0])
	}
}

func TestApplyEventsClipsWhatAnAgentSends(t *testing.T) {
	a, h, _ := eventsFixture(t)
	long := strings.Repeat("x", 5000)
	a.applyEvents(h, []hostEventReport{{TimeNano: time.Now().UnixNano(), Kind: evCrashed, ID: "c", Name: long, Detail: long}})
	got, _ := a.store.ListHostEvents(store.HostEventFilter{})
	if len(got) != 1 || len(got[0].Name) != maxEventField || len(got[0].Detail) != maxEventField {
		t.Fatalf("got %+v", got)
	}
}

func TestStoreKeepsAtMostALimitPerHost(t *testing.T) {
	a, h, _ := eventsFixture(t)
	other, _, _ := a.store.UpsertHostByFingerprint("other", "sha256:2")
	var evs []store.HostEvent
	for i := 1; i <= store.HostEventsPerHostLimit+20; i++ {
		evs = append(evs, store.HostEvent{TimeNano: int64(i), Kind: evStarted, ContainerID: "c"})
	}
	if _, err := a.store.AddHostEvents(h.ID, evs); err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.AddHostEvents(other.ID, evs[:5]); err != nil {
		t.Fatal(err)
	}
	mine, _ := a.store.ListHostEvents(store.HostEventFilter{HostID: h.ID, Limit: 100000})
	if len(mine) != store.HostEventsPerHostLimit {
		t.Fatalf("host kept %d events, want %d", len(mine), store.HostEventsPerHostLimit)
	}
	if mine[0].TimeNano != int64(store.HostEventsPerHostLimit+20) {
		t.Fatalf("newest kept = %d: the oldest should have gone, not the newest", mine[0].TimeNano)
	}
	if theirs, _ := a.store.ListHostEvents(store.HostEventFilter{HostID: other.ID}); len(theirs) != 5 {
		t.Fatalf("another host's events were trimmed: %d", len(theirs))
	}
}

func TestPruneHostEventsDeletesOldRows(t *testing.T) {
	a, h, _ := eventsFixture(t)
	now := time.Now()
	a.store.AddHostEvents(h.ID, []store.HostEvent{
		{TimeNano: now.Add(-40 * 24 * time.Hour).UnixNano(), Kind: evStarted, ContainerID: "old"},
		{TimeNano: now.Add(-time.Hour).UnixNano(), Kind: evStarted, ContainerID: "new"},
	})
	n, err := a.store.PruneHostEvents(now.Add(-eventRetention))
	if err != nil || n != 1 {
		t.Fatalf("pruned %d, err %v", n, err)
	}
	if left, _ := a.store.ListHostEvents(store.HostEventFilter{}); len(left) != 1 || left[0].ContainerID != "new" {
		t.Fatalf("left = %+v", left)
	}
}

func TestListHostEventsFiltersAndPages(t *testing.T) {
	a, h, _ := eventsFixture(t)
	a.store.AddHostEvents(h.ID, []store.HostEvent{
		{TimeNano: 1, Kind: evStarted, ContainerID: "a", StackID: "shop"},
		{TimeNano: 2, Kind: evOOM, ContainerID: "a", StackID: "shop"},
		{TimeNano: 3, Kind: evOOM, ContainerID: "b", StackID: "blog"},
	})
	if got, _ := a.store.ListHostEvents(store.HostEventFilter{Kind: evOOM}); len(got) != 2 {
		t.Errorf("kind filter: %d", len(got))
	}
	if got, _ := a.store.ListHostEvents(store.HostEventFilter{StackID: "shop"}); len(got) != 2 {
		t.Errorf("stack filter: %d", len(got))
	}
	if got, _ := a.store.ListHostEvents(store.HostEventFilter{BeforeNano: 3}); len(got) != 2 || got[0].TimeNano != 2 {
		t.Errorf("paging: %+v", got)
	}
}

func TestAlertOutOfMemoryOncePerQuietPeriod(t *testing.T) {
	a, h, hook := eventsFixture(t)
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evOOM, "web-1", now.Add(-15*time.Minute), ""),
		report(evOOM, "web-1", now.Add(-14*time.Minute), ""), // inside the quiet period
		report(evOOM, "web-1", now, ""),                      // after it
		report(evOOM, "db-1", now, ""),                       // another container
	})
	got := hook.settle()
	if len(got) != 3 {
		t.Fatalf("messages = %q, want 3", got)
	}
	for _, m := range got {
		if !strings.Contains(m, `"nas-01"`) || !strings.Contains(m, "memory") {
			t.Fatalf("message = %q", m)
		}
	}
}

func TestAlertCrashLoopNeedsThreeInTenMinutesAndSaysItOnce(t *testing.T) {
	a, h, hook := eventsFixture(t)
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evCrashed, "web-1", now.Add(-9*time.Minute), "exit 1"),
		report(evCrashed, "web-1", now.Add(-8*time.Minute), "exit 1"),
	})
	if got := hook.settle(); len(got) != 0 {
		t.Fatalf("two crashes are not a loop: %q", got)
	}
	a.applyEvents(h, []hostEventReport{
		report(evCrashed, "web-1", now.Add(-7*time.Minute), "exit 2"),
		report(evCrashed, "web-1", now.Add(-6*time.Minute), "exit 2"),
		report(evCrashed, "web-1", now.Add(-5*time.Minute), "exit 2"),
	})
	got := hook.settle()
	if len(got) != 1 || !strings.Contains(got[0], "keeps crashing") || !strings.Contains(got[0], "exit 2") {
		t.Fatalf("messages = %q, want one crash-loop message", got)
	}
}

func TestAlertCrashesSpreadOverTimeAreNotALoop(t *testing.T) {
	a, h, hook := eventsFixture(t)
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evCrashed, "web-1", now.Add(-50*time.Minute), "exit 1"),
		report(evCrashed, "web-1", now.Add(-30*time.Minute), "exit 1"),
		report(evCrashed, "web-1", now.Add(-10*time.Minute), "exit 1"),
	})
	if got := hook.settle(); len(got) != 0 {
		t.Fatalf("messages = %q", got)
	}
}

func TestAlertUnhealthyThenHealthyAgain(t *testing.T) {
	a, h, hook := eventsFixture(t)
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evHealthy, "web-1", now.Add(-4*time.Minute), ""), // never said it was unhealthy: silent
		report(evUnhealthy, "web-1", now.Add(-3*time.Minute), ""),
		report(evUnhealthy, "web-1", now.Add(-2*time.Minute), ""), // already said
		report(evHealthy, "web-1", now.Add(-time.Minute), ""),
	})
	got := hook.settle()
	if !sameMessages(got, "is unhealthy", "healthy again") {
		t.Fatalf("messages = %q", got)
	}
}

func TestAlertAutoHeal(t *testing.T) {
	a, h, hook := eventsFixture(t)
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evHealed, "web-1", now.Add(-3*time.Minute), "restarted"),
		report(evHealFailed, "web-1", now.Add(-2*time.Minute), "no such container"),
		report(evGaveUp, "web-1", now.Add(-time.Minute), "3 restarts in the last 30 minutes"),
	})
	got := hook.settle()
	if !sameMessages(got, "has been restarted", "no such container", "gave up") {
		t.Fatalf("messages = %q", got)
	}
}

func TestAlertsNeverSpeakOfRoutineEvents(t *testing.T) {
	a, h, hook := eventsFixture(t)
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evStarted, "web-1", now.Add(-3*time.Minute), ""),
		report(evStopped, "web-1", now.Add(-2*time.Minute), "exit 143"),
		report(evExited, "job-1", now.Add(-time.Minute), "exit 0"),
	})
	if got := hook.settle(); len(got) != 0 {
		t.Fatalf("messages = %q", got)
	}
	if stored, _ := a.store.ListHostEvents(store.HostEventFilter{}); len(stored) != 3 {
		t.Fatalf("routine events must still be in the journal, got %d", len(stored))
	}
}

func TestAlertsAreSwitchedOffPerCategory(t *testing.T) {
	a, h, hook := eventsFixture(t)
	if err := a.store.SetAlertSettings(store.AlertSettings{}); err != nil { // everything off
		t.Fatal(err)
	}
	now := time.Now()
	a.applyEvents(h, []hostEventReport{
		report(evOOM, "web-1", now, ""),
		report(evUnhealthy, "web-1", now, ""),
		report(evGaveUp, "web-1", now, "x"),
		report(evCrashed, "web-1", now.Add(-3*time.Second), "exit 1"),
		report(evCrashed, "web-1", now.Add(-2*time.Second), "exit 1"),
		report(evCrashed, "web-1", now.Add(-time.Second), "exit 1"),
	})
	if got := hook.settle(); len(got) != 0 {
		t.Fatalf("messages = %q", got)
	}
}

func TestAlertsDefaultToOn(t *testing.T) {
	a, _, _ := eventsFixture(t)
	s, err := a.store.GetAlertSettings()
	if err != nil || !(s.OOM && s.Unhealthy && s.CrashLoop && s.Heal) {
		t.Fatalf("settings = %+v, err %v", s, err)
	}
}

func TestAlertsSkipEventsFromThePast(t *testing.T) {
	a, h, hook := eventsFixture(t)
	a.applyEvents(h, []hostEventReport{report(evOOM, "web-1", time.Now().Add(-3*time.Hour), "")})
	if got := hook.settle(); len(got) != 0 {
		t.Fatalf("messages = %q", got)
	}
	if stored, _ := a.store.ListHostEvents(store.HostEventFilter{}); len(stored) != 1 {
		t.Fatal("an old event still belongs in the journal")
	}
}

func TestAlertsAreNotRepeatedWhenTheAgentReplays(t *testing.T) {
	a, h, hook := eventsFixture(t)
	batch := []hostEventReport{report(evOOM, "web-1", time.Now(), "")}
	a.applyEvents(h, batch)
	// a different container name would not be debounced: only the dedupe of the journal can stop this
	a.notifyState.alerts = newAlertState()
	a.applyEvents(h, batch)
	if got := hook.settle(); len(got) != 1 {
		t.Fatalf("messages = %q, want 1", got)
	}
}

func TestTunnelMessageCarriesEvents(t *testing.T) {
	var msg tunnelMessage
	raw := `{"type":"events","events":[{"time_nano":5,"kind":"oom","id":"c1","name":"web-1","image":"nginx","stack_id":"shop","service":"web","detail":"d"}]}`
	if err := json.Unmarshal([]byte(raw), &msg); err != nil {
		t.Fatal(err)
	}
	if msg.Type != "events" || len(msg.Events) != 1 || msg.Events[0].Kind != "oom" || msg.Events[0].StackID != "shop" {
		t.Fatalf("msg = %+v", msg)
	}
}

func TestEventsPageListsFiltersAndWarnsAboutOldAgents(t *testing.T) {
	a, h, _ := eventsFixture(t)
	if err := a.store.ApproveHost(h.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	a.store.SetHostAgentVersion(h.ID, "0.12.1") // too old to send events
	now := time.Now()
	a.store.AddHostEvents(h.ID, []store.HostEvent{
		{TimeNano: now.Add(-time.Minute).UnixNano(), Kind: evOOM, ContainerID: "a", Name: "web-1", StackID: "shop", Detail: "boom"},
		{TimeNano: now.UnixNano(), Kind: evStarted, ContainerID: "b", Name: "hand-made"},
	})

	body := get(a.eventsHandler, "/events", nil).Body.String()
	for _, want := range []string{"web-1", "Out of memory", "hand-made", "outside Wharf", "nas-01", "0.13.0", "send no events yet"} {
		if !strings.Contains(body, want) {
			t.Errorf("page lacks %q", want)
		}
	}

	filtered := get(a.eventsHandler, "/events?kind=oom", nil).Body.String()
	if strings.Contains(filtered, "hand-made") || !strings.Contains(filtered, "web-1") {
		t.Errorf("kind filter did not apply")
	}

	if w := get(a.eventsHandler, "/events?kind=bogus", nil); w.Code != http.StatusBadRequest {
		t.Errorf("unknown kind: status %d", w.Code)
	}
	if w := get(a.eventsHandler, "/events?before=abc", nil); w.Code != http.StatusBadRequest {
		t.Errorf("bad before: status %d", w.Code)
	}

	a.store.SetHostAgentVersion(h.ID, minAgentForEvents)
	if body := get(a.eventsHandler, "/events", nil).Body.String(); strings.Contains(body, "send no events yet") {
		t.Errorf("a host on the minimum version was reported as too old")
	}
}

func TestEventsPageOffersOlderEvents(t *testing.T) {
	a, h, _ := eventsFixture(t)
	var evs []store.HostEvent
	for i := 1; i <= 250; i++ {
		evs = append(evs, store.HostEvent{TimeNano: int64(i) * 1000, Kind: evStarted, ContainerID: "c", Name: "web-1"})
	}
	a.store.AddHostEvents(h.ID, evs)
	body := get(a.eventsHandler, "/events", nil).Body.String()
	if !strings.Contains(body, "Older events") || !strings.Contains(body, "before=51000") {
		t.Fatalf("no link to the next page (or the wrong cursor)")
	}
	older := get(a.eventsHandler, "/events?before=51000", nil).Body.String()
	if strings.Contains(older, "Older events") {
		t.Errorf("last page still links to older events")
	}
}

func TestAgentTooOldForEvents(t *testing.T) {
	for v, old := range map[string]bool{"": true, "0.12.1": true, "0.13.0": false, "0.14.0": false} {
		if got := agentTooOldForEvents(v); got != old {
			t.Errorf("agentTooOldForEvents(%q) = %v, want %v", v, got, old)
		}
	}
}
