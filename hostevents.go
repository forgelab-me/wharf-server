// The journal of what happens to containers on the fleet's hosts, as reported
// by each agent from `docker events` (cf. the agent's events.go), and the
// notifications drawn from it. Includes what happened outside Wharf: a
// container started by hand, one that belongs to no stack. Cf. ARCHITECTURE.md,
// "Journal des événements Docker, alertes étendues et auto-heal".
package main

import (
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// minAgentForEvents is the first agent that sends "events" and heals. An older
// one never sends the message, so its host simply has an empty journal.
const minAgentForEvents = "0.13.0"

func agentTooOldForEvents(agentVersion string) bool {
	return agentVersion == "" || semverLess(agentVersion, minAgentForEvents)
}

// Event kinds, as the agent names them.
const (
	evOOM        = "oom"
	evCrashed    = "crashed"
	evExited     = "exited"
	evStopped    = "stopped"
	evStarted    = "started"
	evUnhealthy  = "unhealthy"
	evHealthy    = "healthy"
	evHealed     = "healed"
	evHealFailed = "heal_failed"
	evGaveUp     = "heal_gave_up"
)

// eventKinds lists the kinds in the order the filter shows them, with their label.
var eventKinds = []struct{ Key, Label string }{
	{evOOM, "Out of memory"},
	{evCrashed, "Crashed"},
	{evUnhealthy, "Unhealthy"},
	{evHealthy, "Healthy again"},
	{evHealed, "Healed (restarted)"},
	{evHealFailed, "Heal failed"},
	{evGaveUp, "Heal gave up"},
	{evExited, "Exited"},
	{evStopped, "Stopped"},
	{evStarted, "Started"},
}

func isEventKind(k string) bool {
	for _, e := range eventKinds {
		if e.Key == k {
			return true
		}
	}
	return false
}

// hostEventReport is one event as the agent sends it.
type hostEventReport struct {
	TimeNano int64  `json:"time_nano"`
	Kind     string `json:"kind"`
	ID       string `json:"id"`
	Name     string `json:"name"`
	Image    string `json:"image,omitempty"`
	StackID  string `json:"stack_id,omitempty"`
	Service  string `json:"service,omitempty"`
	Detail   string `json:"detail,omitempty"`
}

const (
	// maxEventsPerMessage and the field limit bound what an agent can make the controller store.
	maxEventsPerMessage = 1000
	maxEventField       = 300

	eventRetention = 30 * 24 * time.Hour

	// A notification about an event older than this would be news from the past.
	alertFreshness = time.Hour

	oomQuiet        = 10 * time.Minute // at most one out-of-memory message per container in this time
	crashLoopCount  = 3                // crashes...
	crashLoopWindow = 10 * time.Minute // ...within this time are a loop
	crashLoopQuiet  = 30 * time.Minute // a loop is announced again after this long without a crash
)

func clipField(s string) string {
	if len(s) > maxEventField {
		return s[:maxEventField]
	}
	return s
}

// applyEvents stores one "events" message from a host and alerts about what is new.
func (a *app) applyEvents(host store.Host, reports []hostEventReport) {
	if len(reports) > maxEventsPerMessage {
		reports = reports[len(reports)-maxEventsPerMessage:]
	}
	events := make([]store.HostEvent, 0, len(reports))
	for _, r := range reports {
		if !isEventKind(r.Kind) || r.ID == "" || r.TimeNano <= 0 {
			continue
		}
		events = append(events, store.HostEvent{
			TimeNano: r.TimeNano, Kind: r.Kind, ContainerID: clipField(r.ID), Name: clipField(r.Name),
			Image: clipField(r.Image), StackID: clipField(r.StackID), Service: clipField(r.Service), Detail: clipField(r.Detail),
		})
	}
	var added []store.HostEvent
	if err := retryOnBusy(func() (err error) { added, err = a.store.AddHostEvents(host.ID, events); return }); err != nil {
		log.Println("events: store for", host.ID, "failed:", err)
		return
	}
	a.alertOnEvents(host, added, time.Now())
}

// alertState is what the event alerts remember between events, in memory like
// the other notifications' (cf. notifyState): lost on a restart, which at worst
// repeats one message.
type alertState struct {
	mu          sync.Mutex
	oomLast     map[string]time.Time   // container -> its last out-of-memory message
	crashes     map[string][]time.Time // container -> recent crashes
	loopAt      map[string]time.Time   // container -> when its crash loop was announced
	unhealthyAt map[string]bool        // container -> an "unhealthy" message went out
}

func newAlertState() *alertState {
	return &alertState{
		oomLast:     map[string]time.Time{},
		crashes:     map[string][]time.Time{},
		loopAt:      map[string]time.Time{},
		unhealthyAt: map[string]bool{},
	}
}

// alertOnEvents sends the notifications the new events call for. A container is
// known by host and name, not id: a redeploy gives it a new id and the loop it
// was in is still the same loop.
func (a *app) alertOnEvents(host store.Host, events []store.HostEvent, now time.Time) {
	if len(events) == 0 {
		return
	}
	settings, err := a.store.GetAlertSettings()
	if err != nil {
		log.Println("events: alert settings:", err)
		return
	}
	st := a.notifyState.alerts
	st.mu.Lock()
	var messages []string
	for _, e := range events {
		at := e.At()
		if now.Sub(at) > alertFreshness {
			continue
		}
		name := e.Name
		if name == "" {
			name = e.ContainerID
		}
		key := host.ID + "/" + name
		where := fmt.Sprintf("container %q on %q", name, host.Name)
		switch e.Kind {
		case evOOM:
			if !settings.OOM {
				continue
			}
			if last, ok := st.oomLast[key]; ok && at.Sub(last) < oomQuiet {
				continue
			}
			st.oomLast[key] = at
			messages = append(messages, fmt.Sprintf("Wharf: %s ran out of memory and was killed", where))
		case evCrashed:
			recent := st.crashes[key][:0:0]
			for _, t := range st.crashes[key] {
				if at.Sub(t) < crashLoopWindow {
					recent = append(recent, t)
				}
			}
			recent = append(recent, at)
			st.crashes[key] = recent
			if announced, ok := st.loopAt[key]; ok && at.Sub(announced) >= crashLoopQuiet {
				delete(st.loopAt, key) // it had been quiet for long enough: a new loop
			}
			if !settings.CrashLoop || len(recent) < crashLoopCount {
				continue
			}
			if _, ok := st.loopAt[key]; ok {
				st.loopAt[key] = at // still looping: keep the announcement alive
				continue
			}
			st.loopAt[key] = at
			messages = append(messages, fmt.Sprintf("Wharf: %s keeps crashing: %d times in %d minutes (last: %s)",
				where, len(recent), int(crashLoopWindow.Minutes()), e.Detail))
		case evUnhealthy:
			if !settings.Unhealthy || st.unhealthyAt[key] {
				continue
			}
			st.unhealthyAt[key] = true
			messages = append(messages, fmt.Sprintf("Wharf: %s is unhealthy", where))
		case evHealthy:
			if st.unhealthyAt[key] {
				delete(st.unhealthyAt, key)
				if settings.Unhealthy {
					messages = append(messages, fmt.Sprintf("Wharf: %s is healthy again", where))
				}
			}
		case evHealed:
			if settings.Heal {
				messages = append(messages, fmt.Sprintf("Wharf: %s was unhealthy and has been restarted (auto-heal)", where))
			}
		case evHealFailed:
			if settings.Heal {
				messages = append(messages, fmt.Sprintf("Wharf: auto-heal could not restart %s: %s", where, e.Detail))
			}
		case evGaveUp:
			if settings.Heal {
				messages = append(messages, fmt.Sprintf("Wharf: auto-heal gave up on %s: %s", where, e.Detail))
			}
		}
	}
	st.mu.Unlock()
	for _, m := range messages {
		a.notify(m)
	}
}

// pruneHostEvents deletes the journal's old rows; once a day.
func registerHostEventsPruning(a *app) error {
	_, err := a.cron.AddFunc("17 4 * * *", func() {
		n, err := a.store.PruneHostEvents(time.Now().Add(-eventRetention))
		if err != nil {
			log.Println("events: prune:", err)
			return
		}
		if n > 0 {
			log.Printf("events: removed %d events older than %d days", n, int(eventRetention.Hours()/24))
		}
	})
	return err
}

// eventsHandler serves GET /events: the journal, filtered by host, kind and
// stack, 200 at a time with a link to the next older page.
func (a *app) eventsHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.HostEventFilter{
		HostID:  q.Get("host"),
		Kind:    q.Get("kind"),
		StackID: q.Get("stack"),
		Limit:   200,
	}
	if f.Kind != "" && !isEventKind(f.Kind) {
		http.Error(w, "unknown kind", http.StatusBadRequest)
		return
	}
	if before := q.Get("before"); before != "" {
		n, err := strconv.ParseInt(before, 10, 64)
		if err != nil || n <= 0 {
			http.Error(w, "invalid before", http.StatusBadRequest)
			return
		}
		f.BeforeNano = n
	}
	// One more than shown tells whether an older page exists.
	f.Limit++
	events, err := a.store.ListHostEvents(f)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var olderLink string
	if len(events) == f.Limit {
		events = events[:f.Limit-1]
		next := q
		next.Set("before", strconv.FormatInt(events[len(events)-1].TimeNano, 10))
		olderLink = "/events?" + next.Encode()
	}

	hosts, err := a.store.ListHosts()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var oldAgents []string
	for _, h := range hosts {
		if h.Status == "connected" && agentTooOldForEvents(h.AgentVersion) {
			oldAgents = append(oldAgents, h.Name)
		}
	}

	rows := make([]eventRow, 0, len(events))
	for _, e := range events {
		rows = append(rows, eventRow{
			HostEvent: e,
			When:      e.At().Local().Format("2006-01-02 15:04:05"),
			Label:     eventLabel(e.Kind),
			Tone:      eventTone(e.Kind),
		})
	}
	data := map[string]any{
		"Title":     "Events",
		"Nav":       "events",
		"Events":    rows,
		"Hosts":     hosts,
		"Kinds":     eventKinds,
		"Host":      f.HostID,
		"Kind":      f.Kind,
		"Stack":     f.StackID,
		"OlderLink": olderLink,
		"OldAgents": oldAgents,
		"MinAgent":  minAgentForEvents,
		"Retention": int(eventRetention.Hours() / 24),
	}
	render(w, r, "layout", "events.html", data)
}

type eventRow struct {
	store.HostEvent
	When  string
	Label string
	Tone  string // the badge colour: failed, warning, succeeded or unknown
}

func eventLabel(kind string) string {
	for _, k := range eventKinds {
		if k.Key == kind {
			return k.Label
		}
	}
	return strings.ReplaceAll(kind, "_", " ")
}

func eventTone(kind string) string {
	switch kind {
	case evOOM, evCrashed, evHealFailed, evGaveUp:
		return "failed"
	case evUnhealthy:
		return "warning"
	case evHealthy, evHealed:
		return "succeeded"
	}
	return "unknown"
}

// alertDetail is what the audit log says the alerts were set to.
func alertDetail(s store.AlertSettings) string {
	return fmt.Sprintf("oom=%t unhealthy=%t crash_loop=%t heal=%t", s.OOM, s.Unhealthy, s.CrashLoop, s.Heal)
}

// saveAlertSettingsHandler serves POST /settings/notifications/alerts.
func (a *app) saveAlertSettingsHandler(w http.ResponseWriter, r *http.Request) {
	s := store.AlertSettings{
		OOM:       r.FormValue("oom") == "on",
		Unhealthy: r.FormValue("unhealthy") == "on",
		CrashLoop: r.FormValue("crash_loop") == "on",
		Heal:      r.FormValue("heal") == "on",
	}
	if err := a.store.SetAlertSettings(s); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "notifications.alerts_change", "", alertDetail(s))
	redirectWithSaved(w, r, "/settings/notifications")
}
