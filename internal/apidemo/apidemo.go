// Package apidemo is a fictional Wharf installation: three hosts, six stacks,
// their containers, a journal of events, the latest deployments, backups and
// CPU/memory figures, in the exact shape of the JSON API (docs/openapi.yaml).
//
// It is data, not a server. The API's tests hold it to the spec, so what a
// demo shows cannot drift from what the controller sends; a demo server, an
// app's demo mode or a screenshot all read the same files.
//
// Times in the files are "how long ago", so a dataset loaded now looks like it
// has just been living: nothing in it ages. Nothing here is real, and nothing
// here may ever name a real host, person or address.
package apidemo

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

//go:embed fixtures/*.json
var files embed.FS

// The types below are the API's schemas, with the same JSON names.

type Host struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"`
	Online       bool   `json:"online"`
	Address      string `json:"address,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
	LastSeenAt   string `json:"last_seen_at,omitempty"`
}

type Stack struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Host       string `json:"host"`
	Trigger    string `json:"trigger"`
	LastStatus string `json:"last_deployment_status,omitempty"`
	State      string `json:"state"`
	StateLabel string `json:"state_label"`
	Running    int    `json:"running"`
	Total      int    `json:"total"`
}

type Container struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Image    string `json:"image"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Ports    string `json:"ports,omitempty"`
	Created  string `json:"created,omitempty"`
	HostID   string `json:"host_id"`
	HostName string `json:"host_name,omitempty"`
	StackID  string `json:"stack_id,omitempty"`
	Service  string `json:"service,omitempty"`
}

type Deployment struct {
	ID        string `json:"id"`
	StackID   string `json:"stack_id"`
	Stack     string `json:"stack"`
	Host      string `json:"host"`
	Action    string `json:"action"`
	Trigger   string `json:"trigger"`
	Status    string `json:"status"`
	CreatedAt string `json:"created_at"`
}

type Event struct {
	ID          int64  `json:"id"`
	HostID      string `json:"host_id"`
	HostName    string `json:"host_name"`
	Time        string `json:"time"`
	TimeNano    int64  `json:"time_nano"`
	Kind        string `json:"kind"`
	ContainerID string `json:"container_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Image       string `json:"image,omitempty"`
	StackID     string `json:"stack_id,omitempty"`
	Service     string `json:"service,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

type Logs struct {
	Container string   `json:"container"`
	Tail      string   `json:"tail"`
	Lines     []string `json:"lines"`
}

// Dataset is one loading of the fixtures, dated at the moment it was loaded.
type Dataset struct {
	Now         time.Time // the instant the times are relative to
	Hosts       []Host
	Stacks      []Stack
	Containers  []Container
	Deployments []Deployment // newest first
	Events      []Event      // newest first
	logs        map[string][]string

	// figures.go; the two maps are by id, and only hold what a connected host can answer.
	Backups        Backups
	HostStats      map[string]HostStats
	ContainerStats map[string]ContainerStats
	StackStats     []StackStats
}

type rawHost struct {
	Host
	SeenAgo string `json:"seen_ago"`
}

type rawStack struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Host       string `json:"host"` // a host id
	Trigger    string `json:"trigger"`
	LastStatus string `json:"last_deployment_status"`
}

type rawContainer struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Image     string `json:"image"`
	Host      string `json:"host"`
	Stack     string `json:"stack"`
	Service   string `json:"service"`
	Ports     string `json:"ports"`
	State     string `json:"state"`
	For       string `json:"for"`        // how long ago it was created
	ExitedAgo string `json:"exited_ago"` // exited containers only
	ExitCode  int    `json:"exit_code"`
	Health    string `json:"health"`
}

type rawDeployment struct {
	Stack   string `json:"stack"` // a stack id
	Action  string `json:"action"`
	Trigger string `json:"trigger"`
	Status  string `json:"status"`
	Ago     string `json:"ago"`
}

type rawEvent struct {
	Host      string `json:"host"` // a host id
	Kind      string `json:"kind"`
	Container string `json:"container"` // a container name
	Ago       string `json:"ago"`
	Detail    string `json:"detail"`
}

type rawLine struct {
	Ago  string `json:"ago"`
	Text string `json:"text"`
}

func read[T any](name string) (T, error) {
	var v T
	b, err := files.ReadFile("fixtures/" + name)
	if err != nil {
		return v, err
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return v, fmt.Errorf("%s: %w", name, err)
	}
	return v, nil
}

func ago(now time.Time, s string) (time.Time, error) {
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return time.Time{}, fmt.Errorf("bad duration %q", s)
	}
	return now.Add(-d), nil
}

// Load builds the dataset as it would look at now. It fails, naming the
// culprit, when a file points at something that does not exist.
func Load(now time.Time) (*Dataset, error) {
	now = now.UTC()
	rawHosts, err := read[[]rawHost]("hosts.json")
	if err != nil {
		return nil, err
	}
	rawStacks, err := read[[]rawStack]("stacks.json")
	if err != nil {
		return nil, err
	}
	rawContainers, err := read[[]rawContainer]("containers.json")
	if err != nil {
		return nil, err
	}
	rawDeployments, err := read[[]rawDeployment]("deployments.json")
	if err != nil {
		return nil, err
	}
	rawEvents, err := read[[]rawEvent]("events.json")
	if err != nil {
		return nil, err
	}
	rawLogs, err := read[map[string][]rawLine]("logs.json")
	if err != nil {
		return nil, err
	}

	d := &Dataset{Now: now, logs: map[string][]string{}}
	hostName := map[string]string{}
	for _, h := range rawHosts {
		host := h.Host
		if h.SeenAgo != "" {
			t, err := ago(now, h.SeenAgo)
			if err != nil {
				return nil, fmt.Errorf("host %s: %w", h.ID, err)
			}
			host.LastSeenAt = t.Format(time.RFC3339)
		}
		hostName[host.ID] = host.Name
		d.Hosts = append(d.Hosts, host)
	}

	byName := map[string]Container{}
	for _, c := range rawContainers {
		if hostName[c.Host] == "" {
			return nil, fmt.Errorf("container %s: unknown host %q", c.Name, c.Host)
		}
		created, err := ago(now, c.For)
		if err != nil {
			return nil, fmt.Errorf("container %s: %w", c.Name, err)
		}
		status := "Up " + dockerSpan(now.Sub(created))
		if c.State == "exited" {
			exited, err := ago(now, c.ExitedAgo)
			if err != nil {
				return nil, fmt.Errorf("container %s: %w", c.Name, err)
			}
			status = fmt.Sprintf("Exited (%d) %s ago", c.ExitCode, dockerSpan(now.Sub(exited)))
		} else if c.Health != "" {
			status += " (" + c.Health + ")"
		}
		ct := Container{
			ID: c.ID, Name: c.Name, Image: c.Image, State: c.State, Status: status, Ports: c.Ports,
			// The way Docker words it in a container listing.
			Created: created.Format("2006-01-02 15:04:05 -0700 MST"),
			HostID:  c.Host, HostName: hostName[c.Host], StackID: c.Stack, Service: c.Service,
		}
		d.Containers = append(d.Containers, ct)
		byName[ct.Name] = ct
	}

	for _, s := range rawStacks {
		if hostName[s.Host] == "" {
			return nil, fmt.Errorf("stack %s: unknown host %q", s.ID, s.Host)
		}
		st := Stack{ID: s.ID, Name: s.Name, Host: hostName[s.Host], Trigger: s.Trigger, LastStatus: s.LastStatus}
		for _, c := range d.Containers {
			if c.StackID == s.ID {
				st.Total++
				if c.State == "running" {
					st.Running++
				}
			}
		}
		// The state follows the containers, so the two cannot disagree.
		switch {
		case st.Total == 0:
			st.State, st.StateLabel = "muted", "no containers"
		case st.Running == st.Total:
			st.State, st.StateLabel = "ok", fmt.Sprintf("running %d/%d", st.Running, st.Total)
		case st.Running == 0:
			st.State, st.StateLabel = "bad", fmt.Sprintf("down %d/%d", st.Running, st.Total)
		default:
			st.State, st.StateLabel = "warn", fmt.Sprintf("partial %d/%d", st.Running, st.Total)
		}
		d.Stacks = append(d.Stacks, st)
	}
	stackByID := map[string]Stack{}
	for _, s := range d.Stacks {
		stackByID[s.ID] = s
	}

	type dated struct {
		at time.Time
		d  Deployment
	}
	var deps []dated
	for _, r := range rawDeployments {
		s, ok := stackByID[r.Stack]
		if !ok {
			return nil, fmt.Errorf("deployment: unknown stack %q", r.Stack)
		}
		at, err := ago(now, r.Ago)
		if err != nil {
			return nil, fmt.Errorf("deployment of %s: %w", r.Stack, err)
		}
		deps = append(deps, dated{at, Deployment{
			StackID: s.ID, Stack: s.Name, Host: s.Host, Action: r.Action, Trigger: r.Trigger,
			Status: r.Status, CreatedAt: at.Format(time.RFC3339),
		}})
	}
	sort.SliceStable(deps, func(i, j int) bool { return deps[i].at.After(deps[j].at) })
	for i, x := range deps {
		x.d.ID = fmt.Sprintf("demo-%02d", len(deps)-i) // counted from the oldest
		d.Deployments = append(d.Deployments, x.d)
	}

	type evAt struct {
		at time.Time
		e  Event
	}
	var evs []evAt
	for _, r := range rawEvents {
		if hostName[r.Host] == "" {
			return nil, fmt.Errorf("event %s: unknown host %q", r.Kind, r.Host)
		}
		c, ok := byName[r.Container]
		if !ok {
			return nil, fmt.Errorf("event %s: unknown container %q", r.Kind, r.Container)
		}
		at, err := ago(now, r.Ago)
		if err != nil {
			return nil, fmt.Errorf("event %s of %s: %w", r.Kind, r.Container, err)
		}
		evs = append(evs, evAt{at, Event{
			HostID: r.Host, HostName: hostName[r.Host],
			Kind: r.Kind, ContainerID: c.ID, Name: c.Name, Image: c.Image, StackID: c.StackID, Service: c.Service, Detail: r.Detail,
		}})
	}
	// Oldest first to number them, newest first to serve them.
	sort.SliceStable(evs, func(i, j int) bool { return evs[i].at.Before(evs[j].at) })
	for i := range evs {
		// A page is cut at a time_nano: two events of the same instant would lose one of them.
		if i > 0 && !evs[i].at.After(evs[i-1].at) {
			evs[i].at = evs[i-1].at.Add(time.Millisecond)
		}
		evs[i].e.ID = int64(i + 1)
		evs[i].e.Time = evs[i].at.Format(time.RFC3339Nano)
		evs[i].e.TimeNano = evs[i].at.UnixNano()
	}
	for i := len(evs) - 1; i >= 0; i-- {
		d.Events = append(d.Events, evs[i].e)
	}

	for name, lines := range rawLogs {
		c, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("logs: unknown container %q", name)
		}
		for _, l := range lines {
			at, err := ago(now, l.Ago)
			if err != nil {
				return nil, fmt.Errorf("logs of %s: %w", name, err)
			}
			d.logs[c.ID] = append(d.logs[c.ID], at.Format(time.RFC3339Nano)+" "+l.Text)
		}
	}
	if err := d.loadFigures(); err != nil {
		return nil, err
	}
	return d, nil
}

// dockerSpan words a duration the way `docker ps` does.
func dockerSpan(d time.Duration) string {
	plural := func(n int, unit string) string {
		if n == 1 {
			return "1 " + unit
		}
		return fmt.Sprintf("%d %ss", n, unit)
	}
	switch {
	case d < time.Minute:
		return plural(int(d/time.Second), "second")
	case d < time.Hour:
		return plural(int(d/time.Minute), "minute")
	case d < 24*time.Hour:
		return plural(int(d/time.Hour), "hour")
	case d < 14*24*time.Hour:
		return plural(int(d/(24*time.Hour)), "day")
	default:
		return plural(int(d/(7*24*time.Hour)), "week")
	}
}

// ListContainers filters the way GET /api/v1/containers does; an empty filter keeps everything.
func (d *Dataset) ListContainers(host, stack, state string) []Container {
	out := []Container{}
	for _, c := range d.Containers {
		if (host != "" && c.HostID != host) || (stack != "" && c.StackID != stack) || (state != "" && c.State != state) {
			continue
		}
		out = append(out, c)
	}
	return out
}

func (d *Dataset) Container(id string) (Container, bool) {
	for _, c := range d.Containers {
		if c.ID == id {
			return c, true
		}
	}
	return Container{}, false
}

// LatestDeployments is GET /api/v1/deployments: 20 by default, 100 at most.
func (d *Dataset) LatestDeployments(limit int) []Deployment {
	if limit < 1 {
		limit = 20
	}
	limit = min(limit, 100)
	return append([]Deployment{}, d.Deployments[:min(limit, len(d.Deployments))]...)
}

// EventFilter is what GET /api/v1/events accepts.
type EventFilter struct {
	Host, Kind, Stack string
	Before            int64 // only events strictly older than this time_nano
	Limit             int   // 100 by default, 200 at most
}

// ListEvents is GET /api/v1/events: newest first, paged with Before.
func (d *Dataset) ListEvents(f EventFilter) []Event {
	if f.Limit < 1 {
		f.Limit = 100
	}
	f.Limit = min(f.Limit, 200)
	out := []Event{}
	for _, e := range d.Events {
		if (f.Host != "" && e.HostID != f.Host) || (f.Kind != "" && e.Kind != f.Kind) || (f.Stack != "" && e.StackID != f.Stack) {
			continue
		}
		if f.Before > 0 && e.TimeNano >= f.Before {
			continue
		}
		out = append(out, e)
		if len(out) == f.Limit {
			break
		}
	}
	return out
}

// ContainerLogs is GET /api/v1/containers/{id}/logs. tail is a number of
// lines; a container the files say nothing about gets a quiet log.
func (d *Dataset) ContainerLogs(id, tail string) (Logs, bool) {
	c, ok := d.Container(id)
	if !ok {
		return Logs{}, false
	}
	lines := d.logs[id]
	if len(lines) == 0 {
		lines = []string{"(nothing logged recently)"}
	}
	if n, err := strconv.Atoi(strings.TrimSpace(tail)); err == nil && n > 0 && n < len(lines) {
		lines = lines[len(lines)-n:]
	}
	return Logs{Container: c.Name, Tail: tail, Lines: append([]string{}, lines...)}, true
}
