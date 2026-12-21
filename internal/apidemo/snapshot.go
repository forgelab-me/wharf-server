package apidemo

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// snapshot.json is the dataset as Load builds it at one instant (Reference),
// with everything computed. A consumer that cannot run this package reads it,
// moves every time forward by "now - reference" and answers from it: the ages
// stay what they were, so "Up 5 hours" stays true and nothing in it ages.
// Regenerate it with:
//
//	go test ./internal/apidemo -run 'TestSnapshotIsUpToDate|TestGolden' -update
//
//go:embed snapshot.json
var snapshotJSON []byte

// Reference is the instant snapshot.json and golden.json are made at.
var Reference = time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)

const dockerTime = "2006-01-02 15:04:05 -0700 MST"

// Snapshot is the file's shape.
type Snapshot struct {
	Reference   string              `json:"reference"`
	Hosts       []Host              `json:"hosts"`
	Stacks      []Stack             `json:"stacks"`
	Containers  []Container         `json:"containers"`
	Deployments []Deployment        `json:"deployments"`
	Events      []Event             `json:"events"`
	Logs        map[string][]string `json:"logs"` // by container id; every line starts with its RFC 3339 time

	Backups        Backups                   `json:"backups"`
	HostStats      map[string]HostStats      `json:"host_stats"`      // by host id; an offline host has none
	ContainerStats map[string]ContainerStats `json:"container_stats"` // by container id
	StackStats     []StackStats              `json:"stack_stats"`
}

// Snapshot captures the dataset, to be written to snapshot.json.
func (d *Dataset) Snapshot() Snapshot {
	return Snapshot{
		Reference: d.Now.UTC().Format(time.RFC3339), Hosts: d.Hosts, Stacks: d.Stacks, Containers: d.Containers,
		Deployments: d.Deployments, Events: d.Events, Logs: d.logs,
		Backups: d.Backups, HostStats: d.HostStats, ContainerStats: d.ContainerStats, StackStats: d.StackStats,
	}
}

// FromSnapshot is the rule a consumer must follow: every time moves by now
// minus the snapshot's reference. The fields that hold one are: a host's
// last_seen_at, a deployment's created_at, an event's time and time_nano, a
// container's created (Docker's format), a backup run's started_at and
// finished_at, and the first word of each log line.
func FromSnapshot(raw []byte, now time.Time) (*Dataset, error) {
	var s Snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	ref, err := time.Parse(time.RFC3339, s.Reference)
	if err != nil {
		return nil, fmt.Errorf("snapshot reference: %w", err)
	}
	delta := now.UTC().Sub(ref)
	shift := func(layout, v string) (string, error) {
		t, err := time.Parse(layout, v)
		if err != nil {
			return "", err
		}
		return t.Add(delta).UTC().Format(layout), nil
	}
	d := &Dataset{Now: now.UTC(), Hosts: s.Hosts, Stacks: s.Stacks, Containers: s.Containers,
		Deployments: s.Deployments, Events: s.Events, logs: map[string][]string{},
		Backups: s.Backups, HostStats: s.HostStats, ContainerStats: s.ContainerStats, StackStats: s.StackStats}
	for i := range d.Hosts {
		if d.Hosts[i].LastSeenAt != "" {
			if d.Hosts[i].LastSeenAt, err = shift(time.RFC3339, d.Hosts[i].LastSeenAt); err != nil {
				return nil, err
			}
		}
	}
	for i := range d.Containers {
		if d.Containers[i].Created, err = shift(dockerTime, d.Containers[i].Created); err != nil {
			return nil, err
		}
	}
	for i := range d.Deployments {
		if d.Deployments[i].CreatedAt, err = shift(time.RFC3339, d.Deployments[i].CreatedAt); err != nil {
			return nil, err
		}
	}
	for i := range d.Events {
		if d.Events[i].Time, err = shift(time.RFC3339Nano, d.Events[i].Time); err != nil {
			return nil, err
		}
		d.Events[i].TimeNano += delta.Nanoseconds()
	}
	shiftRuns := func(runs []BackupRun) error {
		for i := range runs {
			if runs[i].StartedAt, err = shift(time.RFC3339, runs[i].StartedAt); err != nil {
				return err
			}
			if runs[i].FinishedAt != "" {
				if runs[i].FinishedAt, err = shift(time.RFC3339, runs[i].FinishedAt); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := shiftRuns(d.Backups.Controller.Runs); err != nil {
		return nil, err
	}
	for _, j := range d.Backups.Jobs {
		if err := shiftRuns(j.Runs); err != nil {
			return nil, err
		}
	}
	for id, lines := range s.Logs {
		for _, l := range lines {
			stamp, text, _ := strings.Cut(l, " ")
			moved, err := shift(time.RFC3339Nano, stamp)
			if err != nil {
				return nil, err
			}
			d.logs[id] = append(d.logs[id], moved+" "+text)
		}
	}
	return d, nil
}

// Embedded returns the embedded snapshot, moved to now.
func Embedded(now time.Time) (*Dataset, error) { return FromSnapshot(snapshotJSON, now) }
