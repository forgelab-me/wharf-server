package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// HostEventsPerHostLimit bounds what one host can keep: a container that dies
// and is restarted every second must not fill the database.
const HostEventsPerHostLimit = 5000

// HostEvent is one thing an agent saw happen to a container (cf. the agent's
// events.go). Kept as a journal, newest first.
type HostEvent struct {
	ID          int64
	HostID      string
	HostName    string // filled by ListHostEvents
	TimeNano    int64
	Kind        string
	ContainerID string
	Name        string
	Image       string
	StackID     string
	Service     string
	Detail      string
}

// At is the event's time.
func (e HostEvent) At() time.Time { return time.Unix(0, e.TimeNano) }

// AddHostEvents stores events reported by a host and returns the ones that were
// new. An agent that replays what it already sent (after a reconnection, or a
// restart of its events stream) adds nothing, and the caller therefore never
// alerts twice about the same thing.
func (s *Store) AddHostEvents(hostID string, events []HostEvent) ([]HostEvent, error) {
	if len(events) == 0 {
		return nil, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, fmt.Errorf("add host events: %w", err)
	}
	defer tx.Rollback()
	var added []HostEvent
	for _, e := range events {
		res, err := tx.Exec(`INSERT OR IGNORE INTO host_events
			(host_id, time_nano, kind, container_id, name, image, stack_id, service, detail)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hostID, e.TimeNano, e.Kind, e.ContainerID, e.Name, e.Image, e.StackID, e.Service, e.Detail)
		if err != nil {
			return nil, fmt.Errorf("add host events: %w", err)
		}
		if n, _ := res.RowsAffected(); n == 1 {
			id, _ := res.LastInsertId()
			e.ID, e.HostID = id, hostID
			added = append(added, e)
		}
	}
	if len(added) > 0 {
		if _, err := tx.Exec(`DELETE FROM host_events WHERE host_id = ? AND id NOT IN
			(SELECT id FROM host_events WHERE host_id = ? ORDER BY time_nano DESC, id DESC LIMIT ?)`,
			hostID, hostID, HostEventsPerHostLimit); err != nil {
			return nil, fmt.Errorf("add host events: trim: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("add host events: %w", err)
	}
	return added, nil
}

// HostEventFilter narrows ListHostEvents; every field is optional.
type HostEventFilter struct {
	HostID     string
	Kind       string
	StackID    string
	BeforeNano int64 // only events strictly older than this, for the next page
	Limit      int
}

// ListHostEvents returns events newest first, with the name of their host.
func (s *Store) ListHostEvents(f HostEventFilter) ([]HostEvent, error) {
	if f.Limit <= 0 {
		f.Limit = 200
	}
	query := `SELECT e.id, e.host_id, COALESCE(h.name, e.host_id), e.time_nano, e.kind,
		e.container_id, e.name, e.image, e.stack_id, e.service, e.detail
		FROM host_events e LEFT JOIN hosts h ON h.id = e.host_id WHERE 1 = 1`
	var args []any
	if f.HostID != "" {
		query += ` AND e.host_id = ?`
		args = append(args, f.HostID)
	}
	if f.Kind != "" {
		query += ` AND e.kind = ?`
		args = append(args, f.Kind)
	}
	if f.StackID != "" {
		query += ` AND e.stack_id = ?`
		args = append(args, f.StackID)
	}
	if f.BeforeNano > 0 {
		query += ` AND e.time_nano < ?`
		args = append(args, f.BeforeNano)
	}
	query += ` ORDER BY e.time_nano DESC, e.id DESC LIMIT ?`
	args = append(args, f.Limit)

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list host events: %w", err)
	}
	defer rows.Close()
	var out []HostEvent
	for rows.Next() {
		var e HostEvent
		if err := rows.Scan(&e.ID, &e.HostID, &e.HostName, &e.TimeNano, &e.Kind,
			&e.ContainerID, &e.Name, &e.Image, &e.StackID, &e.Service, &e.Detail); err != nil {
			return nil, fmt.Errorf("list host events: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// PruneHostEvents deletes what is older than cutoff and returns how many rows went.
func (s *Store) PruneHostEvents(cutoff time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM host_events WHERE time_nano < ?`, cutoff.UnixNano())
	if err != nil {
		return 0, fmt.Errorf("prune host events: %w", err)
	}
	return res.RowsAffected()
}

// AlertSettings are the on/off switches of the extended alerts. All on by
// default: a fresh controller with a webhook configured says what is wrong.
type AlertSettings struct {
	OOM       bool
	Unhealthy bool
	CrashLoop bool
	Heal      bool
}

func (s *Store) GetAlertSettings() (AlertSettings, error) {
	var oom, unhealthy, loop, heal int
	err := s.db.QueryRow(`SELECT oom, unhealthy, crash_loop, heal FROM alert_settings WHERE id = 1`).
		Scan(&oom, &unhealthy, &loop, &heal)
	if errors.Is(err, sql.ErrNoRows) {
		return AlertSettings{OOM: true, Unhealthy: true, CrashLoop: true, Heal: true}, nil
	}
	if err != nil {
		return AlertSettings{}, fmt.Errorf("get alert settings: %w", err)
	}
	return AlertSettings{OOM: oom != 0, Unhealthy: unhealthy != 0, CrashLoop: loop != 0, Heal: heal != 0}, nil
}

func (s *Store) SetAlertSettings(a AlertSettings) error {
	flag := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	_, err := s.db.Exec(`INSERT INTO alert_settings (id, oom, unhealthy, crash_loop, heal) VALUES (1, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET oom = excluded.oom, unhealthy = excluded.unhealthy,
		crash_loop = excluded.crash_loop, heal = excluded.heal`,
		flag(a.OOM), flag(a.Unhealthy), flag(a.CrashLoop), flag(a.Heal))
	if err != nil {
		return fmt.Errorf("set alert settings: %w", err)
	}
	return nil
}
