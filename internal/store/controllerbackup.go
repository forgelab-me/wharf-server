package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// The scheduled backup of the controller itself, to an S3 destination. One
// configuration (the controller is one), and a short history of what happened.
// What is secret is not here: the destination's secret key lives in the key store,
// and the private half of the encryption key is nowhere (it is shown once).

// ControllerBackupSettings is the one configuration. Recipient is the age public
// key (age1…) the archives are encrypted to.
type ControllerBackupSettings struct {
	Enabled       bool
	DestinationID string
	Schedule      string
	KeepLast      int // 0 keeps everything
	Recipient     string
}

// DefaultControllerBackupSettings is what a controller that never configured it has.
func DefaultControllerBackupSettings() ControllerBackupSettings {
	return ControllerBackupSettings{Schedule: "30 3 * * *", KeepLast: 14}
}

func (s *Store) GetControllerBackupSettings() (ControllerBackupSettings, error) {
	var c ControllerBackupSettings
	var enabled int
	err := s.db.QueryRow(`SELECT enabled, destination_id, schedule, keep_last, recipient FROM controller_backup_settings WHERE id = 1`).
		Scan(&enabled, &c.DestinationID, &c.Schedule, &c.KeepLast, &c.Recipient)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultControllerBackupSettings(), nil
	}
	if err != nil {
		return c, fmt.Errorf("get controller backup settings: %w", err)
	}
	c.Enabled = enabled != 0
	return c, nil
}

func (s *Store) SetControllerBackupSettings(c ControllerBackupSettings) error {
	enabled := 0
	if c.Enabled {
		enabled = 1
	}
	_, err := s.db.Exec(`INSERT INTO controller_backup_settings (id, enabled, destination_id, schedule, keep_last, recipient) VALUES (1, ?, ?, ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled, destination_id = excluded.destination_id,
		schedule = excluded.schedule, keep_last = excluded.keep_last, recipient = excluded.recipient`,
		enabled, c.DestinationID, c.Schedule, c.KeepLast, c.Recipient)
	if err != nil {
		return fmt.Errorf("set controller backup settings: %w", err)
	}
	return nil
}

// ControllerBackupRun is one attempt. Status is running, success or error.
type ControllerBackupRun struct {
	ID         string
	Trigger    string // "schedule" or "manual"
	Actor      string
	Status     string
	ObjectKey  string
	Size       int64
	Message    string
	StartedAt  string
	FinishedAt string
}

// controllerBackupRunsKept bounds the history: a daily backup is a year of rows.
const controllerBackupRunsKept = 365

func (s *Store) CreateControllerBackupRun(r ControllerBackupRun) error {
	if _, err := s.db.Exec(`INSERT INTO controller_backup_runs (id, triggered_by, actor, status) VALUES (?, ?, ?, 'running')`,
		r.ID, r.Trigger, r.Actor); err != nil {
		return fmt.Errorf("create controller backup run: %w", err)
	}
	_, _ = s.db.Exec(`DELETE FROM controller_backup_runs WHERE id NOT IN
		(SELECT id FROM controller_backup_runs ORDER BY started_at DESC, id DESC LIMIT ?)`, controllerBackupRunsKept)
	return nil
}

func (s *Store) FinishControllerBackupRun(id, status, objectKey string, size int64, message string) error {
	if _, err := s.db.Exec(`UPDATE controller_backup_runs SET status = ?, object_key = ?, size = ?, message = ?, finished_at = datetime('now') WHERE id = ?`,
		status, objectKey, size, message, id); err != nil {
		return fmt.Errorf("finish controller backup run: %w", err)
	}
	return nil
}

// ListControllerBackupRuns returns the newest first.
func (s *Store) ListControllerBackupRuns(limit int) ([]ControllerBackupRun, error) {
	rows, err := s.db.Query(`SELECT id, triggered_by, actor, status, object_key, size, message, started_at, COALESCE(finished_at, '')
		FROM controller_backup_runs ORDER BY started_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list controller backup runs: %w", err)
	}
	defer rows.Close()
	var out []ControllerBackupRun
	for rows.Next() {
		var r ControllerBackupRun
		if err := rows.Scan(&r.ID, &r.Trigger, &r.Actor, &r.Status, &r.ObjectKey, &r.Size, &r.Message, &r.StartedAt, &r.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FailRunningControllerBackupRuns marks as failed the runs a restart interrupted.
func (s *Store) FailRunningControllerBackupRuns(message string) (int64, error) {
	res, err := s.db.Exec(`UPDATE controller_backup_runs SET status = 'error', message = ?, finished_at = datetime('now') WHERE status = 'running'`, message)
	if err != nil {
		return 0, fmt.Errorf("fail running controller backup runs: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}
