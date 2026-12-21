package apidemo

import (
	"fmt"
	"time"
)

// What the backups did.

type BackupRun struct {
	Status     string `json:"status"`
	Trigger    string `json:"trigger"`
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
	Message    string `json:"message,omitempty"`
	Size       int64  `json:"size,omitempty"`
}

type ControllerBackup struct {
	Enabled  bool        `json:"enabled"`
	Schedule string      `json:"schedule"`
	Runs     []BackupRun `json:"runs"`
}

type BackupJob struct {
	ID       string      `json:"id"`
	Name     string      `json:"name"`
	Host     string      `json:"host"`
	Enabled  bool        `json:"enabled"`
	Schedule string      `json:"schedule"`
	Runs     []BackupRun `json:"runs"`
}

type Backups struct {
	Controller ControllerBackup `json:"controller"`
	Jobs       []BackupJob      `json:"jobs"`
}

type rawRun struct {
	BackupRun
	Ago  string `json:"ago"`
	Took string `json:"took"`
}

type rawBackups struct {
	Controller struct {
		Enabled  bool     `json:"enabled"`
		Schedule string   `json:"schedule"`
		Runs     []rawRun `json:"runs"` // newest first
	} `json:"controller"`
	Jobs []struct {
		ID       string   `json:"id"`
		Name     string   `json:"name"`
		Host     string   `json:"host"` // a host id
		Enabled  bool     `json:"enabled"`
		Schedule string   `json:"schedule"`
		Runs     []rawRun `json:"runs"` // newest first
	} `json:"jobs"`
}

func datedRuns(now time.Time, raw []rawRun) ([]BackupRun, error) {
	out := []BackupRun{}
	for _, r := range raw {
		at, err := ago(now, r.Ago)
		if err != nil {
			return nil, err
		}
		run := r.BackupRun
		run.StartedAt = at.Format(time.RFC3339)
		if r.Took != "" {
			took, err := time.ParseDuration(r.Took)
			if err != nil {
				return nil, err
			}
			run.FinishedAt = at.Add(took).Format(time.RFC3339)
		}
		out = append(out, run)
	}
	return out, nil
}

// loadFigures needs the hosts, stacks and containers to be loaded already.
func (d *Dataset) loadFigures() error {
	raw, err := read[rawBackups]("backups.json")
	if err != nil {
		return err
	}

	d.Backups = Backups{
		Controller: ControllerBackup{Enabled: raw.Controller.Enabled, Schedule: raw.Controller.Schedule},
		Jobs:       []BackupJob{},
	}
	if d.Backups.Controller.Runs, err = datedRuns(d.Now, raw.Controller.Runs); err != nil {
		return fmt.Errorf("controller backup: %w", err)
	}
	for _, j := range raw.Jobs {
		host, ok := d.host(j.Host)
		if !ok {
			return fmt.Errorf("backup job %s: unknown host %q", j.ID, j.Host)
		}
		runs, err := datedRuns(d.Now, j.Runs)
		if err != nil {
			return fmt.Errorf("backup job %s: %w", j.ID, err)
		}
		d.Backups.Jobs = append(d.Backups.Jobs, BackupJob{ID: j.ID, Name: j.Name, Host: host.Name, Enabled: j.Enabled, Schedule: j.Schedule, Runs: runs})
	}

	return nil
}

func (d *Dataset) host(id string) (Host, bool) {
	for _, h := range d.Hosts {
		if h.ID == id {
			return h, true
		}
	}
	return Host{}, false
}
