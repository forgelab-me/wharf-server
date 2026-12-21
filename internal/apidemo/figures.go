package apidemo

import (
	"fmt"
	"math"
	"sort"
	"time"
)

// Backups and CPU/memory figures. The figures are written per container; a
// host's and a stack's are their sums, so the three cannot disagree.

type ContainerStats struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemUsedBytes  int64   `json:"mem_used_bytes"`
	MemLimitBytes int64   `json:"mem_limit_bytes"`
}

type HostStats struct {
	CPUPercent    float64 `json:"cpu_percent"`
	CPUCores      int     `json:"cpu_cores"`
	MemUsedBytes  int64   `json:"mem_used_bytes"`
	MemTotalBytes int64   `json:"mem_total_bytes"`
	Containers    int     `json:"containers"`
}

type StackStats struct {
	StackID      string  `json:"stack_id"`
	State        string  `json:"state"`
	Message      string  `json:"message,omitempty"`
	CPUPercent   float64 `json:"cpu_percent"`
	MemUsedBytes int64   `json:"mem_used_bytes"`
}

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

type rawStats struct {
	Hosts map[string]struct {
		Cores  int `json:"cores"`
		MemGiB int `json:"mem_gib"`
	} `json:"hosts"`
	Containers map[string]struct { // by container name
		CPU    float64 `json:"cpu"`
		MemMiB int     `json:"mem_mib"`
	} `json:"containers"`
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
	stats, err := read[rawStats]("stats.json")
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

	// Only a connected host answers: an offline one has no figures at all.
	d.HostStats, d.ContainerStats = map[string]HostStats{}, map[string]ContainerStats{}
	for id, h := range stats.Hosts {
		if _, ok := d.host(id); !ok {
			return fmt.Errorf("stats: unknown host %q", id)
		}
		d.HostStats[id] = HostStats{CPUCores: h.Cores, MemTotalBytes: int64(h.MemGiB) << 30}
	}
	measured := 0
	for _, c := range d.Containers {
		if host, _ := d.host(c.HostID); !host.Online {
			continue
		}
		if c.State != "running" {
			d.ContainerStats[c.ID] = ContainerStats{} // docker answers zeros
			continue
		}
		f, ok := stats.Containers[c.Name]
		if !ok {
			return fmt.Errorf("stats: no figures for the running container %q", c.Name)
		}
		h, ok := d.HostStats[c.HostID]
		if !ok {
			return fmt.Errorf("stats: no figures for the host %q", c.HostID)
		}
		cs := ContainerStats{CPUPercent: f.CPU, MemUsedBytes: int64(f.MemMiB) << 20, MemLimitBytes: h.MemTotalBytes}
		d.ContainerStats[c.ID] = cs
		h.CPUPercent = round2(h.CPUPercent + cs.CPUPercent)
		h.MemUsedBytes += cs.MemUsedBytes
		h.Containers++
		d.HostStats[c.HostID] = h
		measured++
	}
	if measured != len(stats.Containers) {
		return fmt.Errorf("stats: %d containers have figures, %d of them are running", len(stats.Containers), measured)
	}

	d.StackStats = []StackStats{}
	for _, s := range d.Stacks {
		if s.Total == 0 {
			continue
		}
		st := StackStats{StackID: s.ID, State: "ok"}
		for _, c := range d.Containers {
			if c.StackID != s.ID {
				continue
			}
			if host, _ := d.host(c.HostID); !host.Online {
				st.State, st.Message = "disconnected", "this host is not connected"
				continue
			}
			cs := d.ContainerStats[c.ID]
			st.CPUPercent = round2(st.CPUPercent + cs.CPUPercent)
			st.MemUsedBytes += cs.MemUsedBytes
		}
		d.StackStats = append(d.StackStats, st)
	}
	sort.Slice(d.StackStats, func(i, j int) bool { return d.StackStats[i].StackID < d.StackStats[j].StackID })
	return nil
}

// round2 keeps sums of percentages free of floating-point noise.
func round2(v float64) float64 { return math.Round(v*100) / 100 }

func (d *Dataset) host(id string) (Host, bool) {
	for _, h := range d.Hosts {
		if h.ID == id {
			return h, true
		}
	}
	return Host{}, false
}
