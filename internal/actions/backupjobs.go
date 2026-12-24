package actions

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// Volume backup jobs: which named volumes of one host go to which destination,
// and when. Running and restoring them is the controller's (they need the
// agent); what a job may say is here.

// ComposeProjectLabel is the label Docker Compose puts on a volume it creates:
// the project's name, which for a stack Wharf deployed is the stack's id.
const ComposeProjectLabel = "com.docker.compose.project"

const (
	maxLabelRules = 20
	maxPicks      = 500
	maxRetention  = 9999
)

var (
	// VolumeNameRe is a volume name that can be handed to the agent.
	VolumeNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	stackNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
	labelKeyRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$`)
)

// BackupVolumes are the volumes of a host a job can take: the named ones a
// person made, on the local driver, and none of the temporary share volumes.
func BackupVolumes(vols []store.HostVolume, hostID string) []store.HostVolume {
	var out []store.HostVolume
	for _, v := range vols {
		if v.HostID != hostID || v.Driver != "local" || anonymousVolume(v.Name) || strings.HasPrefix(v.Name, "wharf-bk-") {
			continue
		}
		out = append(out, v)
	}
	return out
}

func anonymousVolume(name string) bool {
	if len(name) != 64 {
		return false
	}
	for _, r := range name {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

// LabelRules reads the label rules of a job, "key" or "key=value" each. Blank
// and repeated ones are dropped.
func LabelRules(lines []string) ([]string, error) {
	var rules []string
	seen := map[string]bool{}
	for _, line := range lines {
		rule := strings.TrimSpace(line)
		if rule == "" || seen[rule] {
			continue
		}
		key, value, _ := strings.Cut(rule, "=")
		switch {
		case !labelKeyRe.MatchString(key):
			return nil, refuse(KindInvalid, fmt.Sprintf("%q is not a label name: use letters, digits, . _ - and /", key))
		case len(value) > 256 || strings.ContainsAny(value, "\r\n\x00"):
			return nil, refuse(KindInvalid, fmt.Sprintf("the value of %q is not valid", key))
		}
		seen[rule] = true
		rules = append(rules, rule)
	}
	if len(rules) > maxLabelRules {
		return nil, refuse(KindInvalid, "at most 20 label rules")
	}
	return rules, nil
}

// BackupJobStore is the part of the store the job operations use.
type BackupJobStore interface {
	GetHost(id string) (store.Host, error)
	ListHostVolumes() ([]store.HostVolume, error)
	GetBackupDestination(id string) (store.BackupDestination, error)
	GetBackupJob(id string) (store.BackupJob, error)
	CreateBackupJob(j store.BackupJob) error
	UpdateBackupJob(j store.BackupJob) error
	DeleteBackupJob(id string) error
	RunningBackupRuns() ([]store.BackupRun, error)
}

// BackupSchedules is the controller's schedule of backup jobs.
type BackupSchedules interface {
	Check(schedule string) error     // is it a cron expression the scheduler accepts
	Start(job store.BackupJob) error // replaces the job's schedule, if it had one
	Stop(jobID string)
}

// BackupJobs is what the job operations work with.
type BackupJobs struct {
	DB        BackupJobStore
	Schedules BackupSchedules
}

// JobSpec is what a job is made of. The host is only read when it is created.
type JobSpec struct {
	Name, HostID, DestinationID string
	Volumes                     []string // named one by one
	Stacks                      []string // every volume of these stacks, now and later
	Excluded                    []string // left out, whatever else takes them
	LabelRules                  []string // "key" or "key=value"
	Schedule                    string   // 5-field cron, empty for manual only
	Mode                        string   // "live" or "stop"
	Retention                   store.BackupRetention
	Enabled                     bool
}

// Job is the job of that id.
func (b BackupJobs) Job(id string) (store.BackupJob, error) {
	job, err := b.DB.GetBackupJob(id)
	if errors.Is(err, store.ErrNotFound) {
		return job, &Error{Kind: KindNotFound, Message: "no such job", cause: err}
	}
	return job, err
}

// Create stores a new job and schedules it. A job returned with an error was
// saved and could not be scheduled.
func (b BackupJobs) Create(spec JobSpec) (store.BackupJob, error) {
	job, err := b.build(store.BackupJob{HostID: spec.HostID}, spec)
	if err != nil {
		return store.BackupJob{}, err
	}
	if job.ID, err = randomHex(8); err != nil {
		return store.BackupJob{}, err
	}
	if err := b.DB.CreateBackupJob(job); err != nil {
		return store.BackupJob{}, &Error{Kind: KindConflict, Message: "could not create the job (name already taken?)", cause: err}
	}
	return job, b.schedule(job)
}

// Update replaces what a job says; it stays on its host. A job returned with an
// error was saved and could not be scheduled.
func (b BackupJobs) Update(id string, spec JobSpec) (store.BackupJob, error) {
	existing, err := b.Job(id)
	if err != nil {
		return store.BackupJob{}, err
	}
	job, err := b.build(existing, spec)
	if err != nil {
		return store.BackupJob{}, err
	}
	if err := b.DB.UpdateBackupJob(job); err != nil {
		return store.BackupJob{}, &Error{Kind: KindConflict, Message: "could not save the job (name already taken?)", cause: err}
	}
	return job, b.schedule(job)
}

// Delete removes a job and its history, unless it is running. Its snapshots
// stay on the destination.
func (b BackupJobs) Delete(id string) (store.BackupJob, error) {
	job, err := b.Job(id)
	if err != nil {
		return job, err
	}
	running, err := b.DB.RunningBackupRuns()
	if err != nil {
		return job, err
	}
	for _, run := range running {
		if run.JobID == job.ID {
			return job, refuse(KindConflict, "a run of this job is in progress")
		}
	}
	b.Schedules.Stop(job.ID)
	return job, b.DB.DeleteBackupJob(job.ID)
}

func (b BackupJobs) schedule(job store.BackupJob) error {
	if err := b.Schedules.Start(job); err != nil {
		return &Error{Kind: KindInternal, Message: "saved, but the schedule could not be registered: " + err.Error(), cause: err}
	}
	return nil
}

// build checks a spec against what exists now. A job that already names a
// volume or a stack the host no longer reports may keep it.
func (b BackupJobs) build(job store.BackupJob, spec JobSpec) (store.BackupJob, error) {
	invalid := func(format string, args ...any) (store.BackupJob, error) {
		return job, refuse(KindInvalid, fmt.Sprintf(format, args...))
	}
	before := job
	job.Name = strings.TrimSpace(spec.Name)
	if job.Name == "" || len(job.Name) > 80 {
		return invalid("give the job a name (80 characters at most)")
	}
	if _, err := b.DB.GetHost(job.HostID); err != nil {
		return invalid("pick a host")
	}
	job.DestinationID = spec.DestinationID
	if _, err := b.DB.GetBackupDestination(job.DestinationID); err != nil {
		return invalid("pick a destination")
	}

	vols, _ := b.DB.ListHostVolumes()
	known, projects := map[string]bool{}, map[string]bool{}
	for _, v := range BackupVolumes(vols, job.HostID) {
		known[v.Name] = true
		if p := v.Labels[ComposeProjectLabel]; p != "" {
			projects[p] = true
		}
	}
	job.Volumes, job.Stacks, job.Excluded = nil, nil, nil
	for _, v := range spec.Volumes {
		if !known[v] && !slices.Contains(before.Volumes, v) {
			return invalid("%q is not a named volume of this host", v)
		}
		job.Volumes = append(job.Volumes, v)
	}
	for _, s := range spec.Stacks {
		if !stackNameRe.MatchString(s) {
			return invalid("%q is not a stack name", s)
		}
		if !projects[s] && !slices.Contains(before.Stacks, s) {
			return invalid("this host has no volume of the stack %q", s)
		}
		job.Stacks = append(job.Stacks, s)
	}
	for _, v := range spec.Excluded {
		if !VolumeNameRe.MatchString(v) {
			return invalid("%q is not a volume name", v)
		}
		job.Excluded = append(job.Excluded, v)
	}
	if len(job.Volumes) > maxPicks || len(job.Stacks) > maxPicks || len(job.Excluded) > maxPicks {
		return invalid("too many volumes selected")
	}
	rules, err := LabelRules(spec.LabelRules)
	if err != nil {
		return job, err
	}
	job.LabelRules = rules
	if len(job.Volumes)+len(job.Stacks)+len(job.LabelRules) == 0 {
		return invalid("pick at least one volume, one stack, or a label")
	}

	job.Schedule = strings.TrimSpace(spec.Schedule)
	if job.Schedule != "" {
		if err := b.Schedules.Check(job.Schedule); err != nil {
			return invalid("the schedule is not a 5-field cron expression: %v", err)
		}
	}
	job.Mode = spec.Mode
	if job.Mode != "live" && job.Mode != "stop" {
		return invalid("pick a consistency mode")
	}
	job.Retention = spec.Retention
	for _, n := range []int{job.Retention.KeepLast, job.Retention.KeepDaily, job.Retention.KeepWeekly, job.Retention.KeepMonthly} {
		if n < 0 || n > maxRetention {
			return invalid("retention counts are whole numbers from 0 to 9999")
		}
	}
	job.Enabled = spec.Enabled
	return job, nil
}
