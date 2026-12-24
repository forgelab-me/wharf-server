package main

import (
	"context"
	"encoding/json"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Volume backup jobs and their runs: Backups, admin only.

type jobRow struct {
	Job         store.BackupJob
	HostName    string
	Destination string
	Last        *runView
	RepoMissing bool     // known to have no repository: a run would be refused
	Selected    []string // the volumes the job covers now
}

// treeState is what the volume tree starts from: what the job selects.
type treeState struct {
	Stacks   []string `json:"stacks"`
	Picked   []string `json:"picked"`
	Excluded []string `json:"excluded"`
	Rules    []string `json:"rules"`
}

func nonNil(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

func nonNilChoices(l []volumeChoice) []volumeChoice {
	if l == nil {
		return []volumeChoice{}
	}
	for i := range l {
		if l[i].Labels == nil {
			l[i].Labels = map[string]string{}
		}
	}
	return l
}

// selectionSummary is what the audit log says a job selects: names, never anything secret.
func selectionSummary(j store.BackupJob) string {
	var parts []string
	if len(j.Volumes) > 0 {
		parts = append(parts, "volumes "+strings.Join(j.Volumes, ", "))
	}
	if len(j.Stacks) > 0 {
		parts = append(parts, "stacks "+strings.Join(j.Stacks, ", "))
	}
	if len(j.LabelRules) > 0 {
		parts = append(parts, "labels "+strings.Join(j.LabelRules, ", "))
	}
	if len(j.Excluded) > 0 {
		parts = append(parts, "left out "+strings.Join(j.Excluded, ", "))
	}
	return strings.Join(parts, "; ")
}

func (a *app) hostName(id string) string {
	if h, err := a.store.GetHost(id); err == nil && h.Name != "" {
		return h.Name
	}
	return id
}

func (a *app) volumeBackupsHandler(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.store.ListBackupJobs()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	dests, _ := a.store.ListBackupDestinations()
	destName := map[string]string{}
	for _, d := range dests {
		destName[d.ID] = d.Name
	}
	runs, _ := a.store.ListBackupRuns("", 30)
	views := a.runViews(runs)
	last := map[string]*runView{}
	for i := range views {
		if _, ok := last[views[i].JobID]; !ok {
			last[views[i].JobID] = &views[i]
		}
	}
	rows := make([]jobRow, 0, len(jobs))
	for _, j := range jobs {
		state, _ := a.repoState(j.DestinationID, j.HostID)
		rows = append(rows, jobRow{Job: j, HostName: a.hostName(j.HostID), Destination: destName[j.DestinationID], Last: last[j.ID], RepoMissing: state == "missing", Selected: a.resolveJobVolumes(j).Names()})
	}
	render(w, r, "layout", "volume_backups.html", map[string]any{
		"Title": "Backups", "Nav": "backups", "Jobs": rows, "Runs": views, "HasDestinations": len(dests) > 0,
	})
}

// jobFormData is what the job form needs, for a new job or an existing one.
func (a *app) jobFormData(job *store.BackupJob, hostID string) (map[string]any, error) {
	hosts, err := a.store.ListHosts()
	if err != nil {
		return nil, err
	}
	vols, _ := a.store.ListHostVolumes()
	dests, _ := a.store.ListBackupDestinations()
	var choices []hostChoice
	for _, h := range hosts {
		if h.Status == "connected" {
			choices = append(choices, hostChoice{ID: h.ID, Name: h.Name})
		}
	}
	if job != nil {
		hostID = job.HostID
	}
	// The tree: the host's named volumes with their labels, plus what the job ticked that the
	// host no longer reports (so it can still be unticked), and what the job selects.
	volumes := hostVolumeChoices(vols, hostID)
	state := treeState{Stacks: []string{}, Picked: []string{}, Excluded: []string{}, Rules: []string{}}
	if job != nil {
		state = treeState{Stacks: nonNil(job.Stacks), Picked: nonNil(job.Volumes), Excluded: nonNil(job.Excluded), Rules: nonNil(job.LabelRules)}
		known := map[string]bool{}
		for _, v := range volumes {
			known[v.Name] = true
		}
		for _, name := range append(append([]string{}, job.Volumes...), job.Excluded...) {
			if !known[name] {
				known[name] = true
				volumes = append(volumes, volumeChoice{Name: name, Labels: map[string]string{}})
			}
		}
	}
	names := map[string]string{}
	if stacks, err := a.store.ListStacks(); err == nil {
		for _, st := range stacks {
			names[st.ID] = st.Name
		}
	}
	tree, _ := json.Marshal(map[string]any{"volumes": nonNilChoices(volumes), "state": state, "names": names})
	data := map[string]any{"Nav": "backups", "Hosts": choices, "HostID": hostID, "HostName": a.hostName(hostID), "Destinations": dests, "TreeJSON": template.JS(tree)}
	if job != nil {
		data["Job"] = *job
		data["LabelRules"] = strings.Join(job.LabelRules, "\n")
	} else {
		data["Job"] = store.BackupJob{Mode: "live", Enabled: true}
	}
	return data, nil
}

func (a *app) volumeBackupJobFormHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		data, err := a.jobFormData(nil, r.URL.Query().Get("host"))
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		data["Title"] = "New backup job"
		render(w, r, "layout", "volume_backup_job.html", data)
		return
	}
	job, err := a.store.GetBackupJob(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data, err := a.jobFormData(&job, "")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	runs, _ := a.store.ListBackupRuns(job.ID, 15)
	data["Title"], data["Runs"], data["Existing"] = job.Name, a.runViews(runs), true
	data["RepoState"], data["RepoChecked"] = a.repoState(job.DestinationID, job.HostID)
	if d, err := a.store.GetBackupDestination(job.DestinationID); err == nil {
		data["DestName"] = d.Name
	}
	render(w, r, "layout", "volume_backup_job.html", data)
}

// jobSpecFromForm reads the job form. What a job may say is checked in
// internal/actions.
func jobSpecFromForm(r *http.Request) actions.JobSpec {
	r.ParseForm()
	// a count that is no number is refused like one out of range
	count := func(field string) int {
		v := strings.TrimSpace(r.FormValue(field))
		if v == "" {
			return 0
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return -1
		}
		return n
	}
	return actions.JobSpec{
		Name: r.FormValue("name"), HostID: r.FormValue("host_id"), DestinationID: r.FormValue("destination_id"),
		Volumes: r.Form["volumes"], Stacks: r.Form["stacks"], Excluded: r.Form["excluded"],
		LabelRules: strings.Split(r.FormValue("label_rules"), "\n"),
		Schedule:   r.FormValue("schedule"), Mode: r.FormValue("mode"),
		Retention: store.BackupRetention{KeepLast: count("keep_last"), KeepDaily: count("keep_daily"), KeepWeekly: count("keep_weekly"), KeepMonthly: count("keep_monthly")},
		Enabled:   r.FormValue("enabled") != "",
	}
}

func (a *app) saveVolumeBackupJobHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	spec := jobSpecFromForm(r)
	var job store.BackupJob
	var err error
	event, back := "volume_backup.job_create", "/backups/jobs/new"
	if id == "" {
		if spec.HostID != "" {
			back += "?host=" + url.QueryEscape(spec.HostID)
		}
		job, err = a.backupJobs().Create(spec)
	} else {
		event, back = "volume_backup.job_update", "/backups/jobs/"+id
		job, err = a.backupJobs().Update(id, spec)
	}
	if job.ID == "" {
		webFail(w, r, back, err)
		return
	}
	a.audit(r, event, job.Name, selectionSummary(job))
	if err != nil {
		redirectWithError(w, r, "/backups/jobs/"+job.ID, err.Error())
		return
	}
	redirectWithSavedMessage(w, r, "/backups/jobs/"+job.ID, "Job saved")
}

func (a *app) deleteVolumeBackupJobHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	job, err := a.backupJobs().Delete(id)
	if err != nil {
		webFail(w, r, "/backups/jobs/"+id, err)
		return
	}
	a.audit(r, "volume_backup.job_delete", job.Name, "")
	redirectWithSavedMessage(w, r, "/backups", "Job removed. Its snapshots stay on the destination")
}

func (a *app) runVolumeBackupHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	run, err := a.startVolumeBackup(job, "manual", usernameFromContext(r.Context()))
	if run.ID == "" && err != nil {
		redirectWithError(w, r, "/backups/jobs/"+job.ID, err.Error())
		return
	}
	a.audit(r, "volume_backup.run", job.Name, "run "+run.ID)
	if err != nil {
		// the run exists, and says why it did not start
		http.Redirect(w, r, "/backups/runs/"+run.ID, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/backups/runs/"+run.ID, http.StatusSeeOther)
}

// jobAgentAction sends a quick action (test, initialize) for a job's host and destination.
func (a *app) jobAgentAction(ctx context.Context, job store.BackupJob, action string) ([]byte, error) {
	req, err := a.requestForHost(job.DestinationID, job.HostID)
	if err != nil {
		return nil, err
	}
	tc, err := a.connectedAgent(job.HostID, req.Dest.Kind)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, backupQuickWait+10*time.Second)
	defer cancel()
	return tc.backupCommand(ctx, action, req)
}

func (a *app) testVolumeBackupJobHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	back := "/backups/jobs/" + job.ID
	msg, err := a.testDestination(r.Context(), job.DestinationID, job.HostID)
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	redirectWithSavedMessage(w, r, back, msg)
}

// initRepository creates the repository of a job's host on its destination.
// already reports that there was one.
func (a *app) initRepository(ctx context.Context, job store.BackupJob) (already bool, err error) {
	if _, err := a.jobAgentAction(ctx, job, "backup_init"); err != nil {
		if !strings.Contains(err.Error(), "already initialized") {
			return false, agentSaid(err)
		}
		already = true
	}
	a.noteRepo(job.DestinationID, job.HostID, true)
	return already, nil
}

func (a *app) initVolumeBackupJobHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	back := "/backups/jobs/" + job.ID
	already, err := a.initRepository(r.Context(), job)
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	if already {
		redirectWithSavedMessage(w, r, back, "The repository was already initialized: it is ready")
		return
	}
	a.audit(r, "volume_backup.repository_init", job.Name, "host "+a.hostName(job.HostID))
	redirectWithSavedMessage(w, r, back, "The repository is initialized for this host")
}

// unlockRepository removes the locks an interrupted run left in the job's
// repository. Only the stale ones by default; with all the live ones too, which
// is refused while a run of this host and destination is in progress.
func (a *app) unlockRepository(ctx context.Context, job store.BackupJob, all bool) error {
	if h, err := a.store.GetHost(job.HostID); err == nil && agentCannotUnlock(h.AgentVersion) {
		return refused(actions.KindConflict, "removing locks needs agent "+minAgentForUnlock+" or later (this host runs "+h.AgentVersion+"): update the agent first")
	}
	if all {
		running, _ := a.store.RunningBackupRuns()
		for _, run := range running {
			if other, err := a.store.GetBackupJob(run.JobID); err == nil && other.HostID == job.HostID && other.DestinationID == job.DestinationID {
				return refused(actions.KindConflict, "a run on this host and destination is in progress: removing every lock now would break it. Wait for it to finish, or use Remove stale locks")
			}
		}
	}

	req, err := a.requestForHost(job.DestinationID, job.HostID)
	if err != nil {
		return err
	}
	req.UnlockAll = all
	tc, err := a.connectedAgent(job.HostID, req.Dest.Kind)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, backupQuickWait+10*time.Second)
	defer cancel()
	_, err = tc.backupCommand(ctx, "backup_unlock", req)
	return agentSaid(err)
}

// unlockDetail is what the audit log says an unlock removed.
func (a *app) unlockDetail(job store.BackupJob, all bool) string {
	if all {
		return "all locks, host " + a.hostName(job.HostID)
	}
	return "stale locks, host " + a.hostName(job.HostID)
}

func (a *app) unlockVolumeBackupJobHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	back := "/backups/jobs/" + job.ID
	all := r.FormValue("all") == "1"
	if err := a.unlockRepository(r.Context(), job, all); err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	msg := "Stale locks removed from the repository. Test the destination to check it is free"
	if all {
		msg = "Every lock removed from the repository. Test the destination to check it is free"
	}
	a.audit(r, "volume_backup.repository_unlock", job.Name, a.unlockDetail(job, all))
	redirectWithSavedMessage(w, r, back, msg)
}

func (a *app) volumeBackupRunHandler(w http.ResponseWriter, r *http.Request) {
	run, err := a.store.GetBackupRun(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	job, _ := a.store.GetBackupJob(run.JobID)
	render(w, r, "layout", "volume_backup_run.html", map[string]any{
		"Title": "Backup run", "Nav": "backups", "Run": newRunView(run, job.Name), "Job": job, "HostName": a.hostName(job.HostID),
	})
}

// ---- restore

type snapshotRow struct {
	ID, ShortID, Time string
}

// listSnapshots asks the host what the repository holds of one volume, newest
// first.
func (a *app) listSnapshots(ctx context.Context, job store.BackupJob, volume string) ([]snapshotInfo, error) {
	req, err := a.requestForHost(job.DestinationID, job.HostID)
	if err != nil {
		return nil, err
	}
	tc, err := a.connectedAgent(job.HostID, req.Dest.Kind)
	if err != nil {
		return nil, err
	}
	req.Volume = volume
	ctx, cancel := context.WithTimeout(ctx, backupQuickWait+10*time.Second)
	defer cancel()
	raw, err := tc.backupCommand(ctx, "backup_snapshots", req)
	if err != nil {
		return nil, agentSaid(err)
	}
	snaps, err := parseSnapshotList(raw)
	if err != nil {
		return nil, agentSaid(err)
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time > snaps[j].Time })
	return snaps, nil
}

func (a *app) volumeBackupRestoreFormHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	restorable := a.restorableVolumes(job)
	volume := r.URL.Query().Get("volume")
	if volume == "" && len(restorable) > 0 {
		volume = restorable[0]
	}
	if !slices.Contains(restorable, volume) {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Title": "Restore " + volume, "Nav": "backups", "Job": job, "Volume": volume,
		"NewVolume": volume + "-restored", "Volumes": restorable}

	snaps, err := a.listSnapshots(r.Context(), job, volume)
	if err != nil {
		data["LoadError"] = err.Error()
	} else {
		rows := make([]snapshotRow, 0, len(snaps))
		for _, s := range snaps {
			rows = append(rows, snapshotRow{ID: s.ID, ShortID: s.ShortID, Time: snapshotTime(s.Time)})
		}
		data["Snapshots"] = rows
	}
	render(w, r, "layout", "volume_backup_restore.html", data)
}

func snapshotTime(raw string) string {
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil {
		return raw
	}
	return t.UTC().Format("2006-01-02 15:04:05") // UTC, converted in the browser (data-utc)
}

// restoreVolume checks a restore that was asked for and starts it, into a new
// volume. As for any run, a returned run with an error was recorded and did not
// start.
func (a *app) restoreVolume(job store.BackupJob, volume, newVolume, snapshot, actor string) (store.BackupRun, error) {
	switch {
	case !slices.Contains(a.restorableVolumes(job), volume):
		return store.BackupRun{}, refused(actions.KindNotFound, "this job has no backup of that volume")
	case !safeVolumeName.MatchString(newVolume):
		return store.BackupRun{}, refused(actions.KindInvalid, "the new volume's name must start with a letter or digit and use only letters, digits, . _ -")
	case !snapshotIDPattern.MatchString(snapshot):
		return store.BackupRun{}, refused(actions.KindInvalid, "pick a snapshot")
	}
	return a.startVolumeRestore(job, snapshot, volume, newVolume, actor)
}

// restoreDetail is what the audit log says a restore brought back.
func restoreDetail(volume, newVolume, snapshot string) string {
	return volume + " → " + newVolume + " from " + snapshot[:8]
}

func (a *app) volumeBackupRestoreHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	volume := r.FormValue("volume")
	newVolume := strings.TrimSpace(r.FormValue("new_volume"))
	snapshot := strings.TrimSpace(r.FormValue("snapshot"))
	run, err := a.restoreVolume(job, volume, newVolume, snapshot, usernameFromContext(r.Context()))
	if run.ID == "" && err != nil {
		if actions.KindOf(err) == actions.KindNotFound {
			http.NotFound(w, r)
			return
		}
		redirectWithError(w, r, "/backups/jobs/"+job.ID+"/restore?volume="+url.QueryEscape(volume), err.Error())
		return
	}
	a.audit(r, "volume_backup.restore", job.Name, restoreDetail(volume, newVolume, snapshot))
	http.Redirect(w, r, "/backups/runs/"+run.ID, http.StatusSeeOther)
}
