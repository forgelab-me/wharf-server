package main

import (
	"context"
	"net/http"
	"slices"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Backups over the API: what they did (GET /api/v1/backups, also read by the
// app), and for the volume ones their destinations, jobs, runs and restores,
// by the same rules as the pages. Like those pages, it is for administrators.
// A password or secret key comes in and never goes out, the repository password
// included: it is shown on the destination's page. The controller's own backup
// and browsing the files of a snapshot are not here.

// apiBackupRunsShown is how many runs of each backup are returned.
const apiBackupRunsShown = 5

type apiBackupRun struct {
	Status     string `json:"status"`  // running | success | warning | error
	Trigger    string `json:"trigger"` // manual | schedule
	StartedAt  string `json:"started_at"`
	FinishedAt string `json:"finished_at,omitempty"`
	Message    string `json:"message,omitempty"`
	Size       int64  `json:"size,omitempty"` // of the controller's archive
}

type apiControllerBackup struct {
	Enabled  bool           `json:"enabled"`
	Schedule string         `json:"schedule"`
	Runs     []apiBackupRun `json:"runs"` // newest first
}

type apiBackupJob struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Host     string         `json:"host"`
	Enabled  bool           `json:"enabled"`
	Schedule string         `json:"schedule"` // empty: run by hand only
	Runs     []apiBackupRun `json:"runs"`     // newest first
}

// apiBackupMessage is the run's message or, when it has none, the first volume's
// that did not succeed.
func apiBackupMessage(r store.BackupRun) string {
	if r.Message != "" {
		return r.Message
	}
	for _, v := range r.Results {
		if v.Status != "success" && v.Message != "" {
			return v.Volume + ": " + v.Message
		}
	}
	return ""
}

func (a *app) apiBackupsHandler(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r.Context()) {
		apiFail(w, http.StatusForbidden, "forbidden", "administrators only")
		return
	}
	fail := func() {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the backups")
	}

	settings, err := a.store.GetControllerBackupSettings()
	if err != nil {
		fail()
		return
	}
	own, err := a.store.ListControllerBackupRuns(apiBackupRunsShown)
	if err != nil {
		fail()
		return
	}
	controller := apiControllerBackup{Enabled: settings.Enabled, Schedule: settings.Schedule, Runs: []apiBackupRun{}}
	for _, run := range own {
		controller.Runs = append(controller.Runs, apiBackupRun{
			Status: run.Status, Trigger: run.Trigger, StartedAt: apiTime(run.StartedAt), FinishedAt: apiTime(run.FinishedAt),
			Message: run.Message, Size: run.Size,
		})
	}

	jobs, err := a.store.ListBackupJobs()
	if err != nil {
		fail()
		return
	}
	out := make([]apiBackupJob, 0, len(jobs))
	for _, j := range jobs {
		// Restores share the history: look further back than what is shown.
		runs, err := a.store.ListBackupRuns(j.ID, 4*apiBackupRunsShown)
		if err != nil {
			fail()
			return
		}
		job := apiBackupJob{ID: j.ID, Name: j.Name, Host: a.hostName(j.HostID), Enabled: j.Enabled, Schedule: j.Schedule, Runs: []apiBackupRun{}}
		for _, run := range runs {
			if run.Kind != "backup" || len(job.Runs) == apiBackupRunsShown {
				continue
			}
			job.Runs = append(job.Runs, apiBackupRun{
				Status: run.Status, Trigger: run.Trigger, StartedAt: apiTime(run.StartedAt), FinishedAt: apiTime(run.FinishedAt),
				Message: apiBackupMessage(run),
			})
		}
		out = append(out, job)
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"controller": controller, "jobs": out})
}

// ---- destinations

type apiBackupDestination struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Type    string `json:"type"` // smb | s3
	Address string `json:"address"`
	// a share
	Server   string `json:"server,omitempty"`
	Share    string `json:"share,omitempty"`
	Folder   string `json:"folder,omitempty"`
	Version  string `json:"version,omitempty"`
	Username string `json:"username,omitempty"`
	Domain   string `json:"domain,omitempty"`
	// a bucket
	Endpoint  string `json:"endpoint,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	Prefix    string `json:"prefix,omitempty"`
	Region    string `json:"region,omitempty"`
	AccessKey string `json:"access_key,omitempty"`
	CAPEM     string `json:"ca_pem,omitempty"`
}

func toAPIBackupDestination(d store.BackupDestination) apiBackupDestination {
	c := d.Config
	return apiBackupDestination{
		ID: d.ID, Name: d.Name, Type: d.Type, Address: destAddress(d),
		Server: c["server"], Share: c["share"], Folder: c["subdir"], Version: c["version"], Username: c["username"], Domain: c["domain"],
		Endpoint: c["endpoint"], Bucket: c["bucket"], Prefix: c["prefix"], Region: c["region"], AccessKey: c["access_key"], CAPEM: c["ca_pem"],
	}
}

// apiDestinationBody reads a destination of the given type, or of the body's
// own when none is given.
// movedWithoutSecret reports a change of server that keeps the stored password
// or secret key. The web allows it, the API does not: a token must not be able
// to have a stored password presented to another server.
func movedWithoutSecret(d store.BackupDestination, fields actions.DestinationFields) bool {
	switch f := fields.(type) {
	case s3Fields:
		return f.SecretKey == "" && f.Endpoint != d.Config["endpoint"]
	case smbFields:
		return f.Password == "" && f.Server != d.Config["server"]
	}
	return false
}

func apiDestinationBody(w http.ResponseWriter, r *http.Request, destType string) (actions.DestinationFields, string, bool) {
	var body map[string]string
	if !apiDecode(w, r, &body) {
		return nil, "", false
	}
	if body["type"] != "" && destType != "" && body["type"] != destType {
		apiFail(w, http.StatusBadRequest, "invalid_request", "the type of a destination cannot be changed")
		return nil, "", false
	}
	if destType == "" {
		destType = body["type"]
	}
	value := func(k string) string { return body[k] }
	switch destType {
	case destTypeS3:
		f := s3FieldsFrom(value)
		return f, "s3 " + s3Address(f.Config()), true
	case destTypeSMB:
		f := smbFieldsFrom(value)
		if f.Version == "" {
			f.Version = actions.SMBVersions[0]
		}
		return f, "smb " + smbAddress(f.Config()), true
	}
	apiFail(w, http.StatusBadRequest, "invalid_request", "type must be smb or s3")
	return nil, "", false
}

func (a *app) apiBackupDestinationsHandler(w http.ResponseWriter, r *http.Request) {
	dests, err := a.store.ListBackupDestinations()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiBackupDestination{}
	for _, d := range dests {
		out = append(out, toAPIBackupDestination(d))
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"destinations": out})
}

// answerBackupDestination writes a destination as it now is.
func (a *app) answerBackupDestination(w http.ResponseWriter, status int, id string) {
	d, err := a.destinations().Destination(id)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, status, toAPIBackupDestination(d))
}

func (a *app) apiCreateBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	fields, detail, ok := apiDestinationBody(w, r, "")
	if !ok {
		return
	}
	id, _, err := a.destinations().Create(fields)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	d, err := a.destinations().Destination(id)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "volume_backup.destination_create", d.Name, detail)
	apiWriteJSON(w, http.StatusCreated, toAPIBackupDestination(d))
}

func (a *app) apiUpdateBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	d, err := a.destinations().Destination(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	fields, detail, ok := apiDestinationBody(w, r, d.Type)
	if !ok {
		return
	}
	if movedWithoutSecret(d, fields) {
		apiFail(w, http.StatusBadRequest, "invalid_request", "give the password or secret key again when the server changes")
		return
	}
	if err := a.destinations().Update(d.ID, fields); err != nil {
		apiFailAction(w, err)
		return
	}
	if d, err = a.destinations().Destination(d.ID); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "volume_backup.destination_update", d.Name, detail)
	apiWriteJSON(w, http.StatusOK, toAPIBackupDestination(d))
}

func (a *app) apiDeleteBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	d, err := a.destinations().Delete(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "volume_backup.destination_delete", d.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiTestBackupDestinationHandler(w http.ResponseWriter, r *http.Request) {
	d, err := a.destinations().Destination(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	var req struct {
		HostID string `json:"host_id"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	msg, err := a.testDestination(r.Context(), d.ID, req.HostID)
	if err != nil {
		apiFailAction(w, agentSaid(err))
		return
	}
	apiWriteJSON(w, http.StatusOK, map[string]string{"message": msg})
}

// ---- jobs

type apiVolumeJob struct {
	ID            string                `json:"id"`
	Name          string                `json:"name"`
	HostID        string                `json:"host_id"`
	DestinationID string                `json:"destination_id"`
	Volumes       []string              `json:"volumes"`
	Stacks        []string              `json:"stacks"`
	Excluded      []string              `json:"excluded"`
	LabelRules    []string              `json:"label_rules"`
	Schedule      string                `json:"schedule"`
	Mode          string                `json:"mode"`
	Retention     store.BackupRetention `json:"retention"`
	Enabled       bool                  `json:"enabled"`
	Covers        []string              `json:"covers"`     // the volumes a run would take now
	Repository    string                `json:"repository"` // ready | missing | unknown
}

func (a *app) toAPIVolumeJob(j store.BackupJob) apiVolumeJob {
	state, _ := a.repoState(j.DestinationID, j.HostID)
	return apiVolumeJob{
		ID: j.ID, Name: j.Name, HostID: j.HostID, DestinationID: j.DestinationID,
		Volumes: emptyNotNull(j.Volumes), Stacks: emptyNotNull(j.Stacks), Excluded: emptyNotNull(j.Excluded), LabelRules: emptyNotNull(j.LabelRules),
		Schedule: j.Schedule, Mode: j.Mode, Retention: j.Retention, Enabled: j.Enabled,
		Covers: emptyNotNull(a.resolveJobVolumes(j).Names()), Repository: state,
	}
}

// apiJobBody reads a job. Left out, mode is live and the job is enabled.
func apiJobBody(w http.ResponseWriter, r *http.Request) (actions.JobSpec, bool) {
	var req struct {
		Name          string                `json:"name"`
		HostID        string                `json:"host_id"`
		DestinationID string                `json:"destination_id"`
		Volumes       []string              `json:"volumes"`
		Stacks        []string              `json:"stacks"`
		Excluded      []string              `json:"excluded"`
		LabelRules    []string              `json:"label_rules"`
		Schedule      string                `json:"schedule"`
		Mode          string                `json:"mode"`
		Retention     store.BackupRetention `json:"retention"`
		Enabled       *bool                 `json:"enabled"`
	}
	if !apiDecode(w, r, &req) {
		return actions.JobSpec{}, false
	}
	if req.Mode == "" {
		req.Mode = "live"
	}
	return actions.JobSpec{
		Name: req.Name, HostID: req.HostID, DestinationID: req.DestinationID,
		Volumes: req.Volumes, Stacks: req.Stacks, Excluded: req.Excluded, LabelRules: req.LabelRules,
		Schedule: req.Schedule, Mode: req.Mode, Retention: req.Retention,
		Enabled: req.Enabled == nil || *req.Enabled,
	}, true
}

func (a *app) apiVolumeJobsHandler(w http.ResponseWriter, r *http.Request) {
	jobs, err := a.store.ListBackupJobs()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiVolumeJob{}
	for _, j := range jobs {
		out = append(out, a.toAPIVolumeJob(j))
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"jobs": out})
}

// answerSavedJob answers a create or an update: a job returned with an error
// was saved, and the error says its schedule was not registered.
func (a *app) answerSavedJob(w http.ResponseWriter, r *http.Request, status int, event string, job store.BackupJob, err error) {
	if job.ID != "" {
		a.auditAPI(r, event, job.Name, selectionSummary(job))
	}
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, status, a.toAPIVolumeJob(job))
}

func (a *app) apiCreateVolumeJobHandler(w http.ResponseWriter, r *http.Request) {
	spec, ok := apiJobBody(w, r)
	if !ok {
		return
	}
	job, err := a.backupJobs().Create(spec)
	a.answerSavedJob(w, r, http.StatusCreated, "volume_backup.job_create", job, err)
}

func (a *app) apiUpdateVolumeJobHandler(w http.ResponseWriter, r *http.Request) {
	spec, ok := apiJobBody(w, r)
	if !ok {
		return
	}
	job, err := a.backupJobs().Update(r.PathValue("id"), spec)
	a.answerSavedJob(w, r, http.StatusOK, "volume_backup.job_update", job, err)
}

func (a *app) apiDeleteVolumeJobHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.backupJobs().Delete(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "volume_backup.job_delete", job.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

// ---- repository, runs and restores

// apiWithJob runs next on the job of the path.
func (a *app) apiWithJob(next func(http.ResponseWriter, *http.Request, store.BackupJob)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		job, err := a.backupJobs().Job(r.PathValue("id"))
		if err != nil {
			apiFailAction(w, err)
			return
		}
		next(w, r, job)
	}
}

func (a *app) apiInitRepository(w http.ResponseWriter, r *http.Request, job store.BackupJob) {
	// The agent may take a while: its answer is wanted even if the caller goes.
	already, err := a.initRepository(context.WithoutCancel(r.Context()), job)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	if !already {
		a.auditAPI(r, "volume_backup.repository_init", job.Name, "host "+a.hostName(job.HostID))
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiUnlockRepository(w http.ResponseWriter, r *http.Request, job store.BackupJob) {
	var req struct {
		All bool `json:"all"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if err := a.unlockRepository(r.Context(), job, req.All); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "volume_backup.repository_unlock", job.Name, a.unlockDetail(job, req.All))
	w.WriteHeader(http.StatusNoContent)
}

type apiVolumeRun struct {
	ID         string                     `json:"id"`
	JobID      string                     `json:"job_id"`
	Kind       string                     `json:"kind"`    // backup | restore
	Trigger    string                     `json:"trigger"` // manual | schedule
	Status     string                     `json:"status"`  // running | success | warning | error
	Code       string                     `json:"code,omitempty"`
	Message    string                     `json:"message,omitempty"`
	Volumes    []store.BackupVolumeResult `json:"volumes"`
	NewVolume  string                     `json:"new_volume,omitempty"` // of a restore
	StartedAt  string                     `json:"started_at"`
	FinishedAt string                     `json:"finished_at,omitempty"`
}

func (a *app) answerVolumeRun(w http.ResponseWriter, status int, id string) {
	run, err := a.store.GetBackupRun(id)
	if err != nil {
		apiFail(w, http.StatusNotFound, "not_found", "no such run")
		return
	}
	out := apiVolumeRun{
		ID: run.ID, JobID: run.JobID, Kind: run.Kind, Trigger: run.Trigger, Status: run.Status, Code: run.Code, Message: run.Message,
		Volumes: run.Results, NewVolume: run.Restored, StartedAt: apiTime(run.StartedAt), FinishedAt: apiTime(run.FinishedAt),
	}
	if out.Volumes == nil {
		out.Volumes = []store.BackupVolumeResult{}
	}
	apiWriteJSON(w, status, out)
}

func (a *app) apiVolumeRunHandler(w http.ResponseWriter, r *http.Request) {
	a.answerVolumeRun(w, http.StatusOK, r.PathValue("id"))
}

// startFailure says why a run did not start, in the terms the API answers with.
func startFailure(run store.BackupRun, err error) error {
	switch run.Code {
	case "VALIDATION", "CONCURRENCY", "REPO_NOT_INITIALIZED":
		if actions.KindOf(err) == actions.KindInternal {
			return refused(actions.KindConflict, err.Error())
		}
	case "AGENT":
		return agentSaid(err)
	}
	return err
}

func (a *app) apiRunVolumeJob(w http.ResponseWriter, r *http.Request, job store.BackupJob) {
	run, err := a.startVolumeBackup(job, "manual", usernameFromContext(r.Context()))
	if run.ID != "" {
		a.auditAPI(r, "volume_backup.run", job.Name, "run "+run.ID)
	}
	if err != nil {
		apiFailAction(w, startFailure(run, err))
		return
	}
	a.answerVolumeRun(w, http.StatusAccepted, run.ID)
}

type apiSnapshot struct {
	ID      string `json:"id"`
	ShortID string `json:"short_id"`
	Time    string `json:"time"`
}

func (a *app) apiSnapshots(w http.ResponseWriter, r *http.Request, job store.BackupJob) {
	volume := r.URL.Query().Get("volume")
	if !safeVolumeName.MatchString(volume) || !slices.Contains(a.restorableVolumes(job), volume) {
		apiFail(w, http.StatusNotFound, "not_found", "this job has no backup of that volume")
		return
	}
	snaps, err := a.listSnapshots(r.Context(), job, volume)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiSnapshot{}
	for _, s := range snaps {
		out = append(out, apiSnapshot{ID: s.ID, ShortID: s.ShortID, Time: s.Time})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"snapshots": out})
}

func (a *app) apiRestoreVolume(w http.ResponseWriter, r *http.Request, job store.BackupJob) {
	var req struct {
		Volume    string `json:"volume"`
		NewVolume string `json:"new_volume"`
		Snapshot  string `json:"snapshot"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	newVolume := strings.TrimSpace(req.NewVolume)
	if newVolume == "" {
		newVolume = req.Volume + "-restored"
	}
	run, err := a.restoreVolume(job, req.Volume, newVolume, req.Snapshot, usernameFromContext(r.Context()))
	if run.ID != "" {
		a.auditAPI(r, "volume_backup.restore", job.Name, restoreDetail(req.Volume, newVolume, req.Snapshot))
	}
	if err != nil {
		apiFailAction(w, startFailure(run, err))
		return
	}
	a.answerVolumeRun(w, http.StatusAccepted, run.ID)
}
