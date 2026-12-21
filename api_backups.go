package main

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// What the backups did, for the app: the controller's own and each volume job,
// with their latest runs. Where they go and with which credentials is not here.
// Like the UI's backup pages, it is for administrators.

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
