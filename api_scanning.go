package main

// Vulnerability scanning over the API, for administrators as on the web: its
// settings and its background tasks. What a scan found stays on the web pages.

import (
	"net/http"
)

type apiScanner struct {
	Name      string `json:"name"`
	Label     string `json:"label"`
	Version   string `json:"version"`
	Installed bool   `json:"installed"`
}

type apiThreatIntel struct {
	Enabled     bool   `json:"enabled"`
	RefreshedAt string `json:"refreshed_at"`
	Message     string `json:"message"`
}

type apiScanning struct {
	Enabled  bool         `json:"enabled"`
	Scanner  string       `json:"scanner"`
	Scanners []apiScanner `json:"scanners"`
	// The task running in the background, if any, and how the last one failed.
	Busy            bool           `json:"busy"`
	Phase           string         `json:"phase"`
	TaskError       string         `json:"task_error"`
	LastPassAt      string         `json:"last_pass_at"`
	LastPassMessage string         `json:"last_pass_message"`
	ThreatIntel     apiThreatIntel `json:"threat_intel"`
}

func (a *app) scanningState() (apiScanning, error) {
	st, err := a.store.GetVulnSettings()
	if err != nil {
		return apiScanning{}, err
	}
	intel, err := a.store.GetThreatIntelSettings()
	if err != nil {
		return apiScanning{}, err
	}
	status := a.vuln.snapshot()
	out := apiScanning{
		Enabled: st.Enabled, Scanner: st.Scanner, Scanners: []apiScanner{},
		Busy: status.Busy, Phase: status.Phase, TaskError: status.Err,
		LastPassAt: apiTime(st.LastPassAt), LastPassMessage: st.LastPassMsg,
		ThreatIntel: apiThreatIntel{Enabled: intel.Enabled, RefreshedAt: apiTime(intel.RefreshedAt), Message: intel.Message},
	}
	for _, sc := range a.vuln.scanners {
		out.Scanners = append(out.Scanners, apiScanner{Name: sc.Name(), Label: sc.Label(), Version: sc.Version(), Installed: sc.Installed(a.vuln.cacheDir)})
	}
	return out, nil
}

// apiWriteScanning answers with the state after a change.
func (a *app) apiWriteScanning(w http.ResponseWriter, status int) {
	state, err := a.scanningState()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, status, state)
}

func (a *app) apiScanningHandler(w http.ResponseWriter, r *http.Request) {
	a.apiWriteScanning(w, http.StatusOK)
}

func (a *app) apiSetScanningHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool   `json:"enabled"`
		Scanner string `json:"scanner"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	saved, _, err := a.setScanning(req.Enabled, req.Scanner)
	if saved {
		a.auditAPI(r, scanDetail(req.Enabled), req.Scanner, "")
	}
	if err != nil {
		apiFailAction(w, err)
		return
	}
	// Turned on, the scanner is still being set up.
	status := http.StatusOK
	if req.Enabled {
		status = http.StatusAccepted
	}
	a.apiWriteScanning(w, status)
}

func (a *app) apiScanTaskHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, event, err := a.runScanTask(action)
		if err != nil {
			apiFailAction(w, err)
			return
		}
		a.auditAPI(r, event, name, "")
		a.apiWriteScanning(w, http.StatusAccepted)
	}
}

func (a *app) apiPurgeScansHandler(w http.ResponseWriter, r *http.Request) {
	name, err := a.purgeScans()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "scan.purge", name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiSetThreatIntelHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	event, err := a.setThreatIntel(req.Enabled)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	if event != "" {
		a.auditAPI(r, event, threatIntelSources, "")
	}
	a.apiWriteScanning(w, http.StatusOK)
}

func (a *app) apiRefreshThreatIntelHandler(w http.ResponseWriter, r *http.Request) {
	if err := a.refreshThreatIntelNow(r.Context()); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "scan.threat_intel_refresh", threatIntelSources, "")
	a.apiWriteScanning(w, http.StatusOK)
}
