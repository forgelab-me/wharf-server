package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/scanner"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// minAgentForImageDigests is the first agent that reports image digests, and
// so the first whose containers can be scanned.
const minAgentForImageDigests = "0.6.0"

// scanBadge is the compact vulnerability summary shown next to an image.
type scanBadge struct {
	Level   string // critical | high | medium | clean | none
	Label   string
	Tooltip string
	Link    string // the findings page, empty when there is nothing to open
}

func badgeFromScan(sc store.ImageScan, scannerLabel string) *scanBadge {
	if sc.Status != "ok" {
		return &scanBadge{Level: "none", Label: "scan failed", Tooltip: sc.Error}
	}
	var parts []string
	add := func(n int, name string) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, name))
		}
	}
	add(sc.Critical, "critical")
	add(sc.High, "high")
	if len(parts) == 0 {
		add(sc.Medium, "medium")
		add(sc.Low, "low")
		add(sc.Unknown, "unknown")
	}
	label, level := "clean", "clean"
	if sc.Critical+sc.High+sc.Medium+sc.Low+sc.Unknown == 0 && sc.Notice != "" {
		return &scanBadge{Level: "none", Label: "nothing detected", Tooltip: sc.Notice,
			Link: "/scans/" + sc.Digest + "?platform=" + sc.Platform}
	}
	switch {
	case sc.Critical > 0:
		level = "critical"
	case sc.High > 0:
		level = "high"
	case sc.Medium+sc.Low+sc.Unknown > 0:
		level = "medium"
	}
	if len(parts) > 0 {
		label = strings.Join(parts, " · ")
	}
	tooltip := fmt.Sprintf("Critical %d (%d fixable) · High %d (%d fixable) · Medium %d · Low %d · Unknown %d — %s, scanned %s",
		sc.Critical, sc.FixableCritical, sc.High, sc.FixableHigh, sc.Medium, sc.Low, sc.Unknown, scannerLabel, sc.ScannedAt)
	if sc.DBBuiltAt != "" {
		tooltip += ", database built " + sc.DBBuiltAt
	}
	return &scanBadge{Level: level, Label: label, Tooltip: tooltip,
		Link: "/scans/" + sc.Digest + "?platform=" + sc.Platform}
}

// scanIndex answers "what did the scanner find for this image" for the pages
// that show badges; a nil index (scanning off) answers nothing.
type scanIndex struct {
	label      string
	scans      map[string]store.ImageScan // digest|platform
	digestOf   map[string]string          // host|image id -> registry digest
	inUse      map[string]bool            // host|image id run by a container
	platformOf map[string]string          // host id -> platform
	oldAgent   map[string]bool            // host id -> agent too old to report digests
}

func (a *app) newScanIndex() *scanIndex {
	sc, ok := a.vuln.activeScanner()
	if !ok {
		return nil
	}
	ix := &scanIndex{
		label: sc.Label(), scans: map[string]store.ImageScan{}, digestOf: map[string]string{},
		inUse: map[string]bool{}, platformOf: map[string]string{}, oldAgent: map[string]bool{},
	}
	scans, _ := a.store.ListImageScans(sc.Name())
	for _, s := range scans {
		ix.scans[s.Digest+"|"+s.Platform] = s
	}
	images, _ := a.store.ListHostImages()
	for _, img := range images {
		if img.Digest != "" {
			ix.digestOf[img.HostID+"|"+img.ImageID] = img.Digest
		}
	}
	containers, _ := a.store.ListHostContainers()
	for _, c := range containers {
		if c.ImageID != "" {
			ix.inUse[c.HostID+"|"+c.ImageID] = true
		}
	}
	hosts, _ := a.store.ListHosts()
	for _, h := range hosts {
		arch, _ := a.store.HostArch(h.ID)
		ix.platformOf[h.ID] = platformFor(arch)
		ix.oldAgent[h.ID] = h.AgentVersion == "" || semverLess(h.AgentVersion, minAgentForImageDigests)
	}
	return ix
}

func (ix *scanIndex) lookup(digest, hostID string) *scanBadge {
	platform := ix.platformOf[hostID]
	if platform == "" {
		platform = platformFor("")
	}
	if sc, ok := ix.scans[digest+"|"+platform]; ok {
		return badgeFromScan(sc, ix.label)
	}
	return &scanBadge{Level: "none", Label: "not scanned yet", Tooltip: "Queued for the next scan pass."}
}

// forDigest is for an image known by its registry digest (an image policy).
func (ix *scanIndex) forDigest(digest, hostID string) *scanBadge {
	if ix == nil || digest == "" {
		return nil
	}
	return ix.lookup(digest, hostID)
}

// forImage is for an image on a host, identified by the id its containers run.
func (ix *scanIndex) forImage(hostID, imageID string) *scanBadge {
	if ix == nil || imageID == "" {
		return nil
	}
	key := hostID + "|" + imageID
	digest := ix.digestOf[key]
	if digest == "" {
		switch {
		case ix.oldAgent[hostID]:
			return &scanBadge{Level: "none", Label: "update agent", Tooltip: "This host's agent predates " + minAgentForImageDigests + " and does not report image digests."}
		case ix.inUse[key]:
			return &scanBadge{Level: "none", Label: "local image", Tooltip: "Built or loaded locally: there is no registry digest to scan."}
		}
		return nil
	}
	if !ix.inUse[key] {
		if sc, ok := ix.scans[digest+"|"+ix.platformOf[hostID]]; ok {
			return badgeFromScan(sc, ix.label)
		}
		return nil
	}
	return ix.lookup(digest, hostID)
}

type scannerOption struct {
	Name, Label, Version string
	Selected, Installed  bool
	DBSize               string
}

func (a *app) settingsVulnHandler(w http.ResponseWriter, r *http.Request) {
	st, _ := a.store.GetVulnSettings()
	e := a.vuln

	var options []scannerOption
	for _, sc := range e.scanners {
		options = append(options, scannerOption{
			Name: sc.Name(), Label: sc.Label(), Version: sc.Version(),
			Selected: sc.Name() == st.Scanner, Installed: sc.Installed(e.cacheDir),
			DBSize: humanSize(dbSizeEstimate[sc.Name()]),
		})
	}
	if st.Scanner == "" && len(options) > 0 {
		options[0].Selected = true
	}

	data := map[string]any{
		"Title":       "Vulnerability scanning",
		"Nav":         "vuln-scanning",
		"Enabled":     st.Enabled,
		"Options":     options,
		"CacheDir":    e.cacheDir,
		"CacheErr":    "",
		"Status":      e.snapshot(),
		"LastPassAt":  st.LastPassAt,
		"LastPassMsg": st.LastPassMsg,
	}
	if ti, err := a.store.GetThreatIntelSettings(); err == nil {
		data["Intel"] = ti
	}
	if err := e.cacheReady(); err != nil {
		data["CacheErr"] = err.Error()
	}
	if free, ok := scanner.FreeBytes(e.cacheDir); ok {
		data["Free"] = humanSize(free)
	}

	if sc, ok := e.byName(st.Scanner); ok {
		data["ScannerLabel"] = sc.Label()
		data["ScannerVersion"] = sc.Version()
		data["Installed"] = sc.Installed(e.cacheDir)
		data["DiskUsed"] = humanSize(scanner.DiskUsage(sc.DataDirs(e.cacheDir)...))
		if built, _ := sc.DBBuiltAt(r.Context(), e.cacheDir); built != "" {
			data["DBBuilt"] = built
		}
		scans, _ := a.store.ListImageScans(sc.Name())
		var ok, failed, fixableCritical int
		for _, s := range scans {
			if s.Status == "ok" {
				ok++
				fixableCritical += s.FixableCritical
			} else {
				failed++
			}
		}
		data["ScansOK"], data["ScansFailed"], data["FixableCritical"] = ok, failed, fixableCritical
	}
	render(w, r, "layout", "settings_vuln.html", data)
}

// setScanning turns vulnerability scanning on or off, with the chosen scanner.
// saved says the choice was stored, even when its setup could not be started.
func (a *app) setScanning(enabled bool, name string) (saved bool, label string, err error) {
	sc, ok := a.vuln.byName(name)
	if !ok {
		return false, "", refused(actions.KindInvalid, "choose Trivy or Grype")
	}
	prev, _ := a.store.GetVulnSettings()
	if enabled {
		if err := a.vuln.cacheReady(); err != nil {
			return false, sc.Label(), refused(actions.KindConflict, err.Error())
		}
	}
	if err := a.store.SetVulnSettingsChoice(enabled, sc.Name()); err != nil {
		return false, sc.Label(), err
	}
	if prev.Scanner != "" && prev.Scanner != sc.Name() {
		_ = a.store.DeleteImageScans(prev.Scanner)
	}
	if enabled && !a.vuln.start("starting "+sc.Label(), a.vuln.enableJob) {
		return true, sc.Label(), errScanBusy
	}
	return true, sc.Label(), nil
}

var errScanBusy = refused(actions.KindConflict, "another scanning task is running: try again when it has finished")

// scanDetail is the audit event of turning scanning on or off.
func scanDetail(enabled bool) string {
	if enabled {
		return "scan.enable"
	}
	return "scan.disable"
}

// runScanTask starts a pass ("scan") or a database update ("update-db") in the
// background. event is what the audit log calls it.
func (a *app) runScanTask(action string) (scannerName, event string, err error) {
	sc, ok := a.vuln.activeScanner()
	if !ok {
		return "", "", refused(actions.KindConflict, "turn vulnerability scanning on first")
	}
	var started bool
	switch action {
	case "scan":
		started, event = a.vuln.start("scanning", a.vuln.job(false)), "scan.run"
	case "update-db":
		started, event = a.vuln.start("updating the "+sc.Label()+" database", a.vuln.job(true)), "scan.update_db"
	}
	if !started {
		return "", "", errScanBusy
	}
	return sc.Name(), event, nil
}

// purgeScans turns scanning off and deletes what the scanner downloaded.
func (a *app) purgeScans() (scannerName string, err error) {
	if a.vuln.snapshot().Busy {
		return "", refused(actions.KindConflict, "a scanning task is running: try again when it has finished")
	}
	prev, _ := a.store.GetVulnSettings()
	if err := a.store.SetVulnSettingsChoice(false, prev.Scanner); err != nil {
		return "", err
	}
	if err := a.vuln.purge(); err != nil {
		return "", refused(actions.KindConflict, err.Error())
	}
	return prev.Scanner, nil
}

func (a *app) saveVulnHandler(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/vulnerability-scanning"
	enabled := r.FormValue("enabled") != ""
	name := r.FormValue("scanner")
	saved, label, err := a.setScanning(enabled, name)
	if saved {
		a.audit(r, scanDetail(enabled), name, "")
	}
	if err != nil {
		webFail(w, r, back, err)
		return
	}
	if !enabled {
		redirectWithSavedMessage(w, r, back, "Vulnerability scanning turned off")
		return
	}
	redirectWithSavedMessage(w, r, back, label+" is being set up")
}

func (a *app) vulnActionHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		const back = "/settings/vulnerability-scanning"
		name, event, err := a.runScanTask(action)
		if err != nil {
			webFail(w, r, back, err)
			return
		}
		a.audit(r, event, name, "")
		msg := "Scan started"
		if action == "update-db" {
			msg = "Database update started"
		}
		redirectWithSavedMessage(w, r, back, msg)
	}
}

func (a *app) purgeVulnHandler(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/vulnerability-scanning"
	name, err := a.purgeScans()
	if err != nil {
		webFail(w, r, back, err)
		return
	}
	a.audit(r, "scan.purge", name, "")
	redirectWithSavedMessage(w, r, back, "Scanner data deleted")
}

type scanFindingView struct {
	scanner.Finding
	URL string
	// from the exploitation data, when it is on
	KEV        bool
	KEVDue     string
	Ransomware bool
	EPSS       string // "12.3%", "" when there is no score
}

// epssText shows a probability the way a person reads it.
func epssText(p float64) string {
	if p < 0.001 {
		return "<0.1%"
	}
	return fmt.Sprintf("%.1f%%", p*100)
}

// advisoryURL links a vulnerability id to its public advisory.
func advisoryURL(id string) string {
	switch {
	case strings.HasPrefix(id, "CVE-"):
		return "https://nvd.nist.gov/vuln/detail/" + id
	case strings.HasPrefix(id, "GHSA-"):
		return "https://github.com/advisories/" + id
	}
	return ""
}

func (a *app) scanDetailHandler(w http.ResponseWriter, r *http.Request) {
	sc, ok := a.vuln.activeScanner()
	if !ok {
		http.NotFound(w, r)
		return
	}
	digest := r.PathValue("digest")
	platform := r.URL.Query().Get("platform")
	scan, found, err := a.store.GetImageScan(sc.Name(), digest, platform)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !found {
		http.NotFound(w, r)
		return
	}

	var all []scanner.Finding
	_ = json.Unmarshal([]byte(scan.Findings), &all)

	onlyFixable := r.URL.Query().Get("fixable") != ""
	onlyKEV := r.URL.Query().Get("kev") != ""
	severity := r.URL.Query().Get("severity")

	// Exploitation data, when it is on and has been downloaded at least once.
	var intel map[string]store.CVEIntel
	intelOn := false
	if ti, err := a.store.GetThreatIntelSettings(); err == nil && ti.Enabled && ti.RefreshedAt != "" {
		intelOn = true
		intel, _ = a.store.GetCVEIntel(findingIDs(scan.Findings))
	}
	exploited := 0
	counted := map[string]bool{}
	for _, f := range all {
		if intel[f.ID].KEV && !counted[f.ID] {
			counted[f.ID] = true
			exploited++
		}
	}

	var shown []scanFindingView
	for _, f := range all {
		if onlyFixable && f.FixedIn == "" {
			continue
		}
		if severity != "" && f.Severity != severity {
			continue
		}
		if onlyKEV && !intel[f.ID].KEV {
			continue
		}
		v := scanFindingView{Finding: f, URL: advisoryURL(f.ID)}
		if c, ok := intel[f.ID]; ok {
			v.KEV, v.KEVDue, v.Ransomware = c.KEV, c.KEVDue, c.Ransomware
			if c.HasEPSS {
				v.EPSS = epssText(c.EPSS)
			}
		}
		shown = append(shown, v)
	}

	render(w, r, "layout", "scan_detail.html", map[string]any{
		"Title":       "Vulnerabilities",
		"Nav":         "images",
		"Scan":        scan,
		"Badge":       badgeFromScan(scan, sc.Label()),
		"Scanner":     sc.Label() + " " + sc.Version(),
		"Findings":    shown,
		"Total":       len(all),
		"Truncated":   scan.Critical+scan.High+scan.Medium+scan.Low+scan.Unknown > 0 && len(all) >= maxStoredFindings,
		"OnlyFixable": onlyFixable,
		"OnlyKEV":     onlyKEV,
		"IntelOn":     intelOn,
		"Exploited":   exploited,
		"Severity":    severity,
		"Ref":         scan.Repository + "@" + scan.Digest,
	})
}
