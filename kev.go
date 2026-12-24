// Known-exploited (CISA KEV) and exploit-probability (FIRST EPSS) data on the
// vulnerabilities a scan found. Cf. ARCHITECTURE.md, "Mises à jour plus sûres".
//
// Optional and off by default: it is the one part of the vulnerability pages
// that makes the controller call out to the internet. It only *shows* (a KEV
// badge, an EPSS column) and feeds the update gate's KEV rule, like the scan.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
	"github.com/forgelab-me/wharf-server/internal/threatintel"
)

const (
	// intelMaxAge: the EPSS scores change daily and the KEV catalog a few times
	// a week, so a download every 20 hours is plenty.
	intelMaxAge = 20 * time.Hour
	// intelMissingAge: a scan that found a CVE the held data has never heard of
	// is worth an earlier download, but not one per scan.
	intelMissingAge = 2 * time.Hour
	// intelCheckSchedule is how often the controller asks itself whether a
	// download is due (not how often it downloads).
	intelCheckSchedule = "40 */3 * * *"
)

// intelFetcher is what downloads the two datasets: a variable so a test does
// not reach the internet.
var intelFetcher interface {
	FetchKEV(ctx context.Context) (map[string]threatintel.KEVEntry, string, error)
	FetchEPSS(ctx context.Context, wanted map[string]bool) (map[string]threatintel.EPSSScore, string, error)
} = threatintel.Client{}

var intelMu sync.Mutex // one download at a time

// intelNeedsRefresh decides whether a download is due. missing is how many
// CVEs found by scans have no row yet.
func intelNeedsRefresh(st store.ThreatIntelSettings, missing int, now time.Time) bool {
	if !st.Enabled {
		return false
	}
	if st.RefreshedAt == "" {
		return true
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05", st.RefreshedAt, time.UTC)
	if err != nil {
		return true
	}
	age := now.Sub(at)
	return age >= intelMaxAge || (missing > 0 && age >= intelMissingAge)
}

// refreshThreatIntel downloads both datasets and replaces what is held. When
// either download fails nothing is replaced: old flags beat no flags, and a
// half-new set could say a CVE is no longer exploited.
func (a *app) refreshThreatIntel(ctx context.Context) error {
	intelMu.Lock()
	defer intelMu.Unlock()

	st, err := a.store.GetThreatIntelSettings()
	if err != nil || !st.Enabled {
		return err
	}
	fail := func(err error) error {
		_ = a.store.SetThreatIntelMessage("last refresh failed: " + err.Error())
		return err
	}

	kev, catalog, err := intelFetcher.FetchKEV(ctx)
	if err != nil {
		return fail(fmt.Errorf("CISA KEV: %w", err))
	}
	scanned, err := a.store.ScannedCVEs()
	if err != nil {
		return fail(err)
	}
	wanted := map[string]bool{}
	for id := range scanned {
		if threatintel.IsCVE(id) {
			wanted[id] = true
		}
	}
	epss, date, err := intelFetcher.FetchEPSS(ctx, wanted)
	if err != nil {
		return fail(fmt.Errorf("FIRST EPSS: %w", err))
	}

	// Every KEV entry is kept (about 1 800 rows, and a CVE not in the table is
	// then known not to be exploited), plus a row for every scanned CVE, scored
	// or not: a row that says "no score" stops the next scan from reading the
	// CVE as new and asking for another download.
	rows := map[string]store.CVEIntel{}
	for id, e := range kev {
		rows[id] = store.CVEIntel{CVE: id, KEV: true, KEVDue: e.DueDate, Ransomware: e.Ransomware}
	}
	for id := range wanted {
		r := rows[id]
		r.CVE = id
		if s, ok := epss[id]; ok {
			r.HasEPSS, r.EPSS, r.Percentile = true, s.Score, s.Percentile
		}
		rows[id] = r
	}
	list := make([]store.CVEIntel, 0, len(rows))
	for _, r := range rows {
		list = append(list, r)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CVE < list[j].CVE })

	msg := fmt.Sprintf("%d known exploited, %d scanned CVEs scored", len(kev), len(epss))
	if err := a.store.ReplaceCVEIntel(list, catalog, date, msg); err != nil {
		return fail(err)
	}
	return nil
}

// maybeRefreshThreatIntel is the scheduled check.
func (a *app) maybeRefreshThreatIntel() {
	st, err := a.store.GetThreatIntelSettings()
	if err != nil || !st.Enabled {
		return
	}
	scanned, _ := a.store.ScannedCVEs()
	held, _ := a.store.HeldCVEs()
	missing := 0
	for id := range scanned {
		if threatintel.IsCVE(id) && !held[id] {
			missing++
		}
	}
	if !intelNeedsRefresh(st, missing, time.Now()) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	if err := a.refreshThreatIntel(ctx); err != nil {
		log.Println("threat intelligence:", err)
	}
}

func registerThreatIntel(a *app) error {
	_, err := a.cron.AddFunc(intelCheckSchedule, a.maybeRefreshThreatIntel)
	return err
}

// findingIDs returns the distinct CVE ids in a scan's stored findings.
func findingIDs(findings string) []string {
	var all []struct {
		ID string `json:"id"`
	}
	if json.Unmarshal([]byte(findings), &all) != nil {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	for _, f := range all {
		if threatintel.IsCVE(f.ID) && !seen[f.ID] {
			seen[f.ID] = true
			ids = append(ids, f.ID)
		}
	}
	return ids
}

// kevIDs returns the CVE ids of a scan that are known to be exploited, or nil
// when that cannot be said (no scan, or threat intelligence is off or has not
// been downloaded yet): the gate then leaves its KEV rule out instead of
// reading "nil" as "none". An empty, non-nil map means "checked, none".
func (a *app) kevIDs(sc *store.ImageScan) map[string]bool {
	if sc == nil {
		return nil
	}
	st, err := a.store.GetThreatIntelSettings()
	if err != nil || !st.Enabled || st.RefreshedAt == "" {
		return nil
	}
	intel, err := a.store.GetCVEIntel(findingIDs(sc.Findings))
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for id, c := range intel {
		if c.KEV {
			out[id] = true
		}
	}
	return out
}

// ---- settings page ---------------------------------------------------------

// threatIntelSources names the datasets in the audit log.
const threatIntelSources = "CISA KEV, FIRST EPSS"

// setThreatIntel turns the exploitation data on or off. event is what the
// audit log says, empty when nothing changed. Turned on, it is downloaded in
// the background.
func (a *app) setThreatIntel(enabled bool) (event string, err error) {
	prev, _ := a.store.GetThreatIntelSettings()
	if err := a.store.SetThreatIntelEnabled(enabled); err != nil {
		return "", err
	}
	switch {
	case !enabled && prev.Enabled:
		return "scan.threat_intel_disable", nil
	case enabled && !prev.Enabled:
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			if err := a.refreshThreatIntel(ctx); err != nil {
				log.Println("threat intelligence:", err)
			}
		}()
		return "scan.threat_intel_enable", nil
	}
	return "", nil
}

// refreshThreatIntelNow downloads the data again and waits for it.
func (a *app) refreshThreatIntelNow(ctx context.Context) error {
	if st, _ := a.store.GetThreatIntelSettings(); !st.Enabled {
		return refused(actions.KindConflict, "turn exploitation data on first")
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := a.refreshThreatIntel(ctx); err != nil {
		return refused(actions.KindConflict, err.Error())
	}
	return nil
}

func (a *app) saveThreatIntelHandler(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/vulnerability-scanning"
	enabled := r.FormValue("threat_intel") != ""
	event, err := a.setThreatIntel(enabled)
	if err != nil {
		webFail(w, r, back, err)
		return
	}
	if event != "" {
		a.audit(r, event, threatIntelSources, "")
	}
	switch {
	case !enabled:
		redirectWithSavedMessage(w, r, back, "Exploitation data turned off")
	case event != "":
		redirectWithSavedMessage(w, r, back, "Exploitation data is being downloaded")
	default:
		redirectWithSaved(w, r, back)
	}
}

func (a *app) refreshThreatIntelHandler(w http.ResponseWriter, r *http.Request) {
	const back = "/settings/vulnerability-scanning"
	if err := a.refreshThreatIntelNow(r.Context()); err != nil {
		webFail(w, r, back, err)
		return
	}
	a.audit(r, "scan.threat_intel_refresh", threatIntelSources, "")
	redirectWithSavedMessage(w, r, back, "Exploitation data refreshed")
}
