package main

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
	"github.com/forgelab-me/wharf-server/internal/threatintel"
)

type fakeIntel struct {
	kev     map[string]threatintel.KEVEntry
	epss    map[string]threatintel.EPSSScore
	kevErr  error
	epssErr error
	wanted  map[string]bool // what the last EPSS download was asked for
}

func (f *fakeIntel) FetchKEV(context.Context) (map[string]threatintel.KEVEntry, string, error) {
	return f.kev, "2026.12.04", f.kevErr
}
func (f *fakeIntel) FetchEPSS(_ context.Context, wanted map[string]bool) (map[string]threatintel.EPSSScore, string, error) {
	f.wanted = wanted
	return f.epss, "2026-12-05", f.epssErr
}

func useIntel(t *testing.T, f *fakeIntel) {
	t.Helper()
	old := intelFetcher
	intelFetcher = f
	t.Cleanup(func() { intelFetcher = old })
}

func findingsJSON(ids ...string) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = `{"id":"` + id + `","severity":"high","package":"p","fixed_in":"2"}`
	}
	return "[" + strings.Join(parts, ",") + "]"
}

func TestIntelNeedsRefresh(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) string { return now.Add(-d).Format("2006-01-02 15:04:05") }
	cases := []struct {
		name    string
		st      store.ThreatIntelSettings
		missing int
		want    bool
	}{
		{"off never downloads", store.ThreatIntelSettings{Enabled: false}, 5, false},
		{"never downloaded", store.ThreatIntelSettings{Enabled: true}, 0, true},
		{"fresh and nothing new", store.ThreatIntelSettings{Enabled: true, RefreshedAt: ago(time.Hour)}, 0, false},
		{"old", store.ThreatIntelSettings{Enabled: true, RefreshedAt: ago(21 * time.Hour)}, 0, true},
		{"a new CVE, but the data is recent", store.ThreatIntelSettings{Enabled: true, RefreshedAt: ago(30 * time.Minute)}, 3, false},
		{"a new CVE and the data is a bit old", store.ThreatIntelSettings{Enabled: true, RefreshedAt: ago(3 * time.Hour)}, 3, true},
		{"an unreadable date downloads again", store.ThreatIntelSettings{Enabled: true, RefreshedAt: "yesterday"}, 0, true},
	}
	for _, c := range cases {
		if got := intelNeedsRefresh(c.st, c.missing, now); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestARefreshHoldsEveryKEVEntryAndTheScannedCVEsOnly(t *testing.T) {
	a := auditApp(t)
	a.store.SetThreatIntelEnabled(true)
	a.store.UpsertImageScan(store.ImageScan{
		Scanner: "trivy", Digest: digestOf("a"), Platform: "linux/amd64", Status: "ok",
		Findings: findingsJSON("CVE-2021-44228", "CVE-2024-0001", "CVE-2024-0002", "GHSA-aaaa-bbbb-cccc"),
	})
	f := &fakeIntel{
		kev:  map[string]threatintel.KEVEntry{"CVE-2021-44228": {DueDate: "2021-12-24", Ransomware: true}, "CVE-2023-4863": {DueDate: "2023-10-04"}},
		epss: map[string]threatintel.EPSSScore{"CVE-2021-44228": {Score: 0.99999, Percentile: 1}, "CVE-2024-0002": {Score: 0.0123, Percentile: 0.7}},
	}
	useIntel(t, f)

	if err := a.refreshThreatIntel(context.Background()); err != nil {
		t.Fatal(err)
	}

	if f.wanted["GHSA-aaaa-bbbb-cccc"] || !f.wanted["CVE-2024-0001"] || len(f.wanted) != 3 {
		t.Errorf("only CVE ids found by scans are looked up: %v", f.wanted)
	}

	got, _ := a.store.GetCVEIntel([]string{"CVE-2021-44228", "CVE-2023-4863", "CVE-2024-0001", "CVE-2024-0002", "CVE-2099-0001"})
	if c := got["CVE-2021-44228"]; !c.KEV || !c.Ransomware || c.KEVDue != "2021-12-24" || !c.HasEPSS || c.EPSS != 0.99999 {
		t.Errorf("log4shell: %+v", c)
	}
	if c := got["CVE-2023-4863"]; !c.KEV || c.HasEPSS {
		t.Errorf("a KEV entry no scan found is kept, unscored: %+v", c)
	}
	if c, ok := got["CVE-2024-0001"]; !ok || c.KEV || c.HasEPSS {
		t.Errorf("a scanned CVE with no score still has a row, so it is not 'new' next time: %+v ok=%v", c, ok)
	}
	if c := got["CVE-2024-0002"]; c.KEV || !c.HasEPSS || c.EPSS != 0.0123 {
		t.Errorf("scored, not exploited: %+v", c)
	}
	if _, ok := got["CVE-2099-0001"]; ok {
		t.Error("an unknown CVE has no row")
	}

	st, _ := a.store.GetThreatIntelSettings()
	if st.RefreshedAt == "" || st.KEVCatalog != "2026.12.04" || st.EPSSDate != "2026-12-05" || !strings.Contains(st.Message, "2 known exploited") {
		t.Errorf("settings after a refresh: %+v", st)
	}
}

func TestAFailedDownloadKeepsWhatWasHeldAndSaysSo(t *testing.T) {
	a := auditApp(t)
	a.store.SetThreatIntelEnabled(true)
	f := &fakeIntel{kev: map[string]threatintel.KEVEntry{"CVE-2021-44228": {}}}
	useIntel(t, f)
	if err := a.refreshThreatIntel(context.Background()); err != nil {
		t.Fatal(err)
	}

	f.epssErr = errors.New("connection reset")
	if err := a.refreshThreatIntel(context.Background()); err == nil {
		t.Fatal("the failure is reported")
	}
	if got, _ := a.store.GetCVEIntel([]string{"CVE-2021-44228"}); !got["CVE-2021-44228"].KEV {
		t.Error("old flags beat no flags")
	}
	if st, _ := a.store.GetThreatIntelSettings(); !strings.Contains(st.Message, "connection reset") || st.KEVCatalog == "" {
		t.Errorf("the page says why, and keeps the versions it holds: %+v", st)
	}

	// KEV down: nothing at all is replaced either, so the scores never pair with a stale catalog
	f.epssErr, f.kevErr = nil, errors.New("503")
	if err := a.refreshThreatIntel(context.Background()); err == nil {
		t.Fatal("a failed KEV download is reported")
	}
}

func TestTurningItOffForgetsTheData(t *testing.T) {
	a := auditApp(t)
	a.store.SetThreatIntelEnabled(true)
	useIntel(t, &fakeIntel{kev: map[string]threatintel.KEVEntry{"CVE-2021-44228": {}}})
	a.refreshThreatIntel(context.Background())
	a.store.SetThreatIntelEnabled(false)

	if held, _ := a.store.HeldCVEs(); len(held) != 0 {
		t.Errorf("stale flags are worse than none: %v", held)
	}
	if st, _ := a.store.GetThreatIntelSettings(); st.Enabled || st.RefreshedAt != "" {
		t.Errorf("%+v", st)
	}
	if err := a.refreshThreatIntel(context.Background()); err != nil {
		t.Errorf("a refresh while off does nothing, quietly: %v", err)
	}
}

func TestKEVIDsIsUnknownUntilTheDataIsHeld(t *testing.T) {
	a := auditApp(t)
	scan := &store.ImageScan{Status: "ok", Findings: findingsJSON("CVE-2021-44228", "CVE-2024-0001")}

	if a.kevIDs(scan) != nil {
		t.Error("off: unknown, not 'none'")
	}
	a.store.SetThreatIntelEnabled(true)
	if a.kevIDs(scan) != nil {
		t.Error("on but never downloaded: still unknown")
	}
	useIntel(t, &fakeIntel{kev: map[string]threatintel.KEVEntry{"CVE-2021-44228": {}}})
	a.refreshThreatIntel(context.Background())

	got := a.kevIDs(scan)
	if got == nil || !got["CVE-2021-44228"] || got["CVE-2024-0001"] {
		t.Errorf("after a download: %v", got)
	}
	if clean := a.kevIDs(&store.ImageScan{Findings: "[]"}); clean == nil || len(clean) != 0 {
		t.Errorf("checked, none exploited, is an empty set and not nil: %v", clean)
	}
	if a.kevIDs(nil) != nil {
		t.Error("no scan, no answer")
	}
}

func TestTheGateHoldsBackAnImageWithANewlyExploitedVulnerability(t *testing.T) {
	a, policy, _ := gateFixture(t)
	a.store.SetThreatIntelEnabled(true)
	useIntel(t, &fakeIntel{kev: map[string]threatintel.KEVEntry{"CVE-2024-9999": {}}})
	if err := a.refreshThreatIntel(context.Background()); err != nil {
		t.Fatal(err)
	}

	// same fixable counts on both sides: only the KEV rule can tell them apart
	put := func(digest string, ids ...string) {
		a.store.UpsertImageScan(store.ImageScan{
			Scanner: "trivy", Digest: digest, Platform: platformFor(""), Status: "ok",
			FixableHigh: 1, Findings: findingsJSON(ids...),
		})
	}
	put(gateApplied, "CVE-2024-0001")
	put(gateLatest, "CVE-2024-9999")

	if updateGateAllows(a, policy(), gateLatest) {
		t.Fatal("a newly exploited vulnerability holds the update back")
	}
	if r := policy().BlockedReason; !strings.Contains(r, "CVE-2024-9999") {
		t.Errorf("the reason names it: %q", r)
	}

	// already in the running image: not new, so not a reason
	put(gateApplied, "CVE-2024-9999")
	if !updateGateAllows(a, policy(), gateLatest) {
		t.Error("a KEV the running image already has is not a reason to hold back")
	}
}

func TestTheFindingsPageShowsExploitationDataOnlyWhenItIsOn(t *testing.T) {
	f := newVulnFixture(t)
	d := digestOf("a")
	f.a.store.UpsertImageScan(store.ImageScan{
		Scanner: "trivy", Digest: d, Platform: "linux/amd64", Status: "ok", High: 2,
		Findings: `[{"id":"CVE-2021-44228","severity":"high","package":"log4j","fixed_in":"2"},` +
			`{"id":"CVE-2024-0002","severity":"high","package":"zlib"}]`,
	})
	get := func(q string) string {
		req := httptest.NewRequest("GET", "/scans/"+d+"?platform=linux/amd64"+q, nil)
		req.SetPathValue("digest", d)
		w := httptest.NewRecorder()
		f.a.scanDetailHandler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status %d", w.Code)
		}
		return w.Body.String()
	}

	if b := get(""); strings.Contains(b, "EPSS") || strings.Contains(b, "known exploited") {
		t.Error("off: the page is what it was")
	}

	f.a.store.SetThreatIntelEnabled(true)
	useIntel(t, &fakeIntel{
		kev:  map[string]threatintel.KEVEntry{"CVE-2021-44228": {DueDate: "2021-12-24", Ransomware: true}},
		epss: map[string]threatintel.EPSSScore{"CVE-2021-44228": {Score: 0.99999}, "CVE-2024-0002": {Score: 0.0004}},
	})
	if err := f.a.refreshThreatIntel(context.Background()); err != nil {
		t.Fatal(err)
	}

	b := get("")
	for _, want := range []string{"1 known exploited", "exploited", "EPSS 100.0%", "EPSS &lt;0.1%", "2021-12-24", "ransomware"} {
		if !strings.Contains(b, want) {
			t.Errorf("page should show %q", want)
		}
	}
	if b := get("&kev=1"); !strings.Contains(b, "log4j") || strings.Contains(b, "zlib") {
		t.Errorf("the 'known exploited only' filter:\n%.800s", b)
	}
}
