package threatintel

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const kevSample = `{
  "title": "CISA Catalog of Known Exploited Vulnerabilities",
  "catalogVersion": "2026.12.04",
  "count": 3,
  "vulnerabilities": [
    {"cveID": "CVE-2021-44228", "dueDate": "2021-12-24", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2023-4863",  "dueDate": "2023-10-04", "knownRansomwareCampaignUse": "Unknown"},
    {"cveID": "not-a-cve",      "dueDate": "2023-10-04", "knownRansomwareCampaignUse": "Unknown"}
  ]
}`

const epssSample = `#model_version:v2026.06.15,score_date:2026-12-05T12:00:22Z
cve,epss,percentile
CVE-1999-0001,0.04753,0.92136
CVE-2021-44228,0.99999,1.00000
CVE-2023-4863,0.99979,0.99979
CVE-2024-0001,not-a-number,0.5
`

func TestParseKEV(t *testing.T) {
	got, version, err := ParseKEV(strings.NewReader(kevSample))
	if err != nil {
		t.Fatal(err)
	}
	if version != "2026.12.04" {
		t.Errorf("catalog version = %q", version)
	}
	if len(got) != 2 {
		t.Fatalf("an entry that is not a CVE id is dropped: %v", got)
	}
	if e := got["CVE-2021-44228"]; e.DueDate != "2021-12-24" || !e.Ransomware {
		t.Errorf("log4shell = %+v", e)
	}
	if e := got["CVE-2023-4863"]; e.Ransomware {
		t.Errorf("Unknown is not Known: %+v", e)
	}
}

func TestParseKEVRefusesWhatWouldEraseEveryFlag(t *testing.T) {
	for _, bad := range []string{``, `not json`, `{"catalogVersion":"x","vulnerabilities":[]}`} {
		if _, _, err := ParseKEV(strings.NewReader(bad)); err == nil {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestParseEPSSKeepsOnlyWhatIsWanted(t *testing.T) {
	wanted := map[string]bool{"CVE-2021-44228": true, "CVE-2024-0001": true, "CVE-2030-9999": true}
	got, date, err := ParseEPSS(strings.NewReader(epssSample), wanted)
	if err != nil {
		t.Fatal(err)
	}
	if date != "2026-12-05" {
		t.Errorf("score date = %q", date)
	}
	if len(got) != 1 {
		t.Fatalf("one wanted CVE is scored, one has a bad number, one is unknown: %v", got)
	}
	if s := got["CVE-2021-44228"]; s.Score != 0.99999 || s.Percentile != 1.0 {
		t.Errorf("score = %+v", s)
	}
}

func TestParseEPSSRefusesAFileThatIsNotEPSS(t *testing.T) {
	if _, _, err := ParseEPSS(strings.NewReader("<html>nope</html>\n"), nil); err == nil {
		t.Error("an unexpected header is an error, not an empty result")
	}
	if _, _, err := ParseEPSS(strings.NewReader(""), nil); err == nil {
		t.Error("an empty file is an error")
	}
}

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.Bytes()
}

func TestFetchEPSSReadsAGzippedFileAndFollowsASameHostRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/current.csv.gz", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/dated.csv.gz", http.StatusFound)
	})
	mux.HandleFunc("/dated.csv.gz", func(w http.ResponseWriter, r *http.Request) {
		w.Write(gz(t, epssSample))
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()

	c := Client{HTTP: srv.Client()}
	got, date, err := c.fetchEPSS(context.Background(), srv.URL+"/current.csv.gz", map[string]bool{"CVE-2023-4863": true})
	if err != nil {
		t.Fatal(err)
	}
	if date != "2026-12-05" || got["CVE-2023-4863"].Score != 0.99979 {
		t.Errorf("read through the redirect and the gzip: %v %q", got, date)
	}
}

func TestFetchKEVReadsTheCatalog(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(kevSample))
	}))
	defer srv.Close()
	got, version, err := (Client{HTTP: srv.Client()}).fetchKEV(context.Background(), srv.URL)
	if err != nil || version != "2026.12.04" || len(got) != 2 {
		t.Errorf("got %v %q %v", got, version, err)
	}
}

func TestFetchEPSSRefusesAFileThatIsNotGzip(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("cve,epss,percentile\n"))
	}))
	defer srv.Close()
	if _, _, err := (Client{HTTP: srv.Client()}).fetchEPSS(context.Background(), srv.URL, nil); err == nil {
		t.Error("plain text where gzip is expected is an error")
	}
}

func TestAClientNeverFollowsARedirectToAnotherHostOrToPlainHTTP(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("secret")) }))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer srv.Close()

	if _, err := (Client{HTTP: srv.Client()}).get(context.Background(), srv.URL); err == nil {
		t.Error("a redirect to another host must be refused")
	}
}

func TestANon200IsAnError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	if _, err := (Client{HTTP: srv.Client()}).get(context.Background(), srv.URL); err == nil {
		t.Error("an error page is never read as data")
	}
}

func TestIsCVE(t *testing.T) {
	for id, want := range map[string]bool{
		"CVE-2021-44228": true, "CVE-2026-139934": true, "CVE-2021-123": false,
		"GHSA-xxxx-yyyy-zzzz": false, "cve-2021-44228": false, "": false,
	} {
		if IsCVE(id) != want {
			t.Errorf("IsCVE(%q) = %v", id, !want)
		}
	}
}
