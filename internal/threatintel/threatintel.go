// Package threatintel reads two public datasets about known vulnerabilities:
// the CISA Known Exploited Vulnerabilities catalog (KEV: exploited in the
// wild, with a due date for US federal agencies) and the FIRST EPSS scores (the
// estimated probability a CVE is exploited in the next 30 days). Cf.
// ARCHITECTURE.md, "Mises à jour plus sûres".
//
// Both are optional and only ever read: the controller downloads them, nothing
// about the fleet is sent anywhere. Everything here works on io.Reader so the
// parsing is tested without the network.
package threatintel

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// KEVURL and EPSSURL were checked on 2026-12-05: the KEV catalog is one JSON
	// document; the EPSS file is one gzipped CSV (the URL redirects to the
	// dated file on the same host).
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

	// Bounds on what a download may be. Both files are a few MB today
	// (KEV 1.3 MB, EPSS 2.9 MB compressed); these only stop a misbehaving
	// server from filling memory.
	maxKEVBytes      = 32 << 20
	maxEPSSGzBytes   = 64 << 20
	maxEPSSPlainSize = 256 << 20
)

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// IsCVE reports whether id is a CVE identifier (the only kind either dataset covers).
func IsCVE(id string) bool { return cveRe.MatchString(id) }

// KEVEntry is what is kept about one catalog entry.
type KEVEntry struct {
	DueDate    string // YYYY-MM-DD, as published
	Ransomware bool   // known to be used in ransomware campaigns
}

// ParseKEV reads the catalog: its entries by CVE id and its version string.
func ParseKEV(r io.Reader) (map[string]KEVEntry, string, error) {
	var doc struct {
		CatalogVersion  string `json:"catalogVersion"`
		Vulnerabilities []struct {
			CVEID      string `json:"cveID"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(r, maxKEVBytes)).Decode(&doc); err != nil {
		return nil, "", fmt.Errorf("read the KEV catalog: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		// an empty catalog is never right, and trusting it would erase every flag
		return nil, "", errors.New("the KEV catalog has no entry")
	}
	out := make(map[string]KEVEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if !IsCVE(v.CVEID) {
			continue
		}
		out[v.CVEID] = KEVEntry{DueDate: v.DueDate, Ransomware: strings.EqualFold(v.Ransomware, "known")}
	}
	return out, doc.CatalogVersion, nil
}

// EPSSScore is one CVE's score and its percentile among all scored CVEs.
type EPSSScore struct{ Score, Percentile float64 }

// ParseEPSS reads the plain CSV, keeping only the CVEs in wanted (the file
// has some 300 000 rows and a fleet's images a few thousand). It returns the
// scores by CVE id and the date the scores are for.
func ParseEPSS(r io.Reader, wanted map[string]bool) (map[string]EPSSScore, string, error) {
	sc := bufio.NewScanner(io.LimitReader(r, maxEPSSPlainSize))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)

	out := map[string]EPSSScore{}
	var date string
	sawHeader := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "#"):
			// "#model_version:v2026.06.15,score_date:2026-12-05T12:00:22Z"
			for _, part := range strings.Split(strings.TrimPrefix(line, "#"), ",") {
				if k, v, ok := strings.Cut(part, ":"); ok && k == "score_date" {
					date = strings.SplitN(v, "T", 2)[0]
				}
			}
			continue
		case !sawHeader:
			if !strings.HasPrefix(line, "cve,epss,percentile") {
				return nil, "", fmt.Errorf("unexpected EPSS header %q", line)
			}
			sawHeader = true
			continue
		}
		cve, rest, ok := strings.Cut(line, ",")
		if !ok || !wanted[cve] {
			continue
		}
		epss, pct, ok := strings.Cut(rest, ",")
		if !ok {
			continue
		}
		s, err1 := strconv.ParseFloat(epss, 64)
		p, err2 := strconv.ParseFloat(pct, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		out[cve] = EPSSScore{Score: s, Percentile: p}
	}
	if err := sc.Err(); err != nil {
		return nil, "", fmt.Errorf("read the EPSS file: %w", err)
	}
	if !sawHeader {
		return nil, "", errors.New("the EPSS file is empty")
	}
	return out, date, nil
}

// Client downloads the two datasets. The zero value is usable.
type Client struct {
	HTTP *http.Client
}

func (c Client) get(ctx context.Context, url string) (*http.Response, error) {
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 3 * time.Minute}
	}
	// a redirect may go to another file of the same host, never elsewhere
	// and never to plain HTTP
	cli := *hc
	cli.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 4 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" || req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing a redirect to %s", req.URL.Redacted())
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	// a generic client name: nothing about the installation is sent
	req.Header.Set("User-Agent", "wharf-controller")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	return resp, nil
}

// FetchKEV downloads and reads the catalog.
func (c Client) FetchKEV(ctx context.Context) (map[string]KEVEntry, string, error) {
	return c.fetchKEV(ctx, KEVURL)
}

func (c Client) fetchKEV(ctx context.Context, url string) (map[string]KEVEntry, string, error) {
	resp, err := c.get(ctx, url)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	return ParseKEV(resp.Body)
}

// FetchEPSS downloads the scores of the wanted CVEs.
func (c Client) FetchEPSS(ctx context.Context, wanted map[string]bool) (map[string]EPSSScore, string, error) {
	return c.fetchEPSS(ctx, EPSSURL, wanted)
}

func (c Client) fetchEPSS(ctx context.Context, url string, wanted map[string]bool) (map[string]EPSSScore, string, error) {
	resp, err := c.get(ctx, url)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, maxEPSSGzBytes))
	if err != nil {
		return nil, "", fmt.Errorf("the EPSS file is not gzip: %w", err)
	}
	defer zr.Close()
	return ParseEPSS(zr, wanted)
}
