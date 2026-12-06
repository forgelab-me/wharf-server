package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// ThreatIntelSettings is the optional CISA KEV / FIRST EPSS enrichment of scan
// results. Off by default: it is the one thing in the vulnerability pages that
// makes the controller call out to the internet.
type ThreatIntelSettings struct {
	Enabled     bool
	RefreshedAt string // when the datasets were last downloaded, "" when never
	Message     string // the outcome of the last refresh, an error included
	KEVCatalog  string // version of the KEV catalog held
	EPSSDate    string // date the EPSS scores are for
}

func (s *Store) GetThreatIntelSettings() (ThreatIntelSettings, error) {
	var t ThreatIntelSettings
	var enabled int
	err := s.db.QueryRow(`SELECT enabled, refreshed_at, message, kev_catalog, epss_date FROM threat_intel_settings WHERE id = 1`).
		Scan(&enabled, &t.RefreshedAt, &t.Message, &t.KEVCatalog, &t.EPSSDate)
	if errors.Is(err, sql.ErrNoRows) {
		return ThreatIntelSettings{}, nil
	}
	if err != nil {
		return ThreatIntelSettings{}, fmt.Errorf("get threat intel settings: %w", err)
	}
	t.Enabled = enabled != 0
	return t, nil
}

// SetThreatIntelEnabled turns the enrichment on or off. Turning it off also
// forgets what was downloaded: stale flags are worse than none.
func (s *Store) SetThreatIntelEnabled(enabled bool) error {
	flag := 0
	if enabled {
		flag = 1
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("set threat intel: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO threat_intel_settings (id, enabled) VALUES (1, ?)
		ON CONFLICT (id) DO UPDATE SET enabled = excluded.enabled`, flag); err != nil {
		return fmt.Errorf("set threat intel: %w", err)
	}
	if !enabled {
		if _, err := tx.Exec(`DELETE FROM cve_intel`); err != nil {
			return fmt.Errorf("set threat intel: %w", err)
		}
		if _, err := tx.Exec(`UPDATE threat_intel_settings SET refreshed_at = '', message = '', kev_catalog = '', epss_date = '' WHERE id = 1`); err != nil {
			return fmt.Errorf("set threat intel: %w", err)
		}
	}
	return tx.Commit()
}

// SetThreatIntelMessage records the outcome of a refresh that did not replace
// the data (a failed download), leaving what is held as it was.
func (s *Store) SetThreatIntelMessage(msg string) error {
	_, err := s.db.Exec(`INSERT INTO threat_intel_settings (id, message) VALUES (1, ?)
		ON CONFLICT (id) DO UPDATE SET message = excluded.message`, msg)
	if err != nil {
		return fmt.Errorf("set threat intel message: %w", err)
	}
	return nil
}

// CVEIntel is what is known about one CVE.
type CVEIntel struct {
	CVE        string
	KEV        bool
	KEVDue     string
	Ransomware bool
	HasEPSS    bool
	EPSS       float64 // probability, 0..1
	Percentile float64
}

// ReplaceCVEIntel swaps in a freshly downloaded dataset in one transaction,
// so a reader never sees half of it, and records when and from which versions.
func (s *Store) ReplaceCVEIntel(rows []CVEIntel, kevCatalog, epssDate, message string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("replace cve intel: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM cve_intel`); err != nil {
		return fmt.Errorf("replace cve intel: %w", err)
	}
	stmt, err := tx.Prepare(`INSERT INTO cve_intel (cve, kev, kev_due, ransomware, has_epss, epss, percentile) VALUES (?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("replace cve intel: %w", err)
	}
	defer stmt.Close()
	b2i := func(b bool) int {
		if b {
			return 1
		}
		return 0
	}
	for _, r := range rows {
		if _, err := stmt.Exec(r.CVE, b2i(r.KEV), r.KEVDue, b2i(r.Ransomware), b2i(r.HasEPSS), r.EPSS, r.Percentile); err != nil {
			return fmt.Errorf("replace cve intel %q: %w", r.CVE, err)
		}
	}
	if _, err := tx.Exec(`INSERT INTO threat_intel_settings (id, refreshed_at, message, kev_catalog, epss_date)
		VALUES (1, datetime('now'), ?, ?, ?)
		ON CONFLICT (id) DO UPDATE SET refreshed_at = excluded.refreshed_at, message = excluded.message,
		  kev_catalog = excluded.kev_catalog, epss_date = excluded.epss_date`, message, kevCatalog, epssDate); err != nil {
		return fmt.Errorf("replace cve intel: %w", err)
	}
	return tx.Commit()
}

// GetCVEIntel returns what is held for the given ids; an id with no row is absent.
func (s *Store) GetCVEIntel(ids []string) (map[string]CVEIntel, error) {
	out := make(map[string]CVEIntel, len(ids))
	stmt, err := s.db.Prepare(`SELECT cve, kev, kev_due, ransomware, has_epss, epss, percentile FROM cve_intel WHERE cve = ?`)
	if err != nil {
		return nil, fmt.Errorf("get cve intel: %w", err)
	}
	defer stmt.Close()
	for _, id := range ids {
		var c CVEIntel
		var kev, rw, has int
		err := stmt.QueryRow(id).Scan(&c.CVE, &kev, &c.KEVDue, &rw, &has, &c.EPSS, &c.Percentile)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("get cve intel %q: %w", id, err)
		}
		c.KEV, c.Ransomware, c.HasEPSS = kev != 0, rw != 0, has != 0
		out[c.CVE] = c
	}
	return out, nil
}

// HeldCVEs lists the ids that have a row, whatever it says.
func (s *Store) HeldCVEs() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT cve FROM cve_intel`)
	if err != nil {
		return nil, fmt.Errorf("list held cves: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("list held cves: %w", err)
		}
		out[id] = true
	}
	return out, rows.Err()
}

// ScannedCVEs returns every vulnerability id found in the stored scan results:
// the ones worth holding EPSS scores for.
func (s *Store) ScannedCVEs() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT findings FROM image_scans WHERE status = 'ok'`)
	if err != nil {
		return nil, fmt.Errorf("list scanned cves: %w", err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			return nil, fmt.Errorf("list scanned cves: %w", err)
		}
		var findings []struct {
			ID string `json:"id"`
		}
		if json.Unmarshal([]byte(raw), &findings) != nil {
			continue
		}
		for _, f := range findings {
			out[f.ID] = true
		}
	}
	return out, rows.Err()
}
