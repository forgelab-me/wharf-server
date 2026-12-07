package store

import (
	"database/sql"
	"fmt"
	"strings"
	"time"
)

// Certificate policies: the certificate counterpart of the image policies. One
// row per ref+infisicalcert:// reference of a Git stack's secrets.refs.yaml,
// found when a deployment resolved it (cf. certpolicies.go in the server
// package) and never guessed ahead of one. The row says which certificate the
// last successful deployment used (Applied*), which one the last check found in
// the Certificate Manager (Available*), and what to do when that is a newer one
// (Policy). No key, no certificate and no password is kept here, only ids and
// dates.

// CertPolicy tracks one certificate reference of one stack.
type CertPolicy struct {
	StackID string
	// ApplicationID and CommonName are the row's key, in lowercase: the
	// provider matches a common name without regard to case, so two references
	// that differ only by it are one row.
	ApplicationID string
	CommonName    string
	// Path is the reference's path as it is looked up (<application id>/<common
	// name>, {stack} replaced), as first written. The application and name above
	// only identify the row.
	Path   string
	Policy string // "pinned" | "auto" | "propose"
	// Applied* is the certificate the last successful deployment used.
	AppliedID       string
	AppliedNotAfter time.Time
	// Available* is the newest certificate the last check found, whether or not
	// it is newer than the applied one.
	AvailableID       string
	AvailableNotAfter time.Time
	CheckedAt         string // when the last check ran, "" if it never did
	LastError         string // why the last check failed, "" if it did not

	// Managed names the settings the compose file owns ("policy" when a service
	// carries wharf.cert.policy), comma-separated like an image policy's. The
	// page shows such a setting locked, and refuses to change it.
	Managed string
	// LabelsNote says why a wharf.cert.* label was not used, "" when all were.
	LabelsNote string
}

// IsManaged reports whether the compose file owns this setting ("policy").
func (p CertPolicy) IsManaged(key string) bool {
	for _, k := range strings.Split(p.Managed, ",") {
		if k == key {
			return true
		}
	}
	return false
}

// NewerAvailable reports whether the last check found a certificate that
// replaces the applied one: another certificate, which expires later. An
// applied certificate that is not known is never replaced: what the stack runs
// cannot be compared with anything.
func (p CertPolicy) NewerAvailable() bool {
	return p.AppliedID != "" && p.AvailableID != "" &&
		p.AvailableID != p.AppliedID &&
		p.AvailableNotAfter.After(p.AppliedNotAfter)
}

// Name is the common name as written in the reference, for display.
func (p CertPolicy) Name() string {
	if i := strings.LastIndex(p.Path, "/"); i >= 0 && i < len(p.Path)-1 {
		return p.Path[i+1:]
	}
	return p.CommonName
}

// DeploymentCert is a certificate one deployment resolved: the one the provider
// picked for a reference, remembered until the deployment ends.
type DeploymentCert struct {
	ApplicationID string
	CommonName    string
	Path          string
	CertID        string
	NotAfter      time.Time
}

// CertKey is the lowercase form of an application id and a common name that
// the rows of cert_policies and deployment_certs are keyed by.
func CertKey(applicationID, commonName string) (string, string) {
	return strings.ToLower(strings.TrimSpace(applicationID)), strings.ToLower(strings.TrimSpace(commonName))
}

func formatCertTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func parseCertTime(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// execer is what both a database and a transaction can run a statement on.
type execer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

const certPolicyColumns = `stack_id, application_id, common_name, path, policy, applied_id, applied_not_after, available_id, available_not_after, checked_at, last_error, managed, labels_note`

func scanCertPolicy(row rowScanner) (CertPolicy, error) {
	var p CertPolicy
	var appliedAt, availableAt string
	var checked sql.NullString
	if err := row.Scan(&p.StackID, &p.ApplicationID, &p.CommonName, &p.Path, &p.Policy, &p.AppliedID, &appliedAt, &p.AvailableID, &availableAt, &checked, &p.LastError, &p.Managed, &p.LabelsNote); err != nil {
		return CertPolicy{}, err
	}
	p.AppliedNotAfter = parseCertTime(appliedAt)
	p.AvailableNotAfter = parseCertTime(availableAt)
	p.CheckedAt = checked.String
	return p, nil
}

// UpsertCertPolicy records a certificate reference discovered in a stack. A
// new (stack, application, common name) starts "pinned": it is never looked up
// until an operator opts in, so there is no surprise traffic to the Certificate
// Manager. An existing row keeps its policy. If the reference itself changed,
// what was known about the old one (the applied certificate, the one found by
// the last check, its date and error) no longer describes it and is reset.
func (s *Store) UpsertCertPolicy(stackID, applicationID, commonName, path string) error {
	return upsertCertPolicy(s.db, stackID, applicationID, commonName, path)
}

func upsertCertPolicy(q execer, stackID, applicationID, commonName, path string) error {
	app, cn := CertKey(applicationID, commonName)
	_, err := q.Exec(
		`INSERT INTO cert_policies (stack_id, application_id, common_name, path, updated_at) VALUES (?, ?, ?, ?, datetime('now'))
		 ON CONFLICT (stack_id, application_id, common_name) DO UPDATE SET
		   path = excluded.path,
		   applied_id = CASE WHEN cert_policies.path = excluded.path THEN cert_policies.applied_id ELSE '' END,
		   applied_not_after = CASE WHEN cert_policies.path = excluded.path THEN cert_policies.applied_not_after ELSE '' END,
		   available_id = CASE WHEN cert_policies.path = excluded.path THEN cert_policies.available_id ELSE '' END,
		   available_not_after = CASE WHEN cert_policies.path = excluded.path THEN cert_policies.available_not_after ELSE '' END,
		   checked_at = CASE WHEN cert_policies.path = excluded.path THEN cert_policies.checked_at ELSE NULL END,
		   last_error = CASE WHEN cert_policies.path = excluded.path THEN cert_policies.last_error ELSE '' END,
		   updated_at = datetime('now')`,
		stackID, app, cn, path,
	)
	if err != nil {
		return fmt.Errorf("upsert certificate policy %q/%q: %w", stackID, cn, err)
	}
	return nil
}

// SetAppliedCert records the certificate a successful deployment used.
func (s *Store) SetAppliedCert(stackID, applicationID, commonName, certID string, notAfter time.Time) error {
	return setAppliedCert(s.db, stackID, applicationID, commonName, certID, notAfter)
}

func setAppliedCert(q execer, stackID, applicationID, commonName, certID string, notAfter time.Time) error {
	app, cn := CertKey(applicationID, commonName)
	_, err := q.Exec(
		`UPDATE cert_policies SET applied_id = ?, applied_not_after = ?, updated_at = datetime('now') WHERE stack_id = ? AND application_id = ? AND common_name = ?`,
		certID, formatCertTime(notAfter), stackID, app, cn,
	)
	if err != nil {
		return fmt.Errorf("set applied certificate %q/%q: %w", stackID, cn, err)
	}
	return nil
}

// SetCertPolicy changes what happens when a newer certificate exists. Going
// back to "pinned" forgets what the last check found: a pinned row is never
// checked, and an old answer would show as if it were current.
func (s *Store) SetCertPolicy(stackID, applicationID, commonName, policy string) error {
	app, cn := CertKey(applicationID, commonName)
	query := `UPDATE cert_policies SET policy = ?, updated_at = datetime('now') WHERE stack_id = ? AND application_id = ? AND common_name = ?`
	if policy == "pinned" {
		query = `UPDATE cert_policies SET policy = ?, available_id = '', available_not_after = '', checked_at = NULL, last_error = '', updated_at = datetime('now')
		         WHERE stack_id = ? AND application_id = ? AND common_name = ?`
	}
	res, err := s.db.Exec(query, policy, stackID, app, cn)
	if err != nil {
		return fmt.Errorf("set certificate policy %q/%q: %w", stackID, cn, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("set certificate policy %q/%q: %w", stackID, cn, err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ApplyCertLabel applies what the compose file says about certificates, to every
// certificate the stack reads: a policy (wharf.cert.policy) takes the place of the
// one on the page and locks it, an empty one gives the setting back to the page
// with the value it last had. note is why a label was not used, "" if none.
// Moving to "pinned" forgets what the checks found, as choosing it on the page does.
func (s *Store) ApplyCertLabel(stackID, policy, note string) error {
	managed := ""
	if policy != "" {
		managed = "policy"
	}
	_, err := s.db.Exec(
		`UPDATE cert_policies SET
		   policy = COALESCE(NULLIF(?1, ''), policy),
		   available_id        = CASE WHEN ?1 = 'pinned' THEN '' ELSE available_id END,
		   available_not_after = CASE WHEN ?1 = 'pinned' THEN '' ELSE available_not_after END,
		   checked_at          = CASE WHEN ?1 = 'pinned' THEN NULL ELSE checked_at END,
		   last_error          = CASE WHEN ?1 = 'pinned' THEN '' ELSE last_error END,
		   managed = ?2, labels_note = ?3, updated_at = datetime('now')
		 WHERE stack_id = ?4`,
		policy, managed, note, stackID,
	)
	if err != nil {
		return fmt.Errorf("apply certificate label %q: %w", stackID, err)
	}
	return nil
}

// SetCertAvailable records a successful check: the newest certificate found,
// and clears the error of a previous failed one.
func (s *Store) SetCertAvailable(stackID, applicationID, commonName, certID string, notAfter time.Time) error {
	app, cn := CertKey(applicationID, commonName)
	_, err := s.db.Exec(
		`UPDATE cert_policies SET available_id = ?, available_not_after = ?, checked_at = datetime('now'), last_error = ''
		 WHERE stack_id = ? AND application_id = ? AND common_name = ?`,
		certID, formatCertTime(notAfter), stackID, app, cn,
	)
	if err != nil {
		return fmt.Errorf("set available certificate %q/%q: %w", stackID, cn, err)
	}
	return nil
}

// SetCertCheckError records a failed check without touching what the last
// good one found: a Certificate Manager that is down for an hour should not
// make a known renewal vanish. The error is kept for the operator to read.
func (s *Store) SetCertCheckError(stackID, applicationID, commonName, message string) error {
	app, cn := CertKey(applicationID, commonName)
	_, err := s.db.Exec(
		`UPDATE cert_policies SET checked_at = datetime('now'), last_error = ? WHERE stack_id = ? AND application_id = ? AND common_name = ?`,
		message, stackID, app, cn,
	)
	if err != nil {
		return fmt.Errorf("set certificate check error %q/%q: %w", stackID, cn, err)
	}
	return nil
}

// ListCertPolicies returns every tracked certificate of every stack, for the
// scheduled check.
func (s *Store) ListCertPolicies() ([]CertPolicy, error) {
	return s.listCertPolicies(`SELECT `+certPolicyColumns+` FROM cert_policies ORDER BY stack_id, application_id, common_name`, nil)
}

func (s *Store) ListCertPoliciesForStack(stackID string) ([]CertPolicy, error) {
	return s.listCertPolicies(`SELECT `+certPolicyColumns+` FROM cert_policies WHERE stack_id = ? ORDER BY application_id, common_name`, []any{stackID})
}

func (s *Store) listCertPolicies(query string, args []any) ([]CertPolicy, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("list certificate policies: %w", err)
	}
	defer rows.Close()
	var out []CertPolicy
	for rows.Next() {
		p, err := scanCertPolicy(rows)
		if err != nil {
			return nil, fmt.Errorf("scan certificate policy: %w", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// RecordDeploymentCerts remembers the certificates a deployment resolved, so
// that they can be applied if the deployment succeeds (ApplyDeploymentCerts)
// and are forgotten if it does not. A second call for the same deployment
// replaces the first: an agent may resolve again. Several references to the
// same application and name count once.
func (s *Store) RecordDeploymentCerts(deploymentID, stackID string, certs []DeploymentCert) error {
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("record deployment certificates: %w", err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM deployment_certs WHERE deployment_id = ?`, deploymentID); err != nil {
		return fmt.Errorf("record deployment certificates: %w", err)
	}
	for _, c := range certs {
		app, cn := CertKey(c.ApplicationID, c.CommonName)
		if _, err := tx.Exec(
			`INSERT OR IGNORE INTO deployment_certs (deployment_id, stack_id, application_id, common_name, path, cert_id, not_after) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			deploymentID, stackID, app, cn, c.Path, c.CertID, formatCertTime(c.NotAfter),
		); err != nil {
			return fmt.Errorf("record deployment certificates: %w", err)
		}
	}
	return tx.Commit()
}

// ListDeploymentCerts returns what a deployment resolved, by name.
func (s *Store) ListDeploymentCerts(deploymentID string) ([]DeploymentCert, error) {
	return listDeploymentCerts(s.db.Query, deploymentID)
}

func listDeploymentCerts(query func(string, ...any) (*sql.Rows, error), deploymentID string) ([]DeploymentCert, error) {
	rows, err := query(`SELECT application_id, common_name, path, cert_id, not_after FROM deployment_certs WHERE deployment_id = ? ORDER BY application_id, common_name`, deploymentID)
	if err != nil {
		return nil, fmt.Errorf("list deployment certificates: %w", err)
	}
	defer rows.Close()
	var out []DeploymentCert
	for rows.Next() {
		var c DeploymentCert
		var notAfter string
		if err := rows.Scan(&c.ApplicationID, &c.CommonName, &c.Path, &c.CertID, &notAfter); err != nil {
			return nil, fmt.Errorf("scan deployment certificate: %w", err)
		}
		c.NotAfter = parseCertTime(notAfter)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ApplyDeploymentCerts is what a successful deployment does to the policies,
// in one transaction: every certificate it resolved gets a row (a new one
// starts pinned) and is recorded as applied, and a row of the stack for a
// reference the deployment no longer has is removed, the way
// PruneImagePolicies drops a service that left the compose file. What the
// deployment remembered is then forgotten. It returns how many references the
// deployment had.
//
// A stack whose deployment resolved no certificate loses all its rows: the
// references are gone from its secrets.refs.yaml.
func (s *Store) ApplyDeploymentCerts(deploymentID, stackID string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, fmt.Errorf("apply deployment certificates: %w", err)
	}
	defer tx.Rollback()

	certs, err := listDeploymentCerts(tx.Query, deploymentID)
	if err != nil {
		return 0, err
	}
	keep := make(map[[2]string]bool, len(certs))
	for _, c := range certs {
		if err := upsertCertPolicy(tx, stackID, c.ApplicationID, c.CommonName, c.Path); err != nil {
			return 0, err
		}
		if err := setAppliedCert(tx, stackID, c.ApplicationID, c.CommonName, c.CertID, c.NotAfter); err != nil {
			return 0, err
		}
		app, cn := CertKey(c.ApplicationID, c.CommonName)
		keep[[2]string{app, cn}] = true
	}

	rows, err := tx.Query(`SELECT application_id, common_name FROM cert_policies WHERE stack_id = ?`, stackID)
	if err != nil {
		return 0, fmt.Errorf("apply deployment certificates: %w", err)
	}
	var stale [][2]string
	for rows.Next() {
		var key [2]string
		if err := rows.Scan(&key[0], &key[1]); err != nil {
			rows.Close()
			return 0, fmt.Errorf("apply deployment certificates: %w", err)
		}
		if !keep[key] {
			stale = append(stale, key)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("apply deployment certificates: %w", err)
	}
	for _, key := range stale {
		if _, err := tx.Exec(`DELETE FROM cert_policies WHERE stack_id = ? AND application_id = ? AND common_name = ?`, stackID, key[0], key[1]); err != nil {
			return 0, fmt.Errorf("apply deployment certificates: %w", err)
		}
	}

	if _, err := tx.Exec(`DELETE FROM deployment_certs WHERE deployment_id = ?`, deploymentID); err != nil {
		return 0, fmt.Errorf("apply deployment certificates: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("apply deployment certificates: %w", err)
	}
	return len(certs), nil
}

// DeleteDeploymentCerts forgets what a deployment resolved: it did not succeed.
func (s *Store) DeleteDeploymentCerts(deploymentID string) error {
	if _, err := s.db.Exec(`DELETE FROM deployment_certs WHERE deployment_id = ?`, deploymentID); err != nil {
		return fmt.Errorf("delete deployment certificates: %w", err)
	}
	return nil
}

// PruneDeploymentCerts forgets what deployments older than cutoff resolved:
// one that never reported a result (an agent that died, a controller that
// restarted) would otherwise leave its rows for good.
func (s *Store) PruneDeploymentCerts(cutoff time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM deployment_certs WHERE created_at < ?`, cutoff.UTC().Format("2006-01-02 15:04:05"))
	if err != nil {
		return 0, fmt.Errorf("prune deployment certificates: %w", err)
	}
	return res.RowsAffected()
}
