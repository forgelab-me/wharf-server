// Certificate policies: what a stack does when a certificate its
// secrets.refs.yaml reads from the Certificate Manager (ref+infisicalcert://)
// is renewed. The counterpart of imagepolicies.go: rows are found when a
// deployment resolves its references, never guessed ahead of one, and start
// "pinned"; certpoller.go is the scheduled check. Only ever ids and dates here,
// never a certificate, a key or a password.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// certScheme is the one provider whose references get a policy. Another
// certificate store would need its own scheme in the rows' key.
const certScheme = secrets.InfisicalCertScheme

// certLookup returns the lookup of the certificate provider, if the controller
// has one: the only part of it that monitoring may use.
func (a *app) certLookup() (secrets.CertLookup, bool) {
	if a.resolver == nil {
		return nil, false
	}
	c, ok := a.resolver.Connector(certScheme)
	if !ok {
		return nil, false
	}
	lookup, ok := c.(secrets.CertLookup)
	return lookup, ok
}

// recordResolvedCerts remembers, for the deployment that has just resolved its
// references, which certificate each ref+infisicalcert:// one designated: the
// one the provider picked for the deploy itself, not another search made
// afterwards, which could already see a newer one that this deploy did not
// use. The rows are only created, and the certificates only marked applied,
// when the deployment succeeds (cf. finishDeploymentCerts): a deployment that
// fails changes nothing about what the stack is running.
//
// It is bookkeeping and must never fail a deployment: an error is logged.
func (a *app) recordResolvedCerts(ctx context.Context, dep store.Deployment, job *secrets.Job, entries []secrets.Entry) {
	lookup, ok := a.certLookup()
	if !ok {
		return
	}
	var certs []store.DeploymentCert
	seen := map[[2]string]bool{}
	for _, e := range entries {
		if e.Ref.Scheme != certScheme {
			continue
		}
		ref, err := e.Ref.Expand(job.StackID, job.HostID)
		if err != nil {
			continue // the resolution of this very entry failed: nothing to record
		}
		application, name, ok := strings.Cut(ref.Path, "/")
		if !ok {
			continue
		}
		application, name = store.CertKey(application, name)
		if seen[[2]string{application, name}] {
			continue // another field of the same certificate
		}
		seen[[2]string{application, name}] = true
		// the job already holds the answer of the deploy's own search
		info, err := lookup.Latest(ctx, job, ref.Path)
		if err != nil {
			log.Println("cert policies:", dep.StackID, e.Key, "which certificate was used:", err)
			continue
		}
		certs = append(certs, store.DeploymentCert{ApplicationID: application, CommonName: name, Path: ref.Path, CertID: info.ID, NotAfter: info.NotAfter})
	}
	if err := a.store.RecordDeploymentCerts(dep.ID, dep.StackID, certs); err != nil {
		log.Println("cert policies:", dep.StackID, "remember the certificates of deployment", dep.ID+":", err)
	}
}

// finishDeploymentCerts runs when a deployment reports its result. A success
// gives every certificate reference it resolved a row (a new one starts
// pinned) and marks the certificate it used as applied; any other end forgets
// what it resolved. A teardown ("down") resolves nothing and applies nothing.
func (a *app) finishDeploymentCerts(dep store.Deployment, status string) {
	if status == "succeeded" && dep.Action != "down" {
		if _, err := a.store.ApplyDeploymentCerts(dep.ID, dep.StackID); err != nil {
			log.Println("cert policies:", dep.StackID, "apply the certificates of deployment", dep.ID+":", err)
		}
		return
	}
	if err := a.store.DeleteDeploymentCerts(dep.ID); err != nil {
		log.Println("cert policies:", dep.StackID, "forget the certificates of deployment", dep.ID+":", err)
	}
}

// certPolicyViewRow is what the Certificates panel of stack_view.html renders:
// the stored row with its dates and ids already in the words of the page, as
// imagePolicyViewRow does for digests.
type certPolicyViewRow struct {
	store.CertPolicy
	AppliedDate    string // 2006-01-02, "" when not known
	AppliedLeft    string // "expires in 9 days"
	AppliedShort   string
	AvailableDate  string
	AvailableShort string
	// UpdateAvailable: the last check found a certificate that replaces the applied one.
	UpdateAvailable bool
	// ExpiresSoon: a policy that is watched, nothing newer found, and the applied
	// certificate is about to expire (cf. certExpiryWarning).
	ExpiresSoon bool
}

func certDate(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02")
}

func shortCertID(id string) string {
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

// certExpiryPhrase says when a certificate expires, for the page and for a
// notification: "expires in 9 days", or "has expired".
func certExpiryPhrase(notAfter, now time.Time) string {
	d := notAfter.Sub(now)
	switch {
	case d <= 0:
		return "has expired"
	case d < 24*time.Hour:
		return "expires in less than a day"
	}
	return fmt.Sprintf("expires in %d days", int(d/(24*time.Hour)))
}

// certExpiringSoon is the condition of the expiry notification, for a row the
// last check could read: what runs ends within certExpiryWarning and nothing
// newer exists.
func certExpiringSoon(p store.CertPolicy, now time.Time) bool {
	return p.AppliedID != "" && !p.AppliedNotAfter.IsZero() && !p.NewerAvailable() &&
		p.AppliedNotAfter.Sub(now) < certExpiryWarning
}

func certPolicyViewRows(a *app, stackID string, now time.Time) ([]certPolicyViewRow, error) {
	policies, err := a.store.ListCertPoliciesForStack(stackID)
	if err != nil {
		return nil, err
	}
	rows := make([]certPolicyViewRow, 0, len(policies))
	for _, p := range policies {
		row := certPolicyViewRow{
			CertPolicy:     p,
			AppliedDate:    certDate(p.AppliedNotAfter),
			AppliedShort:   shortCertID(p.AppliedID),
			AvailableDate:  certDate(p.AvailableNotAfter),
			AvailableShort: shortCertID(p.AvailableID),
		}
		if !p.AppliedNotAfter.IsZero() {
			row.AppliedLeft = certExpiryPhrase(p.AppliedNotAfter, now)
		}
		row.UpdateAvailable = p.Policy != "pinned" && p.NewerAvailable()
		row.ExpiresSoon = p.Policy != "pinned" && p.CheckedAt != "" && p.LastError == "" && certExpiringSoon(p, now)
		rows = append(rows, row)
	}
	return rows, nil
}

// setCertPolicyHandler serves POST /stacks/{id}/certificates/policy — the
// pinned/auto/propose selector of the Certificates panel. The certificate is
// named in the form (application and common name), not in the path: a common
// name can be a wildcard.
func (a *app) setCertPolicyHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.store.GetStack(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	policy := r.FormValue("policy")
	if policy != "pinned" && policy != "auto" && policy != "propose" {
		http.Error(w, "invalid policy", http.StatusBadRequest)
		return
	}
	application, name := r.FormValue("application"), r.FormValue("common_name")
	// A setting the compose file declares (wharf.cert.policy) is not the page's
	// to change: the file is what gets reviewed.
	if rows, err := a.store.ListCertPoliciesForStack(id); err == nil {
		for _, p := range rows {
			if p.IsManaged("policy") {
				http.Error(w, "this setting is defined by the compose file ("+labelCertPolicy+"): change it there", http.StatusConflict)
				return
			}
		}
	}
	if err := a.store.SetCertPolicy(id, application, name, policy); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "stack.cert_policy_change", st.Name, name+" -> "+policy)
	redirectWithSaved(w, r, "/stacks/"+id)
}

// applyCertUpdateHandler serves POST /stacks/{id}/certificates/apply — the
// "Apply" button of a certificate update that was proposed. It deploys the
// stack, which reads every certificate again: the same thing for all of them,
// so one button for the panel. It works whatever the policy, like the image
// one.
func (a *app) applyCertUpdateHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.store.GetStack(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if st.Host == "" {
		http.Error(w, "this stack has no target host assigned", http.StatusBadRequest)
		return
	}
	if dep, ok, err := a.store.LatestDeploymentForStack(id); err == nil && ok {
		if dep.Status == "queued" || dep.Status == "running" {
			http.Redirect(w, r, "/stacks/"+id, http.StatusSeeOther)
			return
		}
	}
	var names []string
	if policies, err := a.store.ListCertPoliciesForStack(id); err == nil {
		for _, p := range policies {
			if p.NewerAvailable() {
				names = append(names, p.Name())
			}
		}
	}
	if _, err := a.store.EnqueueDeployment(st.ID, st.Host, "cert-update", "up"); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "stack.cert_update_apply", st.Name, strings.Join(names, ", "))
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Update queued")
}
