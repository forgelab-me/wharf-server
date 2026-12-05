// The scheduled check of certificate policies — the second half of certificate
// auto-update, cf. certpolicies.go for discovery. Kept in its own file, same
// convention as imagepoller.go for the registry.
package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

const (
	// certPollInterval is hourly, at a minute of its own so that it does not
	// start with the 5- and 15-minute checks: a certificate is renewed weeks
	// before it expires, so a finer clock would only add traffic.
	certPollInterval = "7 * * * *"

	// certExpiryWarning: a certificate that has not been replaced this long
	// before it ends is worth a message, since the issuer may have failed (cf.
	// the notification of checkCerts). A first value, not a setting.
	certExpiryWarning = 14 * 24 * time.Hour

	// certPendingMaxAge: what a deployment remembers of its certificates is
	// forgotten at its result; a deployment that never reports one (an agent
	// that died, a restart) is cleaned up after this.
	certPendingMaxAge = 48 * time.Hour
)

func registerCertPolling(a *app) error {
	_, err := a.cron.AddFunc(certPollInterval, func() { checkCerts(a, time.Now()) })
	return err
}

// certLookupKey is what one search answers for: the connection (not the stack,
// two stacks on the same connection share the answer), the application and the
// common name. Not the path alone: the same path read through another identity
// is another question, and the same certificate can be written in two paths
// that differ by case.
type certLookupKey struct {
	identity, application, commonName string
}

type certLookupResult struct {
	info secrets.CertInfo
	err  error
}

// checkCerts looks, once for each distinct (connection, application, common
// name) among the rows whose policy is not "pinned", for the certificate a
// reference designates now, and acts on each row whose policy governs a newer
// one: "propose" says so (the page, and a notification), "auto" deploys.
//
// It only ever uses the Certificate Manager's search (secrets.CertLookup): it
// never reads a certificate's bundle or a PKCS#12 export, so monitoring a
// renewal never reads a private key. And it goes through each stack's own
// binding, so the credentials and allowed paths of the stack apply exactly as
// when it deploys: a stack cannot make Wharf read what it may not read.
//
// It also tells (a notification) when what a watched row runs expires within
// certExpiryWarning and nothing newer exists, which is what a renewal that did
// not happen looks like from here. Pinned rows are not looked up, so they have
// nothing to say.
func checkCerts(a *app, now time.Time) {
	if n, err := a.store.PruneDeploymentCerts(now.Add(-certPendingMaxAge)); err != nil {
		log.Println("cert poll: prune:", err)
	} else if n > 0 {
		log.Println("cert poll: forgot the certificates of", n, "deployment(s) that never reported a result")
	}

	policies, err := a.store.ListCertPolicies()
	if err != nil {
		log.Println("cert poll: list policies failed:", err)
		return
	}
	var watched []store.CertPolicy
	for _, p := range policies {
		if p.Policy != "pinned" {
			watched = append(watched, p)
		}
	}
	ctx := context.Background()
	jobs := map[string]*secrets.Job{} // one per stack: its binding is looked up once
	if len(watched) == 0 {
		a.notifyState.certForget(nil)
		requestCertRenewals(ctx, a, policies, jobs) // pinned rows are renewed too
		return
	}
	lookup, ok := a.certLookup()
	if !ok {
		log.Println("cert poll: no certificate provider")
		return
	}

	found := map[certLookupKey]certLookupResult{}
	live := map[string]bool{}
	var updateStacks []string
	updates := map[string][]store.CertPolicy{}

	for _, p := range watched {
		row := certRowKey(p)
		live[row] = true

		job := jobs[p.StackID]
		if job == nil {
			job = &secrets.Job{StackID: p.StackID, Binding: a.stackBinding(p.StackID)}
			jobs[p.StackID] = job
		}
		info, err := lookupCert(ctx, lookup, job, p, found)
		if err != nil {
			log.Println("cert poll:", p.StackID, p.Name(), "check failed:", err)
			if err := a.store.SetCertCheckError(p.StackID, p.ApplicationID, p.CommonName, truncate(err.Error(), 400)); err != nil {
				log.Println("cert poll:", err)
			}
			continue
		}
		if err := a.store.SetCertAvailable(p.StackID, p.ApplicationID, p.CommonName, info.ID, info.NotAfter); err != nil {
			log.Println("cert poll:", err)
		}
		p.AvailableID, p.AvailableNotAfter, p.LastError = info.ID, info.NotAfter, ""

		if p.NewerAvailable() {
			a.notifyState.certExpiringClear(row)
			switch {
			case p.Policy == "propose":
				if a.notifyState.certAvailableFirst(row, p.AvailableID) {
					a.notifyCertAvailable(p)
				}
			case shouldApplyNow(p.Policy):
				if len(updates[p.StackID]) == 0 {
					updateStacks = append(updateStacks, p.StackID)
				}
				updates[p.StackID] = append(updates[p.StackID], p)
			}
			continue
		}
		a.notifyState.certAvailableClear(row)
		if certExpiringSoon(p, now) {
			if a.notifyState.certExpiringFirst(row, p.AppliedID) {
				a.notifyCertExpiring(p, now)
			}
		} else {
			a.notifyState.certExpiringClear(row)
		}
	}
	a.notifyState.certForget(live)

	// After the lookups, so that a failure kept on a row is not cleared by the
	// lookup of the same tick. A renewal that comes of this shows up next tick.
	requestCertRenewals(ctx, a, policies, jobs)

	if len(found) > 0 {
		log.Println("cert poll: checked", len(found), "unique certificate(s) for", len(watched), "tracked reference(s)")
	}
	for _, stackID := range updateStacks {
		enqueueCertUpdate(a, stackID, updates[stackID])
	}
}

// lookupCert answers a row from the search results of this tick, searching only
// if no row of another stack on the same connection did. The stack's own
// binding is consulted, and its allowed paths applied, before anything is
// shared: a stack that may not read a path does not get the answer another
// stack's search found for it.
func lookupCert(ctx context.Context, lookup secrets.CertLookup, job *secrets.Job, p store.CertPolicy, found map[certLookupKey]certLookupResult) (secrets.CertInfo, error) {
	eff, err := job.Effective(certScheme)
	if err != nil {
		return secrets.CertInfo{}, err
	}
	if err := eff.CheckPath(p.Path); err != nil {
		return secrets.CertInfo{}, err
	}
	key := certLookupKey{identity: eff.Identity, application: p.ApplicationID, commonName: p.CommonName}
	r, ok := found[key]
	if !ok {
		r.info, r.err = lookup.Latest(ctx, job, p.Path)
		found[key] = r
	}
	return r.info, r.err
}

// enqueueCertUpdate redeploys a stack whose "auto" policy saw a newer
// certificate, once for all the certificates of the stack that moved, and
// records it in the audit log: the names and certificate ids, never a value.
func enqueueCertUpdate(a *app, stackID string, rows []store.CertPolicy) {
	if dep, ok, err := a.store.LatestDeploymentForStack(stackID); err == nil && ok {
		if dep.Status == "queued" || dep.Status == "running" {
			return
		}
	}
	st, err := a.store.GetStack(stackID)
	if err != nil {
		log.Println("cert poll: load stack", stackID, "failed:", err)
		return
	}
	if st.Host == "" {
		return
	}
	log.Println("cert poll:", stackID, "newer certificate — enqueueing deploy")
	if _, err := a.store.EnqueueDeployment(st.ID, st.Host, "cert-update", "up"); err != nil {
		log.Println("cert poll: enqueue deploy for", stackID, "failed:", err)
		return
	}
	details := make([]string, len(rows))
	for i, p := range rows {
		details[i] = fmt.Sprintf("%s: %s → %s", p.Name(), p.AppliedID, p.AvailableID)
	}
	a.auditSystem("auto-update", "stack.cert_update_auto", st.Name, strings.Join(details, "; "))
}

func certRowKey(p store.CertPolicy) string {
	return p.StackID + "|" + p.ApplicationID + "|" + p.CommonName
}

func (a *app) certStackName(stackID string) string {
	if st, err := a.store.GetStack(stackID); err == nil {
		return st.Name
	}
	return stackID
}

// notifyCertAvailable: a "propose" row has a certificate to apply.
func (a *app) notifyCertAvailable(p store.CertPolicy) {
	a.notify(fmt.Sprintf("Wharf: stack %q has a new certificate available for %s (valid until %s) — apply it from the stack's page",
		a.certStackName(p.StackID), p.Name(), certDate(p.AvailableNotAfter)))
}

// notifyCertExpiring: what a watched row runs is about to end, or has, and the
// Certificate Manager holds nothing newer.
func (a *app) notifyCertExpiring(p store.CertPolicy, now time.Time) {
	a.notify(fmt.Sprintf("Wharf: the certificate %s of stack %q %s (%s) and no newer one is available — check that it is being renewed",
		p.Name(), a.certStackName(p.StackID), certExpiryPhrase(p.AppliedNotAfter, now), certDate(p.AppliedNotAfter)))
}

// The "have we already said this" memory of the two certificate events, kept
// like the others in notifyState (cf. notifications.go): level-triggered, reset
// when the condition clears, lost on a restart.

// certAvailableFirst reports whether certID has not been announced for the row
// yet, and remembers it. A newer certificate after it is announced again.
func (n *notifyState) certAvailableFirst(row, certID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.certAvailable[row] == certID {
		return false
	}
	n.certAvailable[row] = certID
	return true
}

func (n *notifyState) certAvailableClear(row string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.certAvailable, row)
}

// certExpiringFirst reports whether the expiry of the applied certificate has
// not been announced yet, and remembers it. A renewed certificate that later
// comes to expire without a successor is announced again.
func (n *notifyState) certExpiringFirst(row, appliedID string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.certExpiring[row] == appliedID {
		return false
	}
	n.certExpiring[row] = appliedID
	return true
}

func (n *notifyState) certExpiringClear(row string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.certExpiring, row)
}

// certForget drops what is remembered for rows that are not watched any more
// (pinned, removed): a later return starts from nothing, and the maps do not
// keep a stack that was deleted.
func (n *notifyState) certForget(live map[string]bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for row := range n.certAvailable {
		if !live[row] {
			delete(n.certAvailable, row)
		}
	}
	for row := range n.certExpiring {
		if !live[row] {
			delete(n.certExpiring, row)
		}
	}
}
