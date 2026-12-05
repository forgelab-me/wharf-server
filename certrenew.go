package main

import (
	"context"
	"errors"
	"log"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Asking for a renewal (cf. docs/specs/certificate-issuer.md).
//
// The scheduled check only ever reads which certificate is newest. When the
// certificate's connection has an issuer, it also asks that issuer, once per
// certificate and per tick, to make sure the certificate exists and is not about
// to end: the issuer renews it when it is (it knows its own threshold) and the
// renewed certificate then shows up in the next lookup, where the row's policy
// applies as it always did. It is the same ask as the one a deploy makes for a
// certificate that does not exist, and it goes through each stack's own
// binding: a path the stack may not read is never asked for.
//
// Every tracked row is asked for, "pinned" ones included: a pinned stack keeps
// running the certificate it has, but nothing else would renew the one it will
// be pinned to next.

// requestCertRenewals asks the issuer of each distinct (connection, application,
// common name) among the rows. A failure is logged, and kept on the rows that
// are checked (not pinned), where the operator reads it; a pinned row is never
// checked and keeps showing nothing.
func requestCertRenewals(ctx context.Context, a *app, policies []store.CertPolicy, jobs map[string]*secrets.Job) {
	ensurer, ok := a.certEnsurer()
	if !ok {
		return
	}
	type outcome struct {
		asked bool
		err   error
	}
	results := map[certLookupKey]*outcome{}
	for _, p := range policies {
		job := jobs[p.StackID]
		if job == nil {
			job = &secrets.Job{StackID: p.StackID, Binding: a.stackBinding(p.StackID)}
			jobs[p.StackID] = job
		}
		eff, err := job.Effective(certScheme)
		if err != nil {
			continue // no connection: the lookup of a watched row says so
		}
		key := certLookupKey{identity: eff.Identity, application: p.ApplicationID, commonName: p.CommonName}
		if _, done := results[key]; done {
			continue
		}
		state, err := ensurer.Ensure(ctx, job, p.Path)
		switch {
		case errors.Is(err, secrets.ErrNoIssuer):
			results[key] = &outcome{}
		case err != nil:
			log.Println("cert poll:", p.StackID, p.Name(), "renewal request failed:", err)
			results[key] = &outcome{asked: true, err: err}
		default:
			if state.State == secrets.IssuePending {
				log.Println("cert poll:", p.Name(), "is being renewed")
			}
			results[key] = &outcome{asked: true}
		}
	}

	for _, p := range policies {
		if p.Policy == "pinned" {
			continue
		}
		job := jobs[p.StackID]
		eff, err := job.Effective(certScheme)
		if err != nil {
			continue
		}
		r := results[certLookupKey{identity: eff.Identity, application: p.ApplicationID, commonName: p.CommonName}]
		if r == nil || r.err == nil {
			continue
		}
		if err := a.store.SetCertCheckError(p.StackID, p.ApplicationID, p.CommonName, "renewal request: "+truncate(r.err.Error(), 380)); err != nil {
			log.Println("cert poll:", err)
		}
	}
}

// certEnsurer returns the certificate provider's ability to ask an issuer, if
// the controller has one.
func (a *app) certEnsurer() (secrets.CertEnsurer, bool) {
	if a.resolver == nil {
		return nil, false
	}
	c, ok := a.resolver.Connector(certScheme)
	if !ok {
		return nil, false
	}
	ensurer, ok := c.(secrets.CertEnsurer)
	return ensurer, ok
}
