package secrets

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// CallTimeout bounds a single provider call.
const CallTimeout = 10 * time.Second

// Provider resolves references for one scheme.
type Provider interface {
	Scheme() string
	Resolve(ctx context.Context, job *Job, ref Ref) (string, error)
}

// BinaryProvider is implemented by a provider that can hand back binary
// content, such as a PKCS#12 file. A reference's value is a string, so such
// content is returned base64-encoded, and the resolver lists the key in
// Result.Binary: the agent then writes the decoded bytes into the secret file.
type BinaryProvider interface {
	// Binary reports whether the value of ref is base64-encoded binary content.
	Binary(ref Ref) bool
}

// Job is the per-deployment input shared by every provider.
type Job struct {
	StackID string
	// EncFile is the repository's secrets.enc.yaml ciphertext, empty when absent.
	EncFile []byte
	// DecryptEnc decrypts EncFile with the stack's own key.
	DecryptEnc func(stackID string, ciphertext []byte) (map[string]string, error)
	// Binding returns the stack's connection for a scheme, or a NoBindingError.
	Binding func(scheme string) (*Effective, error)
	// NoIssue, when set, makes a missing certificate a plain failure even on a
	// connection that has an issuer: for a caller that cannot wait (an agent
	// that does not understand a pending answer).
	NoIssue bool

	encValues map[string]string
	encErr    error
	encLoaded bool

	effective map[string]effectiveResult
	memo      map[string]memoResult
}

type effectiveResult struct {
	eff *Effective
	err error
}

type memoResult struct {
	v   any
	err error
}

// Effective returns the stack's connection for a scheme, looked up once.
func (j *Job) Effective(scheme string) (*Effective, error) {
	if r, ok := j.effective[scheme]; ok {
		return r.eff, r.err
	}
	var r effectiveResult
	if j.Binding == nil {
		r.err = &NoBindingError{Scheme: scheme}
	} else {
		r.eff, r.err = j.Binding(scheme)
	}
	if j.effective == nil {
		j.effective = map[string]effectiveResult{}
	}
	j.effective[scheme] = r
	return r.eff, r.err
}

// Forget drops what Memo remembered under a key, so that the next Memo runs fn
// again: for an answer that is known to have changed.
func (j *Job) Forget(key string) { delete(j.memo, key) }

// Memo runs fn once per key for the lifetime of the job.
func (j *Job) Memo(key string, fn func() (any, error)) (any, error) {
	if r, ok := j.memo[key]; ok {
		return r.v, r.err
	}
	v, err := fn()
	if j.memo == nil {
		j.memo = map[string]memoResult{}
	}
	j.memo[key] = memoResult{v, err}
	return v, err
}

// encFileValues decrypts EncFile once per job.
func (j *Job) encFileValues() (map[string]string, error) {
	if !j.encLoaded {
		j.encLoaded = true
		switch {
		case len(j.EncFile) == 0:
			j.encErr = fmt.Errorf("%s was not found next to the compose file", EncFileName)
		case j.DecryptEnc == nil:
			j.encErr = fmt.Errorf("%s cannot be decrypted here", EncFileName)
		default:
			j.encValues, j.encErr = j.DecryptEnc(j.StackID, j.EncFile)
		}
	}
	return j.encValues, j.encErr
}

// Result is the environment to deploy with, plus non-fatal notices.
type Result struct {
	Env   map[string]string
	Notes []string
	// Sources lists, per connection-based scheme used, where its credentials came from.
	Sources []string
	// Binary lists, sorted, the keys of Env whose value is base64-encoded binary
	// content (cf. BinaryProvider).
	Binary []string
}

// Failure is one reference that could not be resolved.
type Failure struct {
	Key string
	Ref Ref
	Err error
}

// ResolveError lists every failed reference.
type ResolveError struct {
	Failures []Failure
}

func (e *ResolveError) Error() string {
	lines := make([]string, len(e.Failures))
	for i, f := range e.Failures {
		lines[i] = fmt.Sprintf("%s (%s://): %v", f.Key, f.Ref.Scheme, f.Err)
	}
	return fmt.Sprintf("%d reference(s) could not be resolved:\n  %s", len(e.Failures), strings.Join(lines, "\n  "))
}

// Resolver routes each reference to the provider for its scheme.
type Resolver struct {
	providers map[string]Provider
}

func NewResolver(providers ...Provider) *Resolver {
	r := &Resolver{providers: map[string]Provider{}}
	for _, p := range providers {
		r.providers[p.Scheme()] = p
	}
	return r
}

// Connector returns the connection-based provider for a scheme.
func (r *Resolver) Connector(scheme string) (Connector, bool) {
	c, ok := r.providers[scheme].(Connector)
	return c, ok
}

// Connectors lists every connection-based provider, ordered by scheme.
func (r *Resolver) Connectors() []Connector {
	var out []Connector
	for _, p := range r.providers {
		if c, ok := p.(Connector); ok {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Scheme() < out[j].Scheme() })
	return out
}

// PendingItem is one certificate that is being issued: the keys that read it,
// its path, what to tell, and when to ask again.
type PendingItem struct {
	Keys    []string
	Path    string
	Message string
	Retry   time.Duration
}

// PendingError says every reference that failed is waiting for a certificate
// to be issued: nothing else is wrong, resolve again later. Like a pod that
// waits for its Secret, the deployment waits and nothing starts meanwhile.
type PendingError struct {
	Items []PendingItem
}

func (e *PendingError) Error() string {
	lines := make([]string, len(e.Items))
	for i, it := range e.Items {
		lines[i] = fmt.Sprintf("%s (%s)", it.Message, strings.Join(it.Keys, ", "))
	}
	return "waiting for certificate(s): " + strings.Join(lines, "; ")
}

// RetryAfter is when to resolve again: the soonest any item asks for.
func (e *PendingError) RetryAfter() time.Duration {
	var soonest time.Duration
	for _, it := range e.Items {
		if it.Retry > 0 && (soonest == 0 || it.Retry < soonest) {
			soonest = it.Retry
		}
	}
	return soonest
}

// Resolve resolves every entry. Any failure fails the whole job (no
// fallback to another source), and all failures are reported together.
//
// A reference to a certificate that does not exist, on a connection that has an
// issuer, is only set aside at first. Once every other reference has resolved,
// and only then, the issuer is asked for the missing ones: a deployment that
// is going to fail anyway does not make anyone issue a certificate. If they
// are all ready the job goes on; if some are still being issued, the answer is
// a *PendingError.
func (r *Resolver) Resolve(ctx context.Context, job *Job, entries []Entry) (Result, error) {
	res := Result{Env: make(map[string]string, len(entries))}
	var failures, missing []Failure

	for _, e := range entries {
		// {stack} first: the checks and the errors below see the real path
		ref, err := e.Ref.ExpandStack(job.StackID)
		if err != nil {
			failures = append(failures, Failure{e.Key, e.Ref, err})
			continue
		}
		p, ok := r.providers[ref.Scheme]
		if !ok {
			failures = append(failures, Failure{e.Key, ref, fmt.Errorf("no provider for %q is available", ref.Scheme)})
			continue
		}
		if _, needsConnection := p.(Connector); needsConnection {
			eff, err := job.Effective(ref.Scheme)
			if err != nil {
				failures = append(failures, Failure{e.Key, ref, err})
				continue
			}
			if err := eff.CheckPath(ref.Path); err != nil {
				failures = append(failures, Failure{e.Key, ref, err})
				continue
			}
		}
		v, err := callProvider(ctx, job, p, ref)
		if err != nil {
			if _, canAsk := p.(Issuer); canAsk && !job.NoIssue && IsIssuable(err) {
				missing = append(missing, Failure{e.Key, ref, err})
				continue
			}
			failures = append(failures, Failure{e.Key, ref, err})
			continue
		}
		res.set(e.Key, p, ref, v)
	}

	var pending []PendingItem
	if len(missing) > 0 {
		if len(failures) > 0 {
			// the deployment fails anyway: say what is missing, ask for nothing
			failures = append(failures, missing...)
		} else {
			var more []Failure
			pending, more = r.issueMissing(ctx, job, missing, &res)
			failures = append(failures, more...)
		}
	}
	if len(failures) > 0 {
		return Result{}, &ResolveError{Failures: failures}
	}
	if len(pending) > 0 {
		return Result{}, &PendingError{Items: pending}
	}

	sort.Strings(res.Binary)
	res.Notes = unreferencedEncKeys(job, entries)
	res.Sources = usedSources(job, entries)
	return res, nil
}

// callProvider is one provider call, bounded by CallTimeout.
func callProvider(ctx context.Context, job *Job, p Provider, ref Ref) (string, error) {
	callCtx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return p.Resolve(callCtx, job, ref)
}

// set records a resolved value, and whether it is binary content.
func (res *Result) set(key string, p Provider, ref Ref, value string) {
	res.Env[key] = value
	if bp, ok := p.(BinaryProvider); ok && bp.Binary(ref) {
		res.Binary = append(res.Binary, key)
	}
}

// IsIssuable reports whether err is a missing certificate that the connection
// has an issuer for.
func IsIssuable(err error) bool {
	var miss *MissingCertError
	return errors.As(err, &miss) && miss.CanIssue
}

// issueMissing asks the issuer for each missing certificate (once per
// certificate, however many fields read it) and resolves again those it says
// are ready. It returns what is still being issued, and what failed.
func (r *Resolver) issueMissing(ctx context.Context, job *Job, missing []Failure, res *Result) (pending []PendingItem, failures []Failure) {
	byCert := map[string]int{} // scheme + path -> index in pending
	wait := func(f Failure, message string, retry time.Duration) {
		id := f.Ref.Scheme + "|" + f.Ref.Path
		if i, ok := byCert[id]; ok {
			pending[i].Keys = append(pending[i].Keys, f.Key)
			return
		}
		byCert[id] = len(pending)
		pending = append(pending, PendingItem{Keys: []string{f.Key}, Path: f.Ref.Path, Message: message, Retry: retry})
	}
	for _, f := range missing {
		p := r.providers[f.Ref.Scheme]
		name := certName(f)
		callCtx, cancel := context.WithTimeout(ctx, CallTimeout)
		state, err := p.(Issuer).Issue(callCtx, job, f.Ref)
		cancel()
		if err != nil {
			failures = append(failures, Failure{f.Key, f.Ref, err})
			continue
		}
		if state.State == IssueReady {
			v, err := callProvider(ctx, job, p, f.Ref)
			if err == nil {
				res.set(f.Key, p, f.Ref, v)
				continue
			}
			if !IsIssuable(err) {
				failures = append(failures, Failure{f.Key, f.Ref, err})
				continue
			}
			// issued, but the store does not list it yet
			wait(f, name+": issued, waiting for the store to list it", defaultIssuerRetry/2)
			continue
		}
		wait(f, name+": being issued", state.RetryAfter)
	}
	return pending, failures
}

// certName is the common name a missing-certificate failure is about.
func certName(f Failure) string {
	var miss *MissingCertError
	if errors.As(f.Err, &miss) {
		return miss.CommonName
	}
	return f.Ref.Path
}

// usedSources names, once per scheme, the connection each reference went through.
func usedSources(job *Job, entries []Entry) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		if seen[e.Ref.Scheme] {
			continue
		}
		seen[e.Ref.Scheme] = true
		if eff, err := job.Effective(e.Ref.Scheme); err == nil && eff != nil {
			out = append(out, e.Ref.Scheme+": "+eff.Source)
		}
	}
	sort.Strings(out)
	return out
}

// unreferencedEncKeys names the keys of secrets.enc.yaml that no
// ref+sops:// entry picks up. A file that cannot be decrypted is only an
// error when a reference actually needs it.
func unreferencedEncKeys(job *Job, entries []Entry) []string {
	if len(job.EncFile) == 0 {
		return nil
	}
	values, err := job.encFileValues()
	if err != nil {
		return nil
	}
	used := map[string]bool{}
	for _, e := range entries {
		if e.Ref.Scheme == sopsScheme {
			used[e.Ref.Field] = true
		}
	}
	var missing []string
	for k := range values {
		if !used[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return []string{fmt.Sprintf("%s keys not referenced (ignored): %s", EncFileName, strings.Join(missing, ", "))}
}
