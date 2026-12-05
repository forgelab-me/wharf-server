package secrets

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// What a certificate reference means, whatever the store behind it.
//
// A reference ref+<scheme>://<scope>/<common name>#/<field> designates the
// active certificate of that common name that expires last, and asks for one
// of its fields. The store (Infisical today) only has to tell where to look
// (ParsePath), list what it holds under a name (Find), hand over a
// certificate with its key and chain as PEM (Bundle) and, if it can,
// make a PKCS#12 file (PKCS12). The choice of the certificate, the PEM fields,
// the PKCS#12 password and the memoization are done here, once.
//
// This file is for reading. Asking for a certificate to be issued is another
// contract (certissuer.go), not a method of certSource: the store is never
// asked to issue anything.

const (
	certFieldPFX         = "pfx"
	certFieldPFXPassword = "pfx_password"
	certFieldCert        = "cert"
	certFieldChain       = "chain"
	certFieldFullchain   = "fullchain"
	certFieldKey         = "key"

	// A PKCS#12 export password is made to the strictest rules known (those of
	// Infisical): 14 to 100 characters with a letter, a digit and a special
	// character, no more than three identical ones in a row, no backslash or
	// line break. 32 characters, with one of each of - . _ among letters and
	// digits: all plain in a .env file, in JSON and on a command line. A store
	// with looser rules accepts it too.
	certPasswordLen      = 32
	certPasswordAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	certPasswordSpecials = "-._"
)

var certFields = []string{certFieldPFX, certFieldPFXPassword, certFieldCert, certFieldChain, certFieldFullchain, certFieldKey}

// certLocator says where a reference points: Scope is what the store looks
// in (it means nothing to the code here), CommonName the certificate's name,
// Where the scope in words for an error message.
type certLocator struct {
	Scope      string
	CommonName string
	Where      string
}

// certCandidate is one certificate a store holds.
type certCandidate struct {
	ID            string
	CommonName    string
	HasPrivateKey bool
	NotAfter      time.Time
}

// certBundle is a certificate with its chain and key, as PEM.
type certBundle struct {
	Certificate string
	Chain       string
	PrivateKey  string
}

// certExport is a PKCS#12 file (base64) and the password it was made with.
type certExport struct {
	PFXBase64 string
	Password  string
}

// certSource is a store certificates are read from.
type certSource interface {
	// Name is the store's own name, for messages ("Infisical").
	Name() string
	// ParsePath splits a reference's path into where to look and the
	// certificate's common name, and refuses a path that does not fit the store.
	ParsePath(path string) (certLocator, error)
	// Find lists the active certificates the store holds under that name. It
	// may return near matches: the caller keeps the exact ones.
	Find(ctx context.Context, eff *Effective, loc certLocator) ([]certCandidate, error)
	// Bundle reads a certificate with its chain and private key.
	Bundle(ctx context.Context, eff *Effective, cert certCandidate) (certBundle, error)
}

// pkcs12Source is implemented by a store that makes PKCS#12 files itself.
// Without it the pfx and pfx_password fields are refused, whatever else works.
type pkcs12Source interface {
	// PKCS12 returns the certificate and its key as a PKCS#12 file protected by
	// password, with the given alias.
	PKCS12(ctx context.Context, eff *Effective, cert certCandidate, alias, password string) ([]byte, error)
}

// certProvider serves certificate references from a certSource. The
// connection side (form, validation, check) is the connector it is built on.
type certProvider struct {
	Connector
	scheme string
	label  string
	src    certSource
	issuer *issuerClient
}

func newCertProvider(scheme, label string, connection Connector, src certSource) *certProvider {
	return &certProvider{Connector: connection, scheme: scheme, label: label, src: src, issuer: newIssuerClient()}
}

func (p *certProvider) Scheme() string { return p.scheme }
func (p *certProvider) Label() string  { return p.label }

// Fields adds the issuer's settings (certissuer.go) to the store's own.
func (p *certProvider) Fields() []Field {
	base := p.Connector.Fields()
	out := make([]Field, 0, len(base)+len(issuerFields))
	out = append(out, base...)
	return append(out, issuerFields...)
}

func (p *certProvider) ValidateConfig(config map[string]string) error {
	if err := p.Connector.ValidateConfig(config); err != nil {
		return err
	}
	return validateIssuerConfig(config)
}

// Check proves the store connection works, and the issuer's when there is one.
func (p *certProvider) Check(ctx context.Context, eff *Effective) error {
	for _, r := range p.CheckParts(ctx, eff) {
		if r.Err != nil {
			return r.Err
		}
	}
	return nil
}

// CheckParts tests the store, then the issuer when there is one, each on its
// own: the issuer is tried even when the store is not reachable.
func (p *certProvider) CheckParts(ctx context.Context, eff *Effective) []CheckResult {
	out := []CheckResult{{Part: p.label, Err: p.Connector.Check(ctx, eff)}}
	if strings.TrimSpace(eff.Config[issuerURLKey]) == "" {
		return out
	}
	issuer := CheckResult{Part: "Certificate issuer"}
	if eff.Credentials[issuerTokenKey] == "" {
		issuer.Err = errors.New("an issuer URL is set but this connection has no issuer token")
	} else {
		issuer.Err = p.issuer.probe(ctx, eff)
	}
	return append(out, issuer)
}

// Issuer is implemented by a provider that can ask for a certificate that does
// not exist yet to be issued (cf. certissuer.go).
type Issuer interface {
	// Issue asks the issuer of the stack's connection for the certificate ref
	// designates, once per job however many fields of it are read. It returns
	// IssueReady (the store should now list it) or IssuePending, or an error.
	Issue(ctx context.Context, job *Job, ref Ref) (IssueState, error)
}

// Issue implements Issuer.
func (p *certProvider) Issue(ctx context.Context, job *Job, ref Ref) (IssueState, error) {
	eff, err := job.Effective(p.scheme)
	if err != nil {
		return IssueState{}, err
	}
	if !issuerConfigured(eff) {
		return IssueState{}, errors.New("this connection has no certificate issuer")
	}
	loc, err := p.src.ParsePath(ref.Path)
	if err != nil {
		return IssueState{}, err
	}
	issued, err := job.Memo(p.certKey(eff, ref.Path)+"|issue", func() (any, error) {
		state, err := p.issuer.ensure(ctx, eff, loc.Scope, loc.CommonName)
		if err == nil && state.State == IssueReady {
			// the miss was remembered for this job: look again
			job.Forget(p.certKey(eff, ref.Path) + "|pick")
		}
		return state, err
	})
	if err != nil {
		return IssueState{}, err
	}
	return issued.(IssueState), nil
}

// ErrNoIssuer means a connection has no certificate issuer: nothing to ask.
var ErrNoIssuer = errors.New("this connection has no certificate issuer")

// CertEnsurer is implemented by a provider whose connection can ask an issuer
// to make sure a certificate exists and is not about to end: the scheduled
// check uses it to have certificates renewed, as the deploy uses Issuer to have
// missing ones made.
type CertEnsurer interface {
	// Ensure asks the issuer of the stack's connection about the certificate a
	// reference to path designates. It goes through the job's binding, so the
	// stack's own credentials and allowed paths apply exactly as when a deploy
	// reads the reference: a path the stack may not read is refused, and never
	// reaches the issuer. It returns ErrNoIssuer when the connection has none.
	Ensure(ctx context.Context, job *Job, path string) (IssueState, error)
}

// Ensure implements CertEnsurer.
func (p *certProvider) Ensure(ctx context.Context, job *Job, path string) (IssueState, error) {
	eff, err := job.Effective(p.scheme)
	if err != nil {
		return IssueState{}, err
	}
	if !issuerConfigured(eff) {
		return IssueState{}, ErrNoIssuer
	}
	if err := eff.CheckPath(path); err != nil {
		return IssueState{}, err
	}
	loc, err := p.src.ParsePath(path)
	if err != nil {
		return IssueState{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	return p.issuer.ensure(ctx, eff, loc.Scope, loc.CommonName)
}

// MissingCertError says the store holds no certificate of that name. CanIssue
// tells whether the connection has an issuer that could make it.
type MissingCertError struct {
	CommonName string
	Where      string
	CanIssue   bool
}

func (e *MissingCertError) Error() string {
	return fmt.Sprintf("no active certificate named %q in %s", e.CommonName, e.Where)
}

// Binary: the PKCS#12 file is the one value that is not text.
func (p *certProvider) Binary(ref Ref) bool { return ref.Field == certFieldPFX }

func (p *certProvider) Resolve(ctx context.Context, job *Job, ref Ref) (string, error) {
	eff, err := job.Effective(p.scheme)
	if err != nil {
		return "", err
	}
	loc, err := p.src.ParsePath(ref.Path)
	if err != nil {
		return "", err
	}
	if !validCertField(ref.Field) {
		return "", fmt.Errorf("unknown field %q: use one of %s", ref.Field, strings.Join(certFields, ", "))
	}
	pkcs12Field := ref.Field == certFieldPFX || ref.Field == certFieldPFXPassword
	if _, ok := p.src.(pkcs12Source); pkcs12Field && !ok {
		return "", fmt.Errorf("%s cannot make a PKCS#12 file: use #/cert and #/key", p.src.Name())
	}

	base := p.certKey(eff, ref.Path)
	cert, err := p.picked(ctx, job, eff, loc, ref.Path)
	if err != nil {
		return "", err
	}

	if pkcs12Field {
		// one export serves both fields: the file is only readable with the
		// password it was made with
		exported, err := job.Memo(base+"|pkcs12", func() (any, error) {
			return p.export(ctx, eff, cert, loc)
		})
		if err != nil {
			return "", err
		}
		if ref.Field == certFieldPFX {
			return exported.(certExport).PFXBase64, nil
		}
		return exported.(certExport).Password, nil
	}

	fetched, err := job.Memo(base+"|bundle", func() (any, error) {
		return p.src.Bundle(ctx, eff, cert)
	})
	if err != nil {
		return "", err
	}
	return p.bundleField(fetched.(certBundle), ref.Field, loc.CommonName)
}

// certKey is what a job remembers a reference by: the connection, so that two
// stacks that authenticate differently never share an answer, and the path.
func (p *certProvider) certKey(eff *Effective, path string) string {
	return p.scheme + "|" + eff.Identity + "|" + path
}

// picked is pick, once per job and reference: the fields of one certificate
// read in a deploy, and a Latest asked after them, all see the same one.
func (p *certProvider) picked(ctx context.Context, job *Job, eff *Effective, loc certLocator, path string) (certCandidate, error) {
	picked, err := job.Memo(p.certKey(eff, path)+"|pick", func() (any, error) {
		return p.pick(ctx, eff, loc)
	})
	if err != nil {
		return certCandidate{}, err
	}
	return picked.(certCandidate), nil
}

// CertInfo is what is known of a certificate without reading it: which one it
// is and when it expires, never its content or its key.
type CertInfo struct {
	ID       string
	NotAfter time.Time
}

// CertLookup is implemented by a provider whose references designate
// certificates, and can tell which one without reading it.
type CertLookup interface {
	// Latest returns the certificate a reference to path designates now. It
	// goes through the job's binding for the provider, so the stack's own
	// credentials and allowed paths apply exactly as when a deploy reads the
	// reference, and it is refused for a path the stack may not read. It uses
	// the store's search and nothing else: it never asks for a certificate's
	// bundle, a PKCS#12 export or a private key. Within one job it is the
	// certificate that Resolve picked for the same path.
	Latest(ctx context.Context, job *Job, path string) (CertInfo, error)
}

// Latest implements CertLookup.
func (p *certProvider) Latest(ctx context.Context, job *Job, path string) (CertInfo, error) {
	eff, err := job.Effective(p.scheme)
	if err != nil {
		return CertInfo{}, err
	}
	if err := eff.CheckPath(path); err != nil {
		return CertInfo{}, err
	}
	loc, err := p.src.ParsePath(path)
	if err != nil {
		return CertInfo{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, CallTimeout)
	defer cancel()
	cert, err := p.picked(ctx, job, eff, loc, path)
	if err != nil {
		return CertInfo{}, err
	}
	return CertInfo{ID: cert.ID, NotAfter: cert.NotAfter}, nil
}

func validCertField(field string) bool {
	for _, f := range certFields {
		if f == field {
			return true
		}
	}
	return false
}

// pick finds the certificate of exactly that common name that expires last.
// The store's own order is not relied on, and a near match is never taken.
func (p *certProvider) pick(ctx context.Context, eff *Effective, loc certLocator) (certCandidate, error) {
	found, err := p.src.Find(ctx, eff, loc)
	if err != nil {
		return certCandidate{}, err
	}
	var (
		best certCandidate
		ok   bool
	)
	for _, c := range found {
		if c.ID == "" || !strings.EqualFold(c.CommonName, loc.CommonName) {
			continue
		}
		if !ok || c.NotAfter.After(best.NotAfter) {
			best, ok = c, true
		}
	}
	if !ok {
		return certCandidate{}, &MissingCertError{CommonName: loc.CommonName, Where: loc.Where, CanIssue: issuerConfigured(eff)}
	}
	return best, nil
}

func (p *certProvider) bundleField(b certBundle, field, commonName string) (string, error) {
	var value string
	switch field {
	case certFieldCert:
		value = b.Certificate
	case certFieldChain:
		value = b.Chain
	case certFieldKey:
		value = b.PrivateKey
	case certFieldFullchain:
		// the certificate first, then its chain: what a TLS server presents
		value = strings.TrimSpace(b.Certificate)
		if chain := strings.TrimSpace(b.Chain); value != "" && chain != "" {
			value += "\n" + chain
		}
	}
	value = strings.TrimSpace(value)
	if value == "" {
		switch field {
		case certFieldChain:
			return "", fmt.Errorf("the certificate %q has no chain in %s: use #/cert, or import it again with its intermediate certificates", commonName, p.src.Name())
		case certFieldKey:
			return "", fmt.Errorf("the certificate %q has no private key in %s", commonName, p.src.Name())
		}
		return "", fmt.Errorf("%s returned no %s for %q", p.src.Name(), field, commonName)
	}
	return value + "\n", nil
}

// export has the store make a PKCS#12 file protected by a new password.
func (p *certProvider) export(ctx context.Context, eff *Effective, cert certCandidate, loc certLocator) (certExport, error) {
	if !cert.HasPrivateKey {
		return certExport{}, fmt.Errorf("the certificate %q has no private key in %s, so it cannot be exported as a PKCS#12 file: import it again with its key", loc.CommonName, p.src.Name())
	}
	maker, ok := p.src.(pkcs12Source)
	if !ok { // Resolve checks this first; kept so a direct caller gets an error, not a panic
		return certExport{}, fmt.Errorf("%s cannot make a PKCS#12 file", p.src.Name())
	}
	password, err := newCertPassword()
	if err != nil {
		return certExport{}, err
	}
	file, err := maker.PKCS12(ctx, eff, cert, loc.CommonName, password)
	if err != nil {
		return certExport{}, err
	}
	// a PKCS#12 file is a DER SEQUENCE: anything else is not the file
	if len(file) == 0 || file[0] != 0x30 {
		return certExport{}, errors.New(p.src.Name() + " answered something that is not a PKCS#12 file")
	}
	return certExport{PFXBase64: base64.StdEncoding.EncodeToString(file), Password: password}, nil
}

// newCertPassword makes a random export password that follows the rules above.
func newCertPassword() (string, error) {
	for {
		b := make([]byte, certPasswordLen)
		for i := range b {
			n, err := randomIndex(len(certPasswordAlphabet))
			if err != nil {
				return "", err
			}
			b[i] = certPasswordAlphabet[n]
		}
		// one of each special character, at places of their own
		taken := map[int]bool{}
		for i := 0; i < len(certPasswordSpecials); i++ {
			pos, err := randomIndex(len(b))
			if err != nil {
				return "", err
			}
			for taken[pos] {
				if pos, err = randomIndex(len(b)); err != nil {
					return "", err
				}
			}
			taken[pos] = true
			b[pos] = certPasswordSpecials[i]
		}
		if password := string(b); validCertPassword(password) {
			return password, nil
		}
	}
}

func randomIndex(n int) (int, error) {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return 0, fmt.Errorf("random number: %w", err)
	}
	return int(v.Int64()), nil
}

// validCertPassword applies the rules for a PKCS#12 export password.
func validCertPassword(s string) bool {
	if len(s) < 14 || len(s) > 100 || strings.ContainsAny(s, "\\\r\n\t") {
		return false
	}
	var letter, digit, special bool
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letter = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			special = true
		}
		if i > 0 && c == s[i-1] {
			run++
			if run > 2 { // a fourth identical character in a row
				return false
			}
		} else {
			run = 0
		}
	}
	return letter && digit && special
}
