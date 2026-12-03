package secrets

import (
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// memCertSource is a certificate store of its own, to show that what a
// reference means does not depend on Infisical: it only has to answer
// ParsePath, Find and Bundle.
type memCertSource struct {
	certs   []certCandidate
	bundles map[string]certBundle
	findErr error

	finds   int
	reads   int
	scopes  []string
	pathErr error
}

func (m *memCertSource) Name() string { return "MemStore" }

func (m *memCertSource) ParsePath(path string) (certLocator, error) {
	if m.pathErr != nil {
		return certLocator{}, m.pathErr
	}
	scope, name, ok := strings.Cut(path, "/")
	if !ok || scope == "" || name == "" {
		return certLocator{}, errors.New("path must be <vault>/<name>")
	}
	return certLocator{Scope: scope, CommonName: name, Where: "vault " + scope}, nil
}

func (m *memCertSource) Find(_ context.Context, _ *Effective, loc certLocator) ([]certCandidate, error) {
	m.finds++
	m.scopes = append(m.scopes, loc.Scope)
	return m.certs, m.findErr
}

func (m *memCertSource) Bundle(_ context.Context, _ *Effective, cert certCandidate) (certBundle, error) {
	m.reads++
	b, ok := m.bundles[cert.ID]
	if !ok {
		return certBundle{}, errors.New("no such bundle")
	}
	return b, nil
}

// memPKCS12Source is a memCertSource that can also make PKCS#12 files.
type memPKCS12Source struct {
	*memCertSource
	file      []byte
	exports   int
	passwords []string
	aliases   []string
}

func (m *memPKCS12Source) PKCS12(_ context.Context, _ *Effective, _ certCandidate, alias, password string) ([]byte, error) {
	m.exports++
	m.passwords = append(m.passwords, password)
	m.aliases = append(m.aliases, alias)
	return m.file, nil
}

const memScheme = "memcert"

func memProvider(src certSource) *certProvider {
	// the connection side is borrowed: only the certificate logic is under test
	return newCertProvider(memScheme, "Mem store", InfisicalProvider(), src)
}

func memJob() *Job {
	eff := NewEffective(memScheme, map[string]string{"site_url": "https://unused.invalid"}, map[string]string{"token": "t"}, []string{"*"}, "test")
	return &Job{StackID: "blog", Binding: func(string) (*Effective, error) { return eff, nil }}
}

func memRef(field string) Ref {
	return Ref{Scheme: memScheme, Path: "main/api.forgelab.me", Field: field}
}

func newMemSource() *memCertSource {
	return &memCertSource{
		certs: []certCandidate{{ID: "c1", CommonName: "api.forgelab.me", HasPrivateKey: true, NotAfter: time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC)}},
		bundles: map[string]certBundle{
			"c1": {Certificate: "LEAF\n", Chain: "INTERMEDIATE", PrivateKey: "KEY"},
		},
	}
}

func TestCertProviderKeepsTheExactNameThatExpiresLast(t *testing.T) {
	day := func(y int) time.Time { return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC) }
	src := &memCertSource{
		certs: []certCandidate{
			{ID: "evil", CommonName: "api.forgelab.me.evil", NotAfter: day(2035)},
			{ID: "old", CommonName: "api.forgelab.me", NotAfter: day(2027)},
			{ID: "new", CommonName: "API.forgelab.me", NotAfter: day(2028)},
			{ID: "", CommonName: "api.forgelab.me", NotAfter: day(2040)},
			{ID: "undated", CommonName: "api.forgelab.me"},
		},
		bundles: map[string]certBundle{
			"evil": {Certificate: "EVIL"}, "old": {Certificate: "OLD"}, "new": {Certificate: "NEW"}, "undated": {Certificate: "UNDATED"},
		},
	}
	got, err := memProvider(src).Resolve(context.Background(), memJob(), memRef("cert"))
	if err != nil || got != "NEW\n" {
		t.Fatalf("got %q, %v; want the newest certificate of exactly that name", got, err)
	}
}

func TestCertProviderReadsTheStoreOncePerCertificate(t *testing.T) {
	src := newMemSource()
	p, job := memProvider(src), memJob()
	for field, want := range map[string]string{
		"cert":      "LEAF\n",
		"chain":     "INTERMEDIATE\n",
		"fullchain": "LEAF\nINTERMEDIATE\n",
		"key":       "KEY\n",
	} {
		if got, err := p.Resolve(context.Background(), job, memRef(field)); err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", field, got, err, want)
		}
	}
	if src.finds != 1 || src.reads != 1 {
		t.Errorf("finds = %d, bundle reads = %d; want one of each for four fields", src.finds, src.reads)
	}
	if len(src.scopes) != 1 || src.scopes[0] != "main" {
		t.Errorf("the store was asked for scopes %v, want [main]", src.scopes)
	}
}

func TestCertProviderMessagesNameTheStore(t *testing.T) {
	noChain := newMemSource()
	noChain.bundles["c1"] = certBundle{Certificate: "LEAF"}
	noKey := newMemSource()
	noKey.bundles["c1"] = certBundle{Certificate: "LEAF"}
	empty := &memCertSource{}

	for name, tc := range map[string]struct {
		src   certSource
		field string
		want  string
	}{
		"no chain":       {noChain, "chain", `has no chain in MemStore`},
		"no key":         {noKey, "key", `has no private key in MemStore`},
		"nothing found":  {empty, "cert", `no active certificate named "api.forgelab.me" in vault main`},
		"unknown field":  {empty, "serial", "unknown field"},
		"store refuses":  {&memCertSource{findErr: errors.New("store is down")}, "cert", "store is down"},
		"bad path":       {&memCertSource{pathErr: errors.New("nope")}, "cert", "nope"},
		"bundle missing": {&memCertSource{certs: newMemSource().certs}, "cert", "no such bundle"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := memProvider(tc.src).Resolve(context.Background(), memJob(), memRef(tc.field))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	if got, err := memProvider(noChain).Resolve(context.Background(), memJob(), memRef("fullchain")); err != nil || got != "LEAF\n" {
		t.Errorf("fullchain without a chain = %q, %v; want the certificate alone", got, err)
	}
}

func TestCertProviderWithoutPKCS12RefusesPFXBeforeAskingTheStore(t *testing.T) {
	src := newMemSource()
	p := memProvider(src)
	for _, field := range []string{"pfx", "pfx_password"} {
		_, err := p.Resolve(context.Background(), memJob(), memRef(field))
		if err == nil || !strings.Contains(err.Error(), "MemStore cannot make a PKCS#12 file") {
			t.Fatalf("%s: error = %v, want it to say the store cannot make a PKCS#12 file", field, err)
		}
	}
	if src.finds != 0 {
		t.Error("the store was asked for a certificate it could not export")
	}
	// the PEM fields of the same store still work
	if got, err := p.Resolve(context.Background(), memJob(), memRef("key")); err != nil || got != "KEY\n" {
		t.Errorf("key = %q, %v", got, err)
	}
}

func TestCertProviderPFXAndPasswordComeFromOneExport(t *testing.T) {
	file := []byte{0x30, 0x82, 0x01, 0x00, 0xff, 0x00}
	src := &memPKCS12Source{memCertSource: newMemSource(), file: file}
	p, job := memProvider(src), memJob()

	pfx, err := p.Resolve(context.Background(), job, memRef("pfx"))
	if err != nil {
		t.Fatal(err)
	}
	password, err := p.Resolve(context.Background(), job, memRef("pfx_password"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := base64.StdEncoding.DecodeString(pfx); err != nil || string(raw) != string(file) {
		t.Fatalf("pfx = %q (%v), want the base64 of the store's file", pfx, err)
	}
	if src.exports != 1 || src.passwords[0] != password {
		t.Fatalf("exports = %d, passwords = %v, returned = %q: the file and its password must come from one export", src.exports, src.passwords, password)
	}
	if !validCertPassword(password) {
		t.Errorf("password %q breaks the rules", password)
	}
	if src.aliases[0] != "api.forgelab.me" {
		t.Errorf("alias = %q, want the common name", src.aliases[0])
	}
}

func TestCertProviderRefusesWhatIsNotAPKCS12File(t *testing.T) {
	noKey := &memPKCS12Source{memCertSource: newMemSource(), file: []byte{0x30}}
	noKey.certs[0].HasPrivateKey = false
	html := &memPKCS12Source{memCertSource: newMemSource(), file: []byte("<html>maintenance</html>")}
	empty := &memPKCS12Source{memCertSource: newMemSource()}

	for name, tc := range map[string]struct {
		src  *memPKCS12Source
		want string
	}{
		"no private key": {noKey, "has no private key in MemStore"},
		"html page":      {html, "not a PKCS#12 file"},
		"empty answer":   {empty, "not a PKCS#12 file"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := memProvider(tc.src).Resolve(context.Background(), memJob(), memRef("pfx"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	if noKey.exports != 0 {
		t.Error("an export was asked for a certificate that has no private key")
	}
}

func TestCertProviderIsAConnectorWithItsOwnScheme(t *testing.T) {
	p := memProvider(newMemSource())
	var connector Connector = p // the connection side is the one it is built on
	if connector.Scheme() != memScheme || connector.Label() != "Mem store" {
		t.Errorf("scheme %q, label %q: the provider must not answer as the connector it is built on", connector.Scheme(), connector.Label())
	}
	if len(connector.Fields()) == 0 {
		t.Error("the connection form of the underlying connector is missing")
	}
	var binary BinaryProvider = p
	for field, want := range map[string]bool{"pfx": true, "pfx_password": false, "cert": false, "chain": false, "fullchain": false, "key": false} {
		if got := binary.Binary(memRef(field)); got != want {
			t.Errorf("Binary(%s) = %v, want %v", field, got, want)
		}
	}
}

func TestResolverTakesACertProviderFromAnyStore(t *testing.T) {
	src := &memPKCS12Source{memCertSource: newMemSource(), file: []byte{0x30, 0x01}}
	res, err := NewResolver(memProvider(src)).Resolve(context.Background(), memJob(), []Entry{
		{Key: "PFX", Ref: memRef("pfx")},
		{Key: "PFX_PASSWORD", Ref: memRef("pfx_password")},
		{Key: "KEY", Ref: memRef("key")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Binary) != 1 || res.Binary[0] != "PFX" {
		t.Errorf("Binary = %v, want only PFX", res.Binary)
	}
	if res.Env["KEY"] != "KEY\n" || res.Env["PFX_PASSWORD"] == "" {
		t.Errorf("env = %v", res.Env)
	}
}

func TestCertPasswordsFollowTheRules(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 500; i++ {
		pw, err := newCertPassword()
		if err != nil {
			t.Fatal(err)
		}
		if !validCertPassword(pw) {
			t.Fatalf("generated %q breaks the rules", pw)
		}
		if strings.Trim(pw, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._") != "" {
			t.Fatalf("generated %q holds a character that is not safe in a .env file", pw)
		}
		if seen[pw] {
			t.Fatalf("generated %q twice", pw)
		}
		seen[pw] = true
	}
}

func TestValidCertPassword(t *testing.T) {
	for pw, want := range map[string]bool{
		"Test-Export-2026.pfx_ok":          true, // the one accepted by a real Infisical
		"Abcdefghij1-klm":                  true,
		"Short1-a":                         false, // under 14
		"abcdefghijklmnop-.":               false, // no digit
		"ABCDEFGHIJKLMNOP1234":             false, // no special character
		"1234567890-._!@#$":                false, // no letter
		"Abcdefgh1-aaaaklm":                false, // four identical in a row
		"Abcdefgh1-aaaklm":                 true,  // three are allowed
		"Abcdefghij1-kl\\m":                false, // backslash
		"Abcdefghij1-kl\nm":                false, // line break
		"Abcdefghij1-kl\tm":                false, // tab
		strings.Repeat("aB1-", 25) + "xyz": false, // 103 characters
	} {
		if got := validCertPassword(pw); got != want {
			t.Errorf("validCertPassword(%q) = %v, want %v", pw, got, want)
		}
	}
}

func TestCertLookupReportsTheCertificateAResolvePicksWithoutReadingAnythingElse(t *testing.T) {
	day := func(y int) time.Time { return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC) }
	src := &memCertSource{certs: []certCandidate{
		{ID: "evil", CommonName: "api.forgelab.me.evil", NotAfter: day(2035)},
		{ID: "old", CommonName: "api.forgelab.me", NotAfter: day(2027)},
		{ID: "new", CommonName: "API.forgelab.me", NotAfter: day(2028)},
	}}
	p := memProvider(src)

	info, err := p.Latest(context.Background(), memJob(), "main/api.forgelab.me")
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "new" || !info.NotAfter.Equal(day(2028)) {
		t.Errorf("Latest = %+v, want the exact name that expires last (the same pick as a deploy)", info)
	}
	if src.reads != 0 {
		t.Errorf("Latest read %d certificate bundle(s): it must only look at the list", src.reads)
	}
	if _, ok := any(p).(CertLookup); !ok {
		t.Error("the certificate provider must be a CertLookup")
	}
}

func TestCertLookupSharesTheJobsPickWithResolve(t *testing.T) {
	day := func(y int) time.Time { return time.Date(y, 1, 1, 0, 0, 0, 0, time.UTC) }
	src := newMemSource()
	src.certs = []certCandidate{{ID: "c1", CommonName: "api.forgelab.me", HasPrivateKey: true, NotAfter: day(2028)}}
	p := memProvider(src)
	job := memJob()

	if _, err := p.Resolve(context.Background(), job, memRef("cert")); err != nil {
		t.Fatal(err)
	}
	// a renewal lands in the store after the deploy resolved: the job still reports what it used
	src.certs = append(src.certs, certCandidate{ID: "c2", CommonName: "api.forgelab.me", HasPrivateKey: true, NotAfter: day(2029)})
	info, err := p.Latest(context.Background(), job, "main/api.forgelab.me")
	if err != nil || info.ID != "c1" {
		t.Fatalf("Latest = %+v, %v; want the certificate this job's Resolve picked", info, err)
	}
	if src.finds != 1 {
		t.Errorf("searches = %d, want 1: one search per job and reference", src.finds)
	}
	// another job starts again from the store
	if info, _ := p.Latest(context.Background(), memJob(), "main/api.forgelab.me"); info.ID != "c2" {
		t.Errorf("a new job sees the renewal: %+v", info)
	}
}

func TestCertLookupKeepsTheStacksAllowedPaths(t *testing.T) {
	src := newMemSource()
	eff := NewEffective(memScheme, map[string]string{"site_url": "https://unused.invalid"}, map[string]string{"token": "t"}, []string{"main/other"}, "test")
	job := &Job{StackID: "blog", Binding: func(string) (*Effective, error) { return eff, nil }}

	_, err := memProvider(src).Latest(context.Background(), job, "main/api.forgelab.me")
	if err == nil || !strings.Contains(err.Error(), "outside the prefixes allowed for this stack") {
		t.Fatalf("error = %v, want the path refused like a deploy refuses it", err)
	}
	if src.finds != 0 {
		t.Errorf("the store was searched %d time(s) for a path the stack may not read", src.finds)
	}
}

func TestCertLookupNeedsTheStacksBinding(t *testing.T) {
	src := newMemSource()
	_, err := memProvider(src).Latest(context.Background(), &Job{StackID: "blog"}, "main/api.forgelab.me")
	if !IsNoBinding(err) {
		t.Fatalf("error = %v, want a missing binding", err)
	}
	if src.finds != 0 {
		t.Error("the store was searched without a connection")
	}
}

func TestCertLookupErrors(t *testing.T) {
	src := newMemSource()
	src.certs = nil
	if _, err := memProvider(src).Latest(context.Background(), memJob(), "main/api.forgelab.me"); err == nil || !strings.Contains(err.Error(), "no active certificate named") {
		t.Errorf("an empty store: %v", err)
	}
	src = newMemSource()
	src.findErr = errors.New("store down")
	if _, err := memProvider(src).Latest(context.Background(), memJob(), "main/api.forgelab.me"); err == nil || !strings.Contains(err.Error(), "store down") {
		t.Errorf("a failing store: %v", err)
	}
	src = newMemSource()
	if _, err := memProvider(src).Latest(context.Background(), memJob(), "no-name"); err == nil || !strings.Contains(err.Error(), "<vault>/<name>") {
		t.Errorf("a path the store cannot read: %v", err)
	}
}
