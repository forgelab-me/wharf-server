package secrets

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	certTestApp  = "11111111-2222-3333-4444-555555555555"
	certTestName = "api.forgelab.me"
)

// a PKCS#12 file starts with a DER SEQUENCE; the rest is whatever
var certTestPFX = []byte{0x30, 0x82, 0x01, 0x00, 0xff, 0x00, 0x7f, 0x80, 0xfe}

type certRecord struct {
	ID            string `json:"id"`
	CommonName    string `json:"commonName"`
	Status        string `json:"status"`
	HasPrivateKey bool   `json:"hasPrivateKey"`
	NotAfter      string `json:"notAfter"`
}

// fakeCertManager answers just enough of Infisical's Certificate Manager API.
type fakeCertManager struct {
	srv   *httptest.Server
	certs []certRecord

	mu         sync.Mutex
	searches   atomic.Int32
	bundles    atomic.Int32
	exports    atomic.Int32
	lastQuery  map[string]any
	passwords  []string
	denySearch bool
	pfxBody    []byte // what the export answers instead of a PKCS#12 file
	bundleFor  map[string]certBundle
}

func newFakeCertManager(t *testing.T, certs ...certRecord) *fakeCertManager {
	t.Helper()
	f := &fakeCertManager{certs: certs, bundleFor: map[string]certBundle{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/auth/universal-auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"accessToken":"tok","expiresIn":3600}`))
	})
	mux.HandleFunc("POST /api/v1/cert-manager/certificates/search", func(w http.ResponseWriter, r *http.Request) {
		f.searches.Add(1)
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.denySearch {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(`{"statusCode":403,"message":"You are not allowed to read on certificates","error":"PermissionDenied"}`))
			return
		}
		f.mu.Lock()
		json.NewDecoder(r.Body).Decode(&f.lastQuery)
		f.mu.Unlock()
		json.NewEncoder(w).Encode(map[string]any{"certificates": f.certs})
	})
	mux.HandleFunc("GET /api/v1/cert-manager/certificates/{id}/bundle", func(w http.ResponseWriter, r *http.Request) {
		f.bundles.Add(1)
		b, ok := f.bundleFor[r.PathValue("id")]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"certificate not found"}`))
			return
		}
		// Infisical's names for the three fields, which certBundle does not carry
		json.NewEncoder(w).Encode(map[string]string{
			"certificate":      b.Certificate,
			"certificateChain": b.Chain,
			"privateKey":       b.PrivateKey,
		})
	})
	mux.HandleFunc("POST /api/v1/cert-manager/certificates/{id}/pkcs12", func(w http.ResponseWriter, r *http.Request) {
		f.exports.Add(1)
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		f.mu.Lock()
		f.passwords = append(f.passwords, body["password"])
		f.mu.Unlock()
		if !validCertPassword(body["password"]) {
			w.WriteHeader(http.StatusBadRequest)
			w.Write([]byte(`{"message":"password does not follow the rules"}`))
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		if f.pfxBody != nil {
			w.Write(f.pfxBody)
			return
		}
		w.Write(certTestPFX)
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeCertManager) job() *Job {
	eff := NewEffective(infisicalCertScheme, map[string]string{"site_url": f.srv.URL},
		map[string]string{"client_id": "id", "client_secret": "secret"}, []string{"*"}, "test connection")
	return &Job{StackID: "blog", Binding: func(string) (*Effective, error) { return eff, nil }}
}

func certRef(field string) Ref {
	return Ref{Scheme: infisicalCertScheme, Path: certTestApp + "/" + certTestName, Field: field}
}

func TestInfisicalCertPFXAndPasswordComeFromOneExport(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true, NotAfter: "2028-12-01T20:08:56.000Z"})
	p := InfisicalCertProvider()
	job := f.job()

	pfx, err := p.Resolve(context.Background(), job, certRef("pfx"))
	if err != nil {
		t.Fatal(err)
	}
	password, err := p.Resolve(context.Background(), job, certRef("pfx_password"))
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := base64.StdEncoding.DecodeString(pfx); err != nil || string(raw) != string(certTestPFX) {
		t.Fatalf("pfx = %q (%v), want the base64 of the file Infisical sent", pfx, err)
	}
	if f.exports.Load() != 1 || len(f.passwords) != 1 || f.passwords[0] != password {
		t.Fatalf("exports = %d, sent passwords = %v, returned password = %q: the file and its password must come from one export", f.exports.Load(), f.passwords, password)
	}
	if !validCertPassword(password) {
		t.Errorf("password %q does not follow Infisical's rules", password)
	}
	if f.searches.Load() != 1 {
		t.Errorf("searches = %d, want 1 for two fields of the same certificate", f.searches.Load())
	}
}

func TestInfisicalCertSearchesTheApplicationForTheExactName(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	f.bundleFor["c1"] = certBundle{Certificate: "CERT"}
	if _, err := InfisicalCertProvider().Resolve(context.Background(), f.job(), certRef("cert")); err != nil {
		t.Fatal(err)
	}
	q := f.lastQuery
	if apps, _ := q["applicationIds"].([]any); len(apps) != 1 || apps[0] != certTestApp {
		t.Errorf("applicationIds = %v, want only %s", q["applicationIds"], certTestApp)
	}
	if q["commonName"] != certTestName {
		t.Errorf("commonName = %v", q["commonName"])
	}
	if st, _ := q["status"].([]any); len(st) != 1 || st[0] != "active" {
		t.Errorf("status = %v, want only active certificates", q["status"])
	}
}

func TestInfisicalCertTakesTheExactNameThatExpiresLast(t *testing.T) {
	f := newFakeCertManager(t,
		certRecord{ID: "other", CommonName: "api.forgelab.me.evil", Status: "active", HasPrivateKey: true, NotAfter: "2035-01-01T00:00:00.000Z"},
		certRecord{ID: "older", CommonName: certTestName, Status: "active", HasPrivateKey: true, NotAfter: "2027-01-01T00:00:00.000Z"},
		certRecord{ID: "newer", CommonName: "API.forgelab.me", Status: "active", HasPrivateKey: true, NotAfter: "2028-01-01T00:00:00.000Z"},
	)
	f.bundleFor["newer"] = certBundle{Certificate: "NEWER"}
	f.bundleFor["older"] = certBundle{Certificate: "OLDER"}
	f.bundleFor["other"] = certBundle{Certificate: "OTHER"}
	got, err := InfisicalCertProvider().Resolve(context.Background(), f.job(), certRef("cert"))
	if err != nil || got != "NEWER\n" {
		t.Fatalf("got %q, %v; want the newest certificate of exactly that name", got, err)
	}
}

func TestInfisicalCertPEMFields(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	f.bundleFor["c1"] = certBundle{Certificate: "LEAF\n", Chain: "INTERMEDIATE", PrivateKey: "KEY"}
	p := InfisicalCertProvider()
	job := f.job()
	for field, want := range map[string]string{
		"cert":      "LEAF\n",
		"chain":     "INTERMEDIATE\n",
		"fullchain": "LEAF\nINTERMEDIATE\n",
		"key":       "KEY\n",
	} {
		if got, err := p.Resolve(context.Background(), job, certRef(field)); err != nil || got != want {
			t.Errorf("%s = %q, %v; want %q", field, got, err, want)
		}
	}
	if f.bundles.Load() != 1 {
		t.Errorf("bundle reads = %d, want 1 for four fields", f.bundles.Load())
	}
}

func TestInfisicalCertWithoutChain(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	f.bundleFor["c1"] = certBundle{Certificate: "LEAF", PrivateKey: "KEY"}
	p := InfisicalCertProvider()
	job := f.job()

	if got, err := p.Resolve(context.Background(), job, certRef("fullchain")); err != nil || got != "LEAF\n" {
		t.Errorf("fullchain of a certificate without chain = %q, %v; want the certificate alone", got, err)
	}
	if _, err := p.Resolve(context.Background(), job, certRef("chain")); err == nil || !strings.Contains(err.Error(), "no chain") {
		t.Errorf("chain error = %v, want it to say there is no chain", err)
	}
}

func TestInfisicalCertRefusesWhatCannotBeServed(t *testing.T) {
	noKey := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: false})
	denied := newFakeCertManager(t)
	denied.denySearch = true
	empty := newFakeCertManager(t)
	missing := newFakeCertManager(t, certRecord{ID: "gone", CommonName: certTestName, Status: "active", HasPrivateKey: true})

	for name, tc := range map[string]struct {
		f     *fakeCertManager
		path  string
		field string
		want  string
	}{
		"no private key stored":    {noKey, certTestApp + "/" + certTestName, "pfx", "no private key"},
		"permission denied":        {denied, certTestApp + "/" + certTestName, "cert", "not allowed to read on certificates"},
		"role hint on denial":      {denied, certTestApp + "/" + certTestName, "cert", "Operator"},
		"no such certificate":      {empty, certTestApp + "/" + certTestName, "cert", "no active certificate named"},
		"unknown to Infisical":     {missing, certTestApp + "/" + certTestName, "cert", "does not know"},
		"project style path":       {empty, "proj-1/prod", "cert", "<application id>/<common name>"},
		"application is not a uid": {empty, "blog/" + certTestName, "cert", "<application id>/<common name>"},
		"folder after the name":    {empty, certTestApp + "/" + certTestName + "/x", "cert", "<application id>/<common name>"},
		"unknown field":            {empty, certTestApp + "/" + certTestName, "serial", "unknown field"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := InfisicalCertProvider().Resolve(context.Background(), tc.f.job(), Ref{Scheme: infisicalCertScheme, Path: tc.path, Field: tc.field})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
	if noKey.exports.Load() != 0 {
		t.Error("an export was asked for a certificate that has no private key")
	}
}

func TestInfisicalCertRefusesAnExportThatIsNotAFile(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	f.pfxBody = []byte("<html>maintenance</html>")
	if _, err := InfisicalCertProvider().Resolve(context.Background(), f.job(), certRef("pfx")); err == nil || !strings.Contains(err.Error(), "not a PKCS#12") {
		t.Fatalf("error = %v, want it to refuse a body that is not a PKCS#12 file", err)
	}
}

func TestResolverMarksTheBinaryKeys(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	f.bundleFor["c1"] = certBundle{Certificate: "LEAF", PrivateKey: "KEY"}
	res, err := NewResolver(InfisicalCertProvider()).Resolve(context.Background(), f.job(), []Entry{
		{Key: "SENTINET_PFX", Ref: certRef("pfx")},
		{Key: "SENTINET_PFX_PASSWORD", Ref: certRef("pfx_password")},
		{Key: "TLS_CERT", Ref: certRef("cert")},
		{Key: "TLS_KEY", Ref: certRef("key")},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Binary) != 1 || res.Binary[0] != "SENTINET_PFX" {
		t.Errorf("Binary = %v, want only SENTINET_PFX", res.Binary)
	}
	if res.Env["TLS_CERT"] != "LEAF\n" || res.Env["SENTINET_PFX_PASSWORD"] == "" {
		t.Errorf("env = %v", res.Env)
	}
}

func TestResolverChecksTheApplicationAgainstTheAllowedPaths(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	eff := NewEffective(infisicalCertScheme, map[string]string{"site_url": f.srv.URL},
		map[string]string{"client_id": "id", "client_secret": "secret"}, []string{"99999999-0000-0000-0000-000000000000"}, "test connection")
	job := &Job{StackID: "blog", Binding: func(string) (*Effective, error) { return eff, nil }}
	_, err := NewResolver(InfisicalCertProvider()).Resolve(context.Background(), job, []Entry{{Key: "TLS_CERT", Ref: certRef("cert")}})
	if err == nil || !strings.Contains(err.Error(), "outside the prefixes") {
		t.Fatalf("error = %v, want the application to be refused for a stack that may not read it", err)
	}
	if f.searches.Load() != 0 {
		t.Error("Infisical was called for a path the stack may not read")
	}
}

func TestInfisicalCertIsAConnectorOfItsOwn(t *testing.T) {
	p := InfisicalCertProvider()
	if p.Scheme() != "infisicalcert" || !schemeRe.MatchString(p.Scheme()) {
		t.Fatalf("scheme %q must be usable in a reference", p.Scheme())
	}
	if _, err := ParseRef("ref+infisicalcert://" + certTestApp + "/" + certTestName + "#/pfx"); err != nil {
		t.Fatalf("the documented reference is refused: %v", err)
	}
	if p.Label() == InfisicalProvider().Label() {
		t.Error("the two Infisical connections must be told apart in the interface")
	}
}

func TestInfisicalCertLatestOnlySearches(t *testing.T) {
	f := newFakeCertManager(t,
		certRecord{ID: "older", CommonName: certTestName, Status: "active", HasPrivateKey: true, NotAfter: "2027-01-01T00:00:00.000Z"},
		certRecord{ID: "newer", CommonName: certTestName, Status: "active", HasPrivateKey: true, NotAfter: "2028-01-01T00:00:00.000Z"},
	)
	lookup, ok := InfisicalCertProvider().(CertLookup)
	if !ok {
		t.Fatal("the Infisical certificate provider must be a CertLookup")
	}
	info, err := lookup.Latest(context.Background(), f.job(), certTestApp+"/"+certTestName)
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "newer" || info.NotAfter.Year() != 2028 {
		t.Errorf("Latest = %+v", info)
	}
	if f.searches.Load() != 1 || f.bundles.Load() != 0 || f.exports.Load() != 0 {
		t.Errorf("searches = %d, bundles = %d, exports = %d: a lookup only searches, it never reads a private key", f.searches.Load(), f.bundles.Load(), f.exports.Load())
	}
}

func TestInfisicalCertLatestIsRefusedOutsideTheAllowedPaths(t *testing.T) {
	f := newFakeCertManager(t, certRecord{ID: "c1", CommonName: certTestName, Status: "active", HasPrivateKey: true})
	eff := NewEffective(infisicalCertScheme, map[string]string{"site_url": f.srv.URL},
		map[string]string{"client_id": "id", "client_secret": "secret"}, []string{"99999999-0000-0000-0000-000000000000"}, "test connection")
	job := &Job{StackID: "blog", Binding: func(string) (*Effective, error) { return eff, nil }}

	_, err := InfisicalCertProvider().(CertLookup).Latest(context.Background(), job, certTestApp+"/"+certTestName)
	if err == nil || !strings.Contains(err.Error(), "outside the prefixes") {
		t.Fatalf("error = %v, want the application refused for a stack that may not read it", err)
	}
	if f.searches.Load() != 0 {
		t.Error("Infisical was called for a path the stack may not read")
	}
}

func TestInfisicalCertLatestReportsADenial(t *testing.T) {
	f := newFakeCertManager(t)
	f.denySearch = true
	_, err := InfisicalCertProvider().(CertLookup).Latest(context.Background(), f.job(), certTestApp+"/"+certTestName)
	if err == nil || !strings.Contains(err.Error(), "not allowed to read on certificates") {
		t.Fatalf("error = %v, want Infisical's own refusal", err)
	}
}
