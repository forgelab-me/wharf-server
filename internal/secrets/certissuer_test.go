package secrets

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const issuerTestToken = "issuer-token-0123456789abcdef"

// storeWithIssuance is a memCertSource whose certificates can appear while a
// test runs, as when an issuer imports one into the store.
type storeWithIssuance struct {
	*memCertSource
	mu sync.Mutex
}

func (s *storeWithIssuance) Find(ctx context.Context, eff *Effective, loc certLocator) ([]certCandidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memCertSource.Find(ctx, eff, loc)
}

func (s *storeWithIssuance) appear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.memCertSource.certs = newMemSource().certs
}

func (s *storeWithIssuance) finds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.memCertSource.finds
}

func emptyStore() *storeWithIssuance {
	src := newMemSource()
	src.certs = nil
	return &storeWithIssuance{memCertSource: src}
}

// fakeIssuer is a certificate issuer that answers what a test scripts.
type fakeIssuer struct {
	mu       sync.Mutex
	status   int
	body     string
	header   http.Header
	asks     []map[string]string
	auths    []string
	onAsk    func()
	probes   int
	health   int
	probeTok int // status to a request with no name
}

func (f *fakeIssuer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		code := f.health
		if code == 0 {
			code = http.StatusOK
		}
		w.WriteHeader(code)
		_, _ = io.WriteString(w, `{"status":"ok"}`)
	})
	mux.HandleFunc("POST /v1/certificates/ensure", func(w http.ResponseWriter, r *http.Request) {
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.mu.Lock()
		defer f.mu.Unlock()
		if len(req) == 0 { // the connection check: a request with no name
			f.probes++
			code := f.probeTok
			if code == 0 {
				code = http.StatusForbidden
			}
			w.WriteHeader(code)
			return
		}
		f.asks = append(f.asks, req)
		f.auths = append(f.auths, r.Header.Get("Authorization"))
		if f.onAsk != nil {
			f.onAsk()
		}
		for k, v := range f.header {
			w.Header()[k] = v
		}
		w.WriteHeader(f.status)
		_, _ = io.WriteString(w, f.body)
	})
	return mux
}

func (f *fakeIssuer) asked() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.asks)
}

func issuerEff(url string) *Effective {
	return NewEffective(memScheme,
		map[string]string{"site_url": "https://unused.invalid", issuerURLKey: url},
		map[string]string{"token": "t", issuerTokenKey: issuerTestToken},
		[]string{"*"}, "test")
}

func issuerJob(eff *Effective) *Job {
	return &Job{StackID: "blog", Binding: func(string) (*Effective, error) { return eff, nil }}
}

func certEntries(fields ...string) []Entry {
	entries := make([]Entry, len(fields))
	for i, f := range fields {
		entries[i] = Entry{Key: strings.ToUpper(f), Ref: memRef(f)}
	}
	return entries
}

func startIssuer(t *testing.T, f *fakeIssuer) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(f.handler())
	t.Cleanup(srv.Close)
	return srv
}

func TestMissingCertificateIsIssuedThenResolved(t *testing.T) {
	store := emptyStore()
	issuer := &fakeIssuer{status: 200, body: `{"state":"ready"}`, onAsk: store.appear}
	srv := startIssuer(t, issuer)

	res, err := NewResolver(memProvider(store)).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert", "key", "fullchain"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Env["CERT"] != "LEAF\n" || res.Env["KEY"] != "KEY\n" {
		t.Fatalf("env = %v", res.Env)
	}
	if issuer.asked() != 1 {
		t.Fatalf("the issuer was asked %d times for one certificate read through three fields", issuer.asked())
	}
	ask := issuer.asks[0]
	if ask["application_id"] != "main" || ask["common_name"] != "api.forgelab.me" {
		t.Fatalf("asked for %v", ask)
	}
	if issuer.auths[0] != "Bearer "+issuerTestToken {
		t.Fatalf("Authorization = %q", issuer.auths[0])
	}
}

func TestExistingCertificateNeverAsksTheIssuer(t *testing.T) {
	issuer := &fakeIssuer{status: 200, body: `{"state":"ready"}`}
	srv := startIssuer(t, issuer)
	store := &storeWithIssuance{memCertSource: newMemSource()}

	if _, err := NewResolver(memProvider(store)).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert")); err != nil {
		t.Fatal(err)
	}
	if issuer.asked() != 0 {
		t.Fatal("a certificate that exists must be read, not asked for")
	}
}

func TestPendingCertificateMakesTheDeploymentWait(t *testing.T) {
	store := emptyStore()
	issuer := &fakeIssuer{status: 202, body: `{"state":"pending","retry_after":7}`}
	srv := startIssuer(t, issuer)

	_, err := NewResolver(memProvider(store)).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert", "key"))
	pending, ok := err.(*PendingError)
	if !ok {
		t.Fatalf("err = %T %v, want *PendingError", err, err)
	}
	if len(pending.Items) != 1 {
		t.Fatalf("items = %+v, want one item for one certificate", pending.Items)
	}
	it := pending.Items[0]
	if strings.Join(it.Keys, ",") != "CERT,KEY" || !strings.Contains(it.Message, "api.forgelab.me") || it.Retry != 7*time.Second {
		t.Fatalf("item = %+v", it)
	}
	if pending.RetryAfter() != 7*time.Second {
		t.Fatalf("RetryAfter = %v", pending.RetryAfter())
	}
	if issuer.asked() != 1 {
		t.Fatalf("asked %d times", issuer.asked())
	}
}

func TestPendingRetryComesFromTheHeaderOrADefaultAndIsBounded(t *testing.T) {
	for name, c := range map[string]struct {
		header http.Header
		body   string
		want   time.Duration
	}{
		"header":  {http.Header{"Retry-After": {"9"}}, `{"state":"pending"}`, 9 * time.Second},
		"default": {nil, `{"state":"pending"}`, defaultIssuerRetry},
		"huge":    {nil, `{"state":"pending","retry_after":86400}`, maxIssuerRetry},
	} {
		issuer := &fakeIssuer{status: 202, body: c.body, header: c.header}
		srv := startIssuer(t, issuer)
		_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert"))
		pending, ok := err.(*PendingError)
		if !ok || pending.RetryAfter() != c.want {
			t.Errorf("%s: %v, want a wait of %v", name, err, c.want)
		}
	}
}

func TestNothingIsAskedWhileAnotherReferenceFails(t *testing.T) {
	issuer := &fakeIssuer{status: 200, body: `{"state":"ready"}`}
	srv := startIssuer(t, issuer)
	entries := append(certEntries("cert"), Entry{Key: "OTHER", Ref: Ref{Scheme: "nowhere", Path: "x", Field: "y"}})

	_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), entries)
	rerr, ok := err.(*ResolveError)
	if !ok {
		t.Fatalf("err = %T %v, want *ResolveError", err, err)
	}
	if issuer.asked() != 0 {
		t.Fatal("a deployment that fails anyway must not make anyone issue a certificate")
	}
	text := rerr.Error()
	if !strings.Contains(text, "no provider") || !strings.Contains(text, `no active certificate named "api.forgelab.me"`) {
		t.Fatalf("both problems should be reported:\n%s", text)
	}
}

func TestPathRulesApplyBeforeAnythingIsAsked(t *testing.T) {
	issuer := &fakeIssuer{status: 200, body: `{"state":"ready"}`}
	srv := startIssuer(t, issuer)
	eff := issuerEff(srv.URL)
	eff.Prefixes = []string{"other"} // the stack may not read "main/…"

	_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(eff), certEntries("cert"))
	if err == nil || !strings.Contains(err.Error(), "outside the prefixes allowed") {
		t.Fatalf("err = %v", err)
	}
	if issuer.asked() != 0 {
		t.Fatal("a path the stack may not read must never reach the issuer")
	}
}

func TestIssuerRefusalsAreFailures(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		want   string
	}{
		"refused":  {403, `{"state":"refused","reason":"\"x\" is outside the domains"}`, "refused to issue"},
		"failed":   {422, `{"state":"failed","reason":"AD CS said no"}`, "AD CS said no"},
		"token":    {401, `{"state":"unauthorized"}`, "did not accept the issuer token"},
		"500":      {500, `oops`, "answered 500"},
		"redirect": {302, ``, "answered 302"},
		"strange":  {200, `{"state":"banana"}`, "not one this Wharf understands"},
	} {
		issuer := &fakeIssuer{status: c.status, body: c.body}
		srv := startIssuer(t, issuer)
		_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert"))
		if _, ok := err.(*ResolveError); !ok || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want a failure containing %q", name, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), issuerTestToken) {
			t.Errorf("%s: the token is in the error: %v", name, err)
		}
	}
}

func TestIssuerOutOfReachIsAFailure(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens any more
	_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(issuerEff(url)), certEntries("cert"))
	if err == nil || !strings.Contains(err.Error(), "cannot reach the certificate issuer") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadyButNotListedYetWaits(t *testing.T) {
	issuer := &fakeIssuer{status: 200, body: `{"state":"ready"}`} // the store still shows nothing
	srv := startIssuer(t, issuer)
	_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert"))
	pending, ok := err.(*PendingError)
	if !ok || !strings.Contains(pending.Items[0].Message, "waiting for the store") {
		t.Fatalf("err = %T %v", err, err)
	}
}

func TestWithoutAnIssuerAMissingCertificateStillFailsAsBefore(t *testing.T) {
	for name, eff := range map[string]*Effective{
		"no issuer":     NewEffective(memScheme, map[string]string{"site_url": "https://unused.invalid"}, map[string]string{"token": "t"}, []string{"*"}, "test"),
		"url, no token": NewEffective(memScheme, map[string]string{"site_url": "https://unused.invalid", issuerURLKey: "http://x"}, map[string]string{"token": "t"}, []string{"*"}, "test"),
		"token, no url": NewEffective(memScheme, map[string]string{"site_url": "https://unused.invalid"}, map[string]string{"token": "t", issuerTokenKey: "x"}, []string{"*"}, "test"),
	} {
		_, err := NewResolver(memProvider(emptyStore())).Resolve(context.Background(), issuerJob(eff), certEntries("cert"))
		if _, ok := err.(*ResolveError); !ok || !strings.Contains(err.Error(), `no active certificate named "api.forgelab.me" in vault main`) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestOneIssuerAskPerJobEvenAcrossResolves(t *testing.T) {
	issuer := &fakeIssuer{status: 202, body: `{"state":"pending"}`}
	srv := startIssuer(t, issuer)
	job := issuerJob(issuerEff(srv.URL))
	r := NewResolver(memProvider(emptyStore()))
	for i := 0; i < 3; i++ {
		if _, err := r.Resolve(context.Background(), job, certEntries("cert", "key")); err == nil {
			t.Fatal("expected pending")
		}
	}
	if issuer.asked() != 1 {
		t.Fatalf("asked %d times within one job", issuer.asked())
	}
	// a new job (the agent's next try) asks again: that is the polling
	if _, err := r.Resolve(context.Background(), issuerJob(issuerEff(srv.URL)), certEntries("cert")); err == nil {
		t.Fatal("expected pending")
	}
	if issuer.asked() != 2 {
		t.Fatalf("asked %d times over two jobs", issuer.asked())
	}
}

func TestMissingCertErrorTellsIfItCouldBeIssued(t *testing.T) {
	srv := startIssuer(t, &fakeIssuer{})
	for want, eff := range map[bool]*Effective{true: issuerEff(srv.URL), false: issuerEff("")} {
		_, err := memProvider(emptyStore()).Resolve(context.Background(), issuerJob(eff), memRef("cert"))
		miss, ok := err.(*MissingCertError)
		if !ok || miss.CanIssue != want {
			t.Errorf("want=%v: %T %v", want, err, err)
		}
	}
}

func TestIssuerProbe(t *testing.T) {
	for name, c := range map[string]struct {
		issuer  *fakeIssuer
		wantErr string
	}{
		"fine":          {&fakeIssuer{}, ""},
		"bad token":     {&fakeIssuer{probeTok: 401}, "did not accept the issuer token"},
		"not an issuer": {&fakeIssuer{health: 404}, "health check answered 404"},
		"server error":  {&fakeIssuer{probeTok: 500}, "answered 500"},
	} {
		issuer := c.issuer
		srv := startIssuer(t, issuer)
		err := newIssuerClient().probe(context.Background(), issuerEff(srv.URL))
		switch {
		case c.wantErr == "" && err != nil, c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: %v, want %q", name, err, c.wantErr)
		}
		if issuer.asked() != 0 {
			t.Errorf("%s: the connection check asked for a certificate", name)
		}
	}
}

// The test of a connection reports the store and the issuer on their own: the
// store here cannot be reached (unused.invalid), and the issuer is still tried
// and still has its own verdict.
func TestCheckPartsReportsTheStoreAndTheIssuerSeparately(t *testing.T) {
	p := memProvider(emptyStore())

	srv := startIssuer(t, &fakeIssuer{})
	res := p.CheckParts(context.Background(), issuerEff(srv.URL))
	if len(res) != 2 || res[0].Part != "Mem store" || res[1].Part != "Certificate issuer" {
		t.Fatalf("parts = %+v", res)
	}
	if res[0].Err == nil {
		t.Error("the unreachable store should fail on its own")
	}
	if res[1].Err != nil {
		t.Errorf("a working issuer must not be blamed for the store: %v", res[1].Err)
	}

	bad := startIssuer(t, &fakeIssuer{probeTok: 401})
	if res := p.CheckParts(context.Background(), issuerEff(bad.URL)); res[1].Err == nil || !strings.Contains(res[1].Err.Error(), "did not accept the issuer token") {
		t.Errorf("issuer verdict = %v", res[1].Err)
	}

	noToken := NewEffective(memScheme, map[string]string{"site_url": "https://unused.invalid", issuerURLKey: srv.URL}, map[string]string{"token": "t"}, []string{"*"}, "test")
	if res := p.CheckParts(context.Background(), noToken); res[1].Err == nil || !strings.Contains(res[1].Err.Error(), "no issuer token") {
		t.Errorf("missing token verdict = %v", res[1].Err)
	}

	if res := p.CheckParts(context.Background(), issuerEff("")); len(res) != 1 {
		t.Errorf("without an issuer there is only the store: %+v", res)
	}
}

func TestIssuerFormAndValidation(t *testing.T) {
	p := memProvider(emptyStore())
	var url, ca, token bool
	for _, f := range p.Fields() {
		switch f.Name {
		case issuerURLKey:
			url = !f.Credential
		case issuerCAKey:
			ca = !f.Credential
		case issuerTokenKey:
			token = f.Credential
		}
	}
	if !url || !ca || !token {
		t.Fatalf("issuer fields: url=%v ca=%v token(credential)=%v", url, ca, token)
	}
	if len(p.Fields()) <= len(InfisicalProvider().Fields()) {
		t.Fatal("the store's own fields must still be there")
	}
	base := map[string]string{"site_url": "https://app.infisical.com"}
	with := func(k, v string) map[string]string {
		m := map[string]string{"site_url": base["site_url"]}
		m[k] = v
		return m
	}
	for _, ok := range []map[string]string{base, with(issuerURLKey, "http://certweaver:8088"), with(issuerURLKey, "https://certweaver.lan/")} {
		if err := p.ValidateConfig(ok); err != nil {
			t.Errorf("ValidateConfig(%v) = %v", ok, err)
		}
	}
	for _, bad := range []map[string]string{
		with(issuerURLKey, "certweaver:8088"), with(issuerURLKey, "ftp://x"), with(issuerURLKey, "http://u:p@x"),
		with(issuerURLKey, "http://x?a=b"), with(issuerCAKey, "not pem"),
	} {
		if err := p.ValidateConfig(bad); err == nil {
			t.Errorf("ValidateConfig(%v) accepted it", bad)
		}
	}
}
