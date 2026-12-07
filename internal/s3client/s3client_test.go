package s3client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The two worked examples of AWS's own documentation ("Signature Calculations for
// the Authorization Header", Amazon S3 API reference): same keys, same dates, the
// signature they publish.
func TestSignatureMatchesAWSPublishedExamples(t *testing.T) {
	c, err := New(Config{Endpoint: "https://examplebucket.s3.amazonaws.com", Bucket: "examplebucket",
		AccessKey: "AKIAIOSFODNN7EXAMPLE", SecretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)

	// GET Object with a Range header
	req, _ := http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	req.Header.Set("Range", "bytes=0-9")
	empty := sha256.Sum256(nil)
	c.sign(req, hex.EncodeToString(empty[:]), at)
	want := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("GET Object:\n got %s\nwant %s", got, want)
	}

	// PUT Object: a key that needs encoding, and extra signed headers
	body := []byte("Welcome to Amazon S3.")
	req, _ = http.NewRequest("PUT", "https://examplebucket.s3.amazonaws.com/test$file.text", nil)
	req.Header.Set("Date", "Fri, 24 May 2013 00:00:00 GMT")
	req.Header.Set("x-amz-storage-class", "REDUCED_REDUNDANCY")
	sum := sha256.Sum256(body)
	c.sign(req, hex.EncodeToString(sum[:]), at)
	want = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("PUT Object:\n got %s\nwant %s", got, want)
	}

	// GET Bucket (List Objects) with a query string
	req, _ = http.NewRequest("GET", "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J", nil)
	c.sign(req, hex.EncodeToString(empty[:]), at)
	want = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("GET Bucket:\n got %s\nwant %s", got, want)
	}
}

// fakeS3 is a path-style endpoint that verifies nothing of the signature but
// records what it was sent.
type fakeS3 struct {
	objects map[string][]byte
	seen    []*http.Request
	fail    func(r *http.Request) (int, string)
}

func newFake(t *testing.T) (*fakeS3, *Client, *httptest.Server) {
	t.Helper()
	f := &fakeS3{objects: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(srv.Close)
	c, err := New(Config{Endpoint: srv.URL, Bucket: "wharf", AccessKey: "AK", SecretKey: "SK"})
	if err != nil {
		t.Fatal(err)
	}
	return f, c, srv
}

func (f *fakeS3) serve(w http.ResponseWriter, r *http.Request) {
	f.seen = append(f.seen, r)
	if f.fail != nil {
		if code, body := f.fail(r); code != 0 {
			w.WriteHeader(code)
			io.WriteString(w, body)
			return
		}
	}
	key := strings.TrimPrefix(r.URL.Path, "/wharf/")
	switch {
	case r.Method == "PUT":
		b, _ := io.ReadAll(r.Body)
		if got := sha256.Sum256(b); hex.EncodeToString(got[:]) != r.Header.Get("x-amz-content-sha256") {
			http.Error(w, "payload hash mismatch", 400)
			return
		}
		f.objects[key] = b
	case r.Method == "HEAD":
		b, ok := f.objects[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	case r.Method == "DELETE":
		delete(f.objects, key)
		w.WriteHeader(204)
	case r.Method == "GET" && r.URL.Path == "/wharf":
		prefix := r.URL.Query().Get("prefix")
		after := r.URL.Query().Get("continuation-token")
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, prefix) && k > after {
				keys = append(keys, k)
			}
		}
		sortStrings(keys)
		out := `<?xml version="1.0"?><ListBucketResult>`
		trunc := false
		for i, k := range keys {
			if i == 2 { // two per page, to exercise the continuation
				trunc = true
				out += `<NextContinuationToken>` + keys[1] + `</NextContinuationToken>`
				break
			}
			out += fmt.Sprintf(`<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-06T10:00:00.000Z</LastModified></Contents>`, k, len(f.objects[k]))
		}
		out += fmt.Sprintf(`<IsTruncated>%v</IsTruncated></ListBucketResult>`, trunc)
		io.WriteString(w, out)
	default:
		http.Error(w, "?", 400)
	}
}

func sortStrings(s []string) {
	for i := range s {
		for j := i + 1; j < len(s); j++ {
			if s[j] < s[i] {
				s[i], s[j] = s[j], s[i]
			}
		}
	}
}

func TestPutHeadListDeleteRoundTrip(t *testing.T) {
	f, c, _ := newFake(t)
	ctx := context.Background()
	for _, k := range []string{"p/a.age", "p/b.age", "p/c.age", "other/x"} {
		if err := c.Put(ctx, k, []byte("data-"+k)); err != nil {
			t.Fatalf("put %s: %v", k, err)
		}
	}
	if n, err := c.Head(ctx, "p/a.age"); err != nil || n != int64(len("data-p/a.age")) {
		t.Errorf("head = %d %v", n, err)
	}
	objs, err := c.List(ctx, "p/")
	if err != nil || len(objs) != 3 || objs[0].Key != "p/a.age" || objs[2].Key != "p/c.age" {
		t.Fatalf("list across two pages = %+v %v", objs, err)
	}
	if objs[0].LastModified.IsZero() || objs[0].Size == 0 {
		t.Errorf("list entry = %+v", objs[0])
	}
	if err := c.Delete(ctx, "p/a.age"); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.objects["p/a.age"]; ok {
		t.Error("not deleted")
	}
	if err := c.Delete(ctx, "p/never-existed"); err != nil {
		t.Errorf("deleting a missing object is not an error: %v", err)
	}
	// every request was signed, and the secret key was never sent
	for _, r := range f.seen {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AK/") || strings.Contains(r.Header.Get("Authorization"), "SK") && strings.Contains(r.Header.Get("Authorization"), "Credential=SK") {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		if r.URL.RawQuery != "" && strings.ContainsAny(r.URL.RawQuery, " +") {
			t.Errorf("query not canonical: %q", r.URL.RawQuery)
		}
	}
}

func TestErrorsAreParsedAndExplainedWithoutEchoingAnything(t *testing.T) {
	f, c, _ := newFake(t)
	ctx := context.Background()
	cases := map[string]struct {
		status     int
		code, want string
	}{
		"sig":     {403, "SignatureDoesNotMatch", "refused the secret key"},
		"key":     {403, "InvalidAccessKeyId", "does not know this access key"},
		"bucket":  {404, "NoSuchBucket", "bucket does not exist"},
		"denied":  {403, "AccessDenied", "not allowed to write"},
		"skew":    {403, "RequestTimeTooSkewed", "clock"},
		"region":  {400, "AuthorizationHeaderMalformed", "region"},
		"unknown": {500, "InternalError", "answered InternalError"},
	}
	for name, tc := range cases {
		f.fail = func(*http.Request) (int, string) {
			return tc.status, `<Error><Code>` + tc.code + `</Code><Message>The request signature we calculated for SK does not match</Message></Error>`
		}
		err := c.Put(ctx, "x", []byte("y"))
		var e *Error
		if !errors.As(err, &e) || e.Code != tc.code || e.Status != tc.status {
			t.Fatalf("%s: err = %v", name, err)
		}
		if got := Explain(err); !strings.Contains(got, tc.want) || strings.Contains(got, "SK") {
			t.Errorf("%s: explain = %q, want it to contain %q and no key", name, got, tc.want)
		}
	}
	f.fail = func(*http.Request) (int, string) { return 502, "<html>bad gateway</html>" }
	if err := c.Put(ctx, "x", nil); err == nil || !strings.Contains(Explain(err), "answered 502") {
		t.Errorf("an answer without S3's XML: %v", err)
	}
}

func TestARedirectIsNeverFollowed(t *testing.T) {
	var elsewhereHit bool
	elsewhere := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { elsewhereHit = true }))
	defer elsewhere.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	c, _ := New(Config{Endpoint: srv.URL, Bucket: "wharf", AccessKey: "AK", SecretKey: "SK"})
	err := c.Put(context.Background(), "x", []byte("y"))
	var e *Error
	if !errors.As(err, &e) || e.Status != http.StatusTemporaryRedirect || elsewhereHit {
		t.Errorf("err = %v, followed = %v: a signed request must not go anywhere it was not configured to", err, elsewhereHit)
	}
}

func TestConfigIsValidated(t *testing.T) {
	good := Config{Endpoint: "https://s3.example.lan:7070", Bucket: "b", AccessKey: "a", SecretKey: "s"}
	if _, err := New(good); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Config){
		"no scheme":   func(c *Config) { c.Endpoint = "s3.example.lan" },
		"a path":      func(c *Config) { c.Endpoint = "https://s3.example.lan/bucket" },
		"credentials": func(c *Config) { c.Endpoint = "https://u:p@s3.example.lan" },
		"a query":     func(c *Config) { c.Endpoint = "https://s3.example.lan?x=1" },
		"ftp":         func(c *Config) { c.Endpoint = "ftp://s3.example.lan" },
		"no bucket":   func(c *Config) { c.Bucket = "" },
		"no secret":   func(c *Config) { c.SecretKey = "" },
		"a bad CA":    func(c *Config) { c.CAPEM = "not a certificate" },
	} {
		c := good
		mutate(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s must be refused", name)
		}
	}
}

func TestEncodingFollowsAWSRules(t *testing.T) {
	if got := uriEncode("a b/c$d~e-f_g.h"); got != "a%20b%2Fc%24d~e-f_g.h" {
		t.Errorf("uriEncode = %q", got)
	}
	if got := canonicalPath("/bucket/dir/my file+x.age"); got != "/bucket/dir/my%20file%2Bx.age" {
		t.Errorf("canonicalPath = %q", got)
	}
	if got := canonicalQuery(map[string][]string{"prefix": {"a b"}, "list-type": {"2"}}); got != "list-type=2&prefix=a%20b" {
		t.Errorf("canonicalQuery = %q", got)
	}
}
