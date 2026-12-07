// Package s3client is the few S3 calls the controller makes itself: put an
// object, check it, list a prefix, delete one. It exists so the scheduled backup
// of the controller can reach a bucket without a mount, an SDK, or a new
// dependency in the binary that holds every key: AWS Signature Version 4 over
// the standard library, path-style URLs (what every self-hosted gateway and
// restic itself use), and nothing else.
package s3client

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Config says where the bucket is and how to sign for it.
type Config struct {
	Endpoint  string // http(s)://host[:port], no path
	Bucket    string
	Region    string // "us-east-1" when empty, which is what self-hosted gateways expect
	AccessKey string
	SecretKey string
	CAPEM     string // an extra root certificate for a private authority; empty = the system's
}

// Client talks to one bucket.
type Client struct {
	cfg  Config
	base *url.URL
	http *http.Client
	now  func() time.Time
}

// Object is one entry of a listing.
type Object struct {
	Key          string
	Size         int64
	LastModified time.Time
}

// Error is an answer that is not a success.
type Error struct {
	Status  int
	Code    string // S3's own code ("NoSuchBucket"), when the body had one
	Message string
}

func (e *Error) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("s3: %s (%d): %s", e.Code, e.Status, e.Message)
	}
	return fmt.Sprintf("s3: status %d", e.Status)
}

const (
	maxErrorBody  = 64 << 10
	maxListedKeys = 20000
)

// New builds a client. The endpoint must be http or https with no path.
func New(cfg Config) (*Client, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.User != nil || u.RawQuery != "" {
		return nil, errors.New("s3: the endpoint must be http(s)://host[:port] with no path")
	}
	if cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("s3: bucket, access key and secret key are required")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM([]byte(cfg.CAPEM)) {
			return nil, errors.New("s3: the CA certificate cannot be read")
		}
		tlsCfg.RootCAs = pool
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute,
		DisableKeepAlives:     true,
	}
	return &Client{
		cfg:  cfg,
		base: &url.URL{Scheme: u.Scheme, Host: u.Host},
		http: &http.Client{
			Transport: transport,
			// a redirect would carry the signature somewhere nobody configured
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}, nil
}

// ---- calls

// Put writes an object. The whole body is signed, so the endpoint can refuse a
// body that was altered on the way (and it works over plain http).
func (c *Client) Put(ctx context.Context, key string, data []byte) error {
	resp, err := c.do(ctx, http.MethodPut, key, nil, data, nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Head returns an object's size.
func (c *Client) Head(ctx context.Context, key string) (int64, error) {
	resp, err := c.do(ctx, http.MethodHead, key, nil, nil, nil)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, err := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	if err != nil {
		return 0, errors.New("s3: the endpoint did not say how large the object is")
	}
	return n, nil
}

// Delete removes an object. A missing one is not an error.
func (c *Client) Delete(ctx context.Context, key string) error {
	resp, err := c.do(ctx, http.MethodDelete, key, nil, nil, nil)
	if err != nil {
		var e *Error
		if errors.As(err, &e) && e.Status == http.StatusNotFound {
			return nil
		}
		return err
	}
	resp.Body.Close()
	return nil
}

type listResult struct {
	Contents []struct {
		Key          string `xml:"Key"`
		Size         int64  `xml:"Size"`
		LastModified string `xml:"LastModified"`
	} `xml:"Contents"`
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
}

// List returns every object whose key starts with prefix, oldest page first.
func (c *Client) List(ctx context.Context, prefix string) ([]Object, error) {
	var out []Object
	token := ""
	for {
		q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := c.do(ctx, http.MethodGet, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		var page listResult
		err = xml.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&page)
		resp.Body.Close()
		if err != nil {
			return nil, fmt.Errorf("s3: the listing cannot be read: %w", err)
		}
		for _, o := range page.Contents {
			t, _ := time.Parse(time.RFC3339, o.LastModified)
			out = append(out, Object{Key: o.Key, Size: o.Size, LastModified: t})
		}
		if len(out) > maxListedKeys {
			return nil, errors.New("s3: more objects than this client will list")
		}
		if !page.IsTruncated || page.NextContinuationToken == "" {
			return out, nil
		}
		token = page.NextContinuationToken
	}
}

// do builds, signs and sends one request, and turns a non-2xx answer into an *Error.
func (c *Client) do(ctx context.Context, method, key string, query url.Values, body []byte, extra http.Header) (*http.Response, error) {
	u := *c.base
	u.Path = "/" + c.cfg.Bucket
	if key != "" {
		u.Path += "/" + key
	}
	u.RawQuery = canonicalQuery(query)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		req.Header[k] = v
	}
	sum := sha256.Sum256(body)
	c.sign(req, hex.EncodeToString(sum[:]), c.now())
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode/100 == 2 {
		return resp, nil
	}
	defer resp.Body.Close()
	return nil, parseError(resp)
}

type errorBody struct {
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

func parseError(resp *http.Response) *Error {
	e := &Error{Status: resp.StatusCode}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	var b errorBody
	if xml.Unmarshal(raw, &b) == nil {
		e.Code, e.Message = b.Code, b.Message
	}
	return e
}

// Explain turns an error into a sentence a person can act on, and never carries a
// key: what S3 says about a refused signature is reduced to the fact.
func Explain(err error) string {
	var e *Error
	if errors.As(err, &e) {
		switch {
		case e.Code == "SignatureDoesNotMatch":
			return "the endpoint refused the secret key (or the region is wrong)"
		case e.Code == "AuthorizationHeaderMalformed":
			return "the endpoint refused the signature: the region is probably not the one it expects"
		case e.Code == "InvalidAccessKeyId":
			return "the endpoint does not know this access key"
		case e.Code == "NoSuchBucket":
			return "the bucket does not exist"
		case e.Code == "RequestTimeTooSkewed":
			return "the endpoint says this controller's clock is too far from its own"
		case e.Code == "AccessDenied" || (e.Code == "" && e.Status == http.StatusForbidden):
			return "the keys are valid but not allowed to write to this bucket"
		case e.Code != "":
			return "the endpoint answered " + e.Code
		}
		return "the endpoint answered " + strconv.Itoa(e.Status)
	}
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	switch {
	case errors.As(err, &unknown):
		return "the endpoint's certificate is not trusted: give the destination the CA that signed it"
	case errors.As(err, &host):
		return "the endpoint's certificate is not valid for the address Wharf uses"
	case errors.Is(err, context.DeadlineExceeded):
		return "the endpoint did not answer in time"
	}
	return "the endpoint cannot be reached: " + err.Error()
}

// ---- Signature Version 4

// sign adds Authorization, x-amz-date and x-amz-content-sha256. Every header
// already on the request is signed too, which is what lets a test replay AWS's
// published examples.
func (c *Client) sign(req *http.Request, payloadHash string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	names := []string{"host"}
	values := map[string]string{"host": req.URL.Host}
	for k, v := range req.Header {
		lk := strings.ToLower(k)
		if lk == "authorization" || lk == "content-length" || lk == "user-agent" {
			continue
		}
		names = append(names, lk)
		values[lk] = strings.Join(trimAll(v), ",")
	}
	sort.Strings(names)
	var canonHeaders strings.Builder
	for _, n := range names {
		canonHeaders.WriteString(n + ":" + values[n] + "\n")
	}
	signed := strings.Join(names, ";")

	canonical := strings.Join([]string{
		req.Method, canonicalPath(req.URL.Path), canonicalQueryOf(req.URL), canonHeaders.String(), signed, payloadHash,
	}, "\n")
	scope := day + "/" + c.cfg.Region + "/s3/aws4_request"
	hash := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(hash[:])

	k := hmacSHA256([]byte("AWS4"+c.cfg.SecretKey), day)
	k = hmacSHA256(k, c.cfg.Region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(k, toSign))

	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.cfg.AccessKey+"/"+scope+", SignedHeaders="+signed+", Signature="+signature)
}

func trimAll(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = strings.Join(strings.Fields(s), " ")
	}
	return out
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

// canonicalPath percent-encodes each segment once (S3 does not normalise paths).
func canonicalPath(p string) string {
	if p == "" {
		return "/"
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = uriEncode(s)
	}
	return strings.Join(segs, "/")
}

func canonicalQueryOf(u *url.URL) string {
	q, _ := url.ParseQuery(u.RawQuery)
	return canonicalQuery(q)
}

func canonicalQuery(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vs := append([]string(nil), q[k]...)
		sort.Strings(vs)
		for _, v := range vs {
			parts = append(parts, uriEncode(k)+"="+uriEncode(v))
		}
	}
	return strings.Join(parts, "&")
}

// uriEncode is AWS's encoding: everything but A-Z a-z 0-9 - _ . ~ is %XX.
func uriEncode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
