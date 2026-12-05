package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Asking for a certificate to be issued.
//
// A reference to a certificate that does not exist yet fails, unless the
// connection names an issuer: a service that makes the certificate when asked
// (certweaver, for an Active Directory CA), then writes it where the store
// holds the others. Wharf only asks, once the stack's path rules have allowed
// the name; it never sees what the issuer sends to the CA, and it reads the
// certificate from the store as for any other. While the issuer works the
// deployment waits (PendingError), as a pod waits for its Secret.
//
// The protocol is small: POST <issuer_url>/v1/certificates/ensure with a bearer
// token and {"application_id", "common_name"}, answered 200 "ready", 202
// "pending", 403 "refused" or 422 "failed". It is idempotent: asking again for
// a certificate that exists changes nothing. Docs: docs/specs/certificate-issuer.md.

const (
	issuerURLKey   = "issuer_url"
	issuerCAKey    = "issuer_ca_pem"
	issuerTokenKey = "issuer_token"

	// IssueReady and IssuePending are the two answers that let a deployment go on.
	IssueReady   = "ready"
	IssuePending = "pending"

	defaultIssuerRetry = 5 * time.Second
	minIssuerRetry     = time.Second
	maxIssuerRetry     = 30 * time.Second
	issuerMaxResponse  = 64 << 10
	maxIssuerReason    = 300
)

// issuerFields are added to the connection form of a certificate provider.
// The token is a credential (write-only); a stack that brings credentials of
// its own gets no issuer unless it brings a token too.
var issuerFields = []Field{
	{Name: issuerURLKey, Label: "Certificate issuer URL", Placeholder: "http://certweaver:8088",
		Help: "Optional. A service that issues a certificate when a stack asks for one that does not exist yet (certweaver). Without it, a missing certificate fails the deployment. http:// is only reasonable on a private network."},
	{Name: issuerCAKey, Label: "Issuer CA certificate (PEM)", Input: "textarea",
		Help: "Only needed when the issuer is https:// with a private CA."},
	{Name: issuerTokenKey, Label: "Issuer token", Credential: true,
		Help: "The bearer token the issuer expects (certweaver's API_TOKEN)."},
}

// IssueState is the issuer's answer when the certificate is not refused.
type IssueState struct {
	State      string        // IssueReady or IssuePending
	RetryAfter time.Duration // IssuePending: when to ask again
}

// issuerConfigured reports whether a connection can ask for certificates.
func issuerConfigured(eff *Effective) bool {
	return eff != nil && strings.TrimSpace(eff.Config[issuerURLKey]) != "" && eff.Credentials[issuerTokenKey] != ""
}

// validateIssuerConfig checks the issuer settings of a connection's config.
func validateIssuerConfig(config map[string]string) error {
	if raw := strings.TrimSpace(config[issuerURLKey]); raw != "" {
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("issuer URL must be a full http(s) URL, e.g. http://certweaver:8088")
		}
		if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return errors.New("issuer URL must not contain credentials, a query or a fragment")
		}
	}
	if pem := config[issuerCAKey]; strings.TrimSpace(pem) != "" {
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) {
			return errors.New("issuer CA certificate is not a valid PEM certificate")
		}
	}
	return nil
}

// issuerClient talks to the issuer of a connection. One per provider; the HTTP
// clients are kept by address and CA, like the store's.
type issuerClient struct {
	mu      sync.Mutex
	clients map[string]*http.Client
}

func newIssuerClient() *issuerClient { return &issuerClient{clients: map[string]*http.Client{}} }

func (c *issuerClient) client(eff *Effective) (*http.Client, error) {
	key := eff.Config[issuerURLKey] + "\n" + eff.Config[issuerCAKey]
	c.mu.Lock()
	defer c.mu.Unlock()
	if cl, ok := c.clients[key]; ok {
		return cl, nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if pem := strings.TrimSpace(eff.Config[issuerCAKey]); pem != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(pem)) {
			return nil, errors.New("issuer CA certificate is not a valid PEM certificate")
		}
		tlsConfig.RootCAs = pool
	}
	transport.TLSClientConfig = tlsConfig
	cl := &http.Client{
		Transport:     transport,
		Timeout:       CallTimeout + 2*time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	c.clients[key] = cl
	return cl, nil
}

// do sends one request to the issuer. The token is only ever put in the
// Authorization header, and never in an error.
func (c *issuerClient) do(ctx context.Context, eff *Effective, method, path string, payload any) (int, http.Header, []byte, error) {
	client, err := c.client(eff)
	if err != nil {
		return 0, nil, nil, err
	}
	address := strings.TrimRight(strings.TrimSpace(eff.Config[issuerURLKey]), "/")
	var body io.Reader
	if payload != nil {
		raw, _ := json.Marshal(payload)
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, address+path, body)
	if err != nil {
		return 0, nil, nil, errors.New("invalid certificate issuer URL")
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token := eff.Credentials[issuerTokenKey]; token != "" && path != "/v1/health" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		if ctx.Err() != nil {
			return 0, nil, nil, fmt.Errorf("timed out talking to the certificate issuer at %s", address)
		}
		return 0, nil, nil, fmt.Errorf("cannot reach the certificate issuer at %s: %v", address, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, issuerMaxResponse))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("reading the certificate issuer's answer: %v", err)
	}
	return resp.StatusCode, resp.Header, raw, nil
}

type issuerAnswer struct {
	State      string `json:"state"`
	RetryAfter int    `json:"retry_after"`
	Reason     string `json:"reason"`
}

func parseIssuerAnswer(body []byte) issuerAnswer {
	var a issuerAnswer
	_ = json.Unmarshal(body, &a) // not JSON: the status alone speaks
	a.Reason = strings.Join(strings.Fields(a.Reason), " ")
	if len(a.Reason) > maxIssuerReason {
		a.Reason = a.Reason[:maxIssuerReason] + "..."
	}
	return a
}

// ensure asks the issuer to make sure the certificate exists. It returns
// IssueReady or IssuePending, and an error for everything else: the issuer
// refused, could not issue, did not accept the token, or is out of reach.
func (c *issuerClient) ensure(ctx context.Context, eff *Effective, application, commonName string) (IssueState, error) {
	status, header, body, err := c.do(ctx, eff, http.MethodPost, "/v1/certificates/ensure",
		map[string]string{"application_id": application, "common_name": commonName})
	if err != nil {
		return IssueState{}, err
	}
	a := parseIssuerAnswer(body)
	switch status {
	case http.StatusOK:
		if a.State != IssueReady {
			return IssueState{}, errors.New("the certificate issuer's answer is not one this Wharf understands")
		}
		return IssueState{State: IssueReady}, nil
	case http.StatusAccepted:
		retry := time.Duration(a.RetryAfter) * time.Second
		if s, err := strconv.Atoi(header.Get("Retry-After")); retry == 0 && err == nil {
			retry = time.Duration(s) * time.Second
		}
		return IssueState{State: IssuePending, RetryAfter: clampRetry(retry)}, nil
	case http.StatusUnauthorized:
		return IssueState{}, errors.New("the certificate issuer did not accept the issuer token")
	case http.StatusForbidden:
		return IssueState{}, fmt.Errorf("the certificate issuer refused to issue %q: %s", commonName, reasonOr(a.Reason, "no reason given"))
	case http.StatusUnprocessableEntity:
		return IssueState{}, fmt.Errorf("the certificate issuer could not issue %q: %s", commonName, reasonOr(a.Reason, "no reason given"))
	}
	return IssueState{}, fmt.Errorf("the certificate issuer answered %d", status)
}

// probe proves the issuer is there and takes the token, without asking for a
// certificate: the health check answers without a token, then a request with
// no name is refused by the issuer before it does anything (403), or the token
// is (401).
func (c *issuerClient) probe(ctx context.Context, eff *Effective) error {
	status, _, _, err := c.do(ctx, eff, http.MethodGet, "/v1/health", nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the certificate issuer's health check answered %d: is the URL right?", status)
	}
	status, _, _, err = c.do(ctx, eff, http.MethodPost, "/v1/certificates/ensure", map[string]string{})
	if err != nil {
		return err
	}
	switch {
	case status == http.StatusUnauthorized:
		return errors.New("the certificate issuer did not accept the issuer token")
	case status == http.StatusForbidden, status == http.StatusBadRequest, status == http.StatusOK:
		return nil
	}
	return fmt.Errorf("the certificate issuer answered %d to a test request", status)
}

func clampRetry(d time.Duration) time.Duration {
	switch {
	case d <= 0:
		return defaultIssuerRetry
	case d < minIssuerRetry:
		return minIssuerRetry
	case d > maxIssuerRetry:
		return maxIssuerRetry
	}
	return d
}

func reasonOr(reason, fallback string) string {
	if reason == "" {
		return fallback
	}
	return reason
}
