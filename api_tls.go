package main

// The API's certificate. By default the API answers with the controller's
// identity certificate, the one the agents pin -- which names only the
// container's hostname, so a phone cannot validate it for an address or a DNS
// name the person actually types. WHARF_API_TLS_CERT_FILE and WHARF_API_TLS_KEY_FILE
// give the API a certificate of its own (a public one for an internal name, or
// a self-signed one with the right names) without touching the identity: the
// agents, the Hosts page fingerprint and the web UI stay as they are.

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

// apiCertRecheck is how often the files are looked at again. A renewed
// certificate (Let's Encrypt renews every 60 days or so) is picked up within
// this delay, with no restart.
const apiCertRecheck = time.Minute

// fileCert serves a certificate read from two files and reloads it when they
// change. A reload that fails keeps serving the previous certificate: a
// half-written renewal must not take the API down.
type fileCert struct {
	certFile, keyFile string
	recheck           time.Duration

	mu      sync.Mutex
	cert    *tls.Certificate
	stamp   string // mtime+size of both files when cert was loaded
	checked time.Time
}

func newFileCert(certFile, keyFile string) (*fileCert, error) {
	f := &fileCert{certFile: certFile, keyFile: keyFile, recheck: apiCertRecheck}
	if _, err := f.load(); err != nil {
		return nil, err
	}
	return f, nil
}

func fileStamp(paths ...string) (string, error) {
	var b strings.Builder
	for _, p := range paths {
		st, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%s:%d:%d;", p, st.ModTime().UnixNano(), st.Size())
	}
	return b.String(), nil
}

// load reads the files and replaces the certificate in use.
func (f *fileCert) load() (*tls.Certificate, error) {
	stamp, err := fileStamp(f.certFile, f.keyFile)
	if err != nil {
		return nil, fmt.Errorf("API certificate: %w", err)
	}
	pair, err := tls.LoadX509KeyPair(f.certFile, f.keyFile)
	if err != nil {
		return nil, fmt.Errorf("API certificate (%s, %s): %w", f.certFile, f.keyFile, err)
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, fmt.Errorf("API certificate %s: %w", f.certFile, err)
	}
	pair.Leaf = leaf
	f.mu.Lock()
	f.cert, f.stamp, f.checked = &pair, stamp, time.Now()
	f.mu.Unlock()
	return &pair, nil
}

// get is tls.Config.GetCertificate.
func (f *fileCert) get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.Lock()
	cert, stamp, due := f.cert, f.stamp, time.Since(f.checked) >= f.recheck
	f.mu.Unlock()
	if !due {
		return cert, nil
	}
	now, err := fileStamp(f.certFile, f.keyFile)
	if err == nil && now != stamp {
		if fresh, err := f.load(); err == nil {
			log.Println("wharf-server: API certificate reloaded:", describeCert(fresh.Leaf))
			return fresh, nil
		} else {
			log.Println("wharf-server: API certificate changed on disk but could not be loaded, keeping the previous one:", err)
		}
	}
	f.mu.Lock()
	f.checked = time.Now()
	f.mu.Unlock()
	return cert, nil
}

func describeCert(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	names := append([]string{}, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		names = append(names, ip.String())
	}
	return fmt.Sprintf("names [%s], expires %s, sha256 %X", strings.Join(names, ", "), c.NotAfter.UTC().Format("2006-01-02"), sum)
}

// apiTLSConfig is the TLS configuration of the API listener: the files named
// by WHARF_API_TLS_CERT_FILE/KEY_FILE when set, otherwise the controller's own
// certificate. A configured file that cannot be read is an error at start-up,
// never a quiet fall-back to another certificate.
func apiTLSConfig(cfg serveConfig, identity tls.Certificate) (*tls.Config, error) {
	if cfg.APICertFile == "" {
		return &tls.Config{Certificates: []tls.Certificate{identity}}, nil
	}
	fc, err := newFileCert(cfg.APICertFile, cfg.APIKeyFile)
	if err != nil {
		return nil, err
	}
	log.Println("wharf-server: API certificate from", cfg.APICertFile+":", describeCert(fc.cert.Leaf))
	if time.Now().After(fc.cert.Leaf.NotAfter) {
		return nil, errors.New("API certificate has expired: " + cfg.APICertFile)
	}
	return &tls.Config{GetCertificate: fc.get}, nil
}
