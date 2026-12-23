package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCert makes a self-signed certificate for the given names and writes it.
func writeCert(t *testing.T, dir, name string, notAfter time.Time, dns []string, ips ...net.IP) (certFile, keyFile string, der []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: dns, IPAddresses: ips,
	}
	der, err = x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, der
}

// handshake dials a TLS server speaking with cfg, as a client that trusts only
// `trust` and checks the name `serverName`; it returns the leaf the server sent.
func handshake(t *testing.T, cfg *tls.Config, trust []byte, serverName string) (*x509.Certificate, error) {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.(*tls.Conn).Handshake()
	}()
	cert, _ := x509.ParseCertificate(trust)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{RootCAs: pool, ServerName: serverName})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0], nil
}

func TestLoadServeConfigAPICertificate(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	cfg, err := loadServeConfig(env(map[string]string{"WHARF_API_TLS_CERT_FILE": " /c/a.crt ", "WHARF_API_TLS_KEY_FILE": "/c/a.key"}))
	if err != nil || cfg.APICertFile != "/c/a.crt" || cfg.APIKeyFile != "/c/a.key" {
		t.Fatalf("both set = %+v, %v", cfg, err)
	}
	if cfg, err = loadServeConfig(env(nil)); err != nil || cfg.APICertFile != "" {
		t.Fatalf("none set = %+v, %v", cfg, err)
	}
	for _, only := range []map[string]string{{"WHARF_API_TLS_CERT_FILE": "/c/a.crt"}, {"WHARF_API_TLS_KEY_FILE": "/c/a.key"}} {
		if _, err := loadServeConfig(env(only)); err == nil {
			t.Fatalf("%v: one without the other was accepted", only)
		}
	}
}

// The start-up error is logged: a key pasted where its path goes must not be in it.
func TestAPastedPEMIsRefusedAndNotRepeated(t *testing.T) {
	pasted := "-----BEGIN SOMETHING-----\nsecret-material"
	for _, name := range []string{"WHARF_API_TLS_CERT_FILE", "WHARF_API_TLS_KEY_FILE"} {
		values := map[string]string{"WHARF_API_TLS_CERT_FILE": "/c/a.crt", "WHARF_API_TLS_KEY_FILE": "/c/a.key"}
		values[name] = pasted
		_, err := loadServeConfig(func(k string) string { return values[k] })
		if err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s = %v, want a refusal naming it", name, err)
		} else if strings.Contains(err.Error(), "secret-material") {
			t.Errorf("%s repeats the value: %v", name, err)
		}
	}
}

func TestAPITLSConfigDefaultsToTheIdentity(t *testing.T) {
	identity, err := tls.X509KeyPair(mustPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := apiTLSConfig(serveConfig{}, identity)
	if err != nil || len(cfg.Certificates) != 1 || cfg.GetCertificate != nil {
		t.Fatalf("default = %+v, %v", cfg, err)
	}
}

func mustPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	dir := t.TempDir()
	c, k, _ := writeCert(t, dir, "identity", time.Now().Add(time.Hour), []string{"abc123"})
	certPEM, _ = os.ReadFile(c)
	keyPEM, _ = os.ReadFile(k)
	return
}

func TestAPITLSConfigServesTheConfiguredCertificate(t *testing.T) {
	dir := t.TempDir()
	identity, _ := tls.X509KeyPair(mustPEM(t))
	certFile, keyFile, der := writeCert(t, dir, "api", time.Now().Add(24*time.Hour), []string{"wharf.example"}, net.ParseIP("127.0.0.1"))

	cfg, err := apiTLSConfig(serveConfig{APICertFile: certFile, APIKeyFile: keyFile}, identity)
	if err != nil {
		t.Fatal(err)
	}
	// The name and the address the phone would type are both covered...
	for _, name := range []string{"wharf.example", "127.0.0.1"} {
		leaf, err := handshake(t, cfg, der, name)
		if err != nil {
			t.Fatalf("handshake for %s: %v", name, err)
		}
		if string(leaf.Raw) != string(der) {
			t.Fatalf("%s: the API did not serve its own certificate", name)
		}
	}
	// ...and a name that is not in it is still refused.
	if _, err := handshake(t, cfg, der, "other.example"); err == nil {
		t.Fatal("a name the certificate does not cover was accepted")
	}
}

func TestAPITLSConfigRefusesToStartOnABadCertificate(t *testing.T) {
	dir := t.TempDir()
	identity, _ := tls.X509KeyPair(mustPEM(t))
	good, goodKey, _ := writeCert(t, dir, "good", time.Now().Add(time.Hour), []string{"x"})
	_, otherKey, _ := writeCert(t, dir, "other", time.Now().Add(time.Hour), []string{"y"})
	expired, expiredKey, _ := writeCert(t, dir, "old", time.Now().Add(-time.Minute), []string{"z"})
	garbage := filepath.Join(dir, "garbage.pem")
	_ = os.WriteFile(garbage, []byte("not pem"), 0o600)

	for name, c := range map[string]serveConfig{
		"missing file":   {APICertFile: filepath.Join(dir, "nope.crt"), APIKeyFile: goodKey},
		"not pem":        {APICertFile: garbage, APIKeyFile: goodKey},
		"key of another": {APICertFile: good, APIKeyFile: otherKey},
		"expired":        {APICertFile: expired, APIKeyFile: expiredKey},
	} {
		if cfg, err := apiTLSConfig(c, identity); err == nil {
			t.Errorf("%s: started anyway (%+v) -- it must never fall back to another certificate", name, cfg)
		}
	}
}

func TestAPICertificateIsReloadedAfterARenewal(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile, first := writeCert(t, dir, "api", time.Now().Add(time.Hour), []string{"wharf.example"})
	fc, err := newFileCert(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	fc.recheck = 0 // look at the files at every handshake

	got, _ := fc.get(nil)
	if string(got.Leaf.Raw) != string(first) {
		t.Fatal("did not serve the first certificate")
	}

	// A renewal replaces both files.
	_, _, second := writeCert(t, dir, "api", time.Now().Add(48*time.Hour), []string{"wharf.example"})
	later := time.Now().Add(time.Minute)
	_ = os.Chtimes(certFile, later, later)
	_ = os.Chtimes(keyFile, later, later)
	if got, _ = fc.get(nil); string(got.Leaf.Raw) != string(second) {
		t.Fatal("the renewed certificate was not picked up")
	}

	// A broken write (half a file) keeps the good certificate in service.
	_ = os.WriteFile(certFile, []byte("-----BEGIN CERTIFICATE-----\ntrunc"), 0o600)
	later = later.Add(time.Minute)
	_ = os.Chtimes(certFile, later, later)
	if got, err = fc.get(nil); err != nil || string(got.Leaf.Raw) != string(second) {
		t.Fatalf("a bad reload took the API down or changed the certificate: %v", err)
	}
}
