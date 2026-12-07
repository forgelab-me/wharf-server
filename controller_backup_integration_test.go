//go:build integration

// The scheduled backup of the controller against a real S3 gateway (versitygw),
// over plain HTTP and over HTTPS with a private CA. The test starts its own
// gateway with the docker CLI:
//
//	go test -tags integration -run IntegrationControllerBackup -v .
//
// The gateway is reached by its container's IP on Docker's default bridge.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/s3client"
)

const (
	vgwName   = "wharf-it-ctl-vgw"
	vgwAccess = "wharf-it-key"
	vgwSecret = "wharf-it-secret-0123456789"
)

func docker(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// startVersity runs the gateway, with a bucket, and returns its endpoint and (for
// tls) the CA that signed its certificate.
func startVersity(t *testing.T, tls bool) (endpoint, ca string) {
	t.Helper()
	exec.Command("docker", "rm", "-fv", vgwName).Run()
	t.Cleanup(func() { exec.Command("docker", "rm", "-fv", vgwName).Run() })
	args := []string{"run", "-d", "--name", vgwName, "-e", "ROOT_ACCESS_KEY=" + vgwAccess, "-e", "ROOT_SECRET_KEY=" + vgwSecret, "-v", "/side", "-v", "/data"}
	scheme := "http"
	if tls {
		scheme = "https"
		wait := `while [ ! -s /tls/key.pem ]; do sleep 0.2; done; exec /usr/local/bin/docker-entrypoint.sh --cert /tls/cert.pem --key /tls/key.pem --port :7070 posix --sidecar /side /data`
		args = append(args, "-v", "/tls", "--entrypoint", "sh", "ghcr.io/versity/versitygw:latest", "-c", wait)
	} else {
		args = append(args, "ghcr.io/versity/versitygw:latest", "--port", ":7070", "posix", "--sidecar", "/side", "/data")
	}
	docker(t, args...)
	ip := docker(t, "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", vgwName)
	if net.ParseIP(ip) == nil {
		t.Fatalf("no IP: %q", ip)
	}
	if tls {
		ca = copyCertificate(t, ip)
	}
	deadline := time.Now().Add(40 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", ip+":7070", time.Second)
		if err == nil {
			conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("the gateway does not answer on %s:7070 from here: %v", ip, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	docker(t, "exec", vgwName, "mkdir", "-p", "/data/wharf-backups")
	return scheme + "://" + ip + ":7070", ca
}

func copyCertificate(t *testing.T, ip string) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "wharf-it"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, IPAddresses: []net.IP{net.ParseIP(ip)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "cert.pem"), []byte(certPEM), 0o644)
	os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o644)
	docker(t, "cp", filepath.Join(dir, "cert.pem"), vgwName+":/tls/cert.pem")
	docker(t, "cp", filepath.Join(dir, "key.pem"), vgwName+":/tls/key.pem")
	return certPEM
}

func realCtlFixture(t *testing.T, endpoint, ca string) (*ctlFixture, string) {
	t.Helper()
	f := newVBFixture(t)
	f.a.dataDir = t.TempDir()
	id := filepath.Join(f.a.dataDir, "identity")
	os.MkdirAll(id, 0o700)
	os.WriteFile(filepath.Join(id, "identity.cert.pem"), []byte("CERT"), 0o600)
	os.WriteFile(filepath.Join(id, "identity.key.pem"), []byte("KEY"), 0o600)

	form := s3Form("versity")
	form.Set("endpoint", endpoint)
	form.Set("bucket", "wharf-backups")
	form.Set("prefix", "prod")
	form.Set("region", "") // a self-hosted gateway signs for us-east-1
	form.Set("access_key", vgwAccess)
	form.Set("secret_key", vgwSecret)
	if ca != "" {
		form.Set("ca_pem", ca)
	}
	dest, _ := f.createS3Dest(t, "versity", form)
	c := &ctlFixture{vbFixture: f, dest: dest}
	return c, c.enable(t, func(v url.Values) { v.Set("keep_last", "2") })
}

func runAgainstVersity(t *testing.T, tls bool) {
	endpoint, ca := startVersity(t, tls)
	c, priv := realCtlFixture(t, endpoint, ca)

	if msg, err := c.a.testControllerBackupDestination(c.dest.ID); err != nil || !strings.Contains(msg, "can write there") {
		t.Fatalf("test: %q %v", msg, err)
	}

	// three runs, keep 2: the oldest goes. Names carry the second, so wait between.
	var keys []string
	for i := 0; i < 3; i++ {
		run, err := c.a.runControllerBackup("manual", "admin")
		if err != nil || run.Status != "success" {
			t.Fatalf("run %d: %+v %v", i, run, err)
		}
		keys = append(keys, run.ObjectKey)
		time.Sleep(1100 * time.Millisecond)
	}
	listing := docker(t, "exec", vgwName, "ls", "/data/wharf-backups/prod/controller-backups")
	if strings.Contains(listing, keys[0][strings.LastIndex(keys[0], "/")+1:]) || !strings.Contains(listing, keys[1][strings.LastIndex(keys[1], "/")+1:]) || !strings.Contains(listing, keys[2][strings.LastIndex(keys[2], "/")+1:]) {
		t.Errorf("retention (keep 2) left:\n%s\nwanted the last two of %v", listing, keys)
	}
	if strings.Contains(listing, ".wharf-probe") {
		t.Error("the probe was not removed")
	}

	// the file on the NAS is the encrypted archive, and the private key opens it
	file := "/data/wharf-backups/" + keys[2]
	raw := docker(t, "exec", vgwName, "cat", file)
	if strings.Contains(raw, "SQLite format") {
		t.Fatal("the stored file is readable")
	}
	tmp := filepath.Join(t.TempDir(), "backup.age")
	docker(t, "cp", vgwName+":"+file, tmp)
	enc, _ := os.ReadFile(tmp)
	archive, err := decryptBackup(enc, priv)
	if err != nil {
		t.Fatalf("decrypt the stored file: %v", err)
	}
	if err := stageRestore(t.TempDir(), archive); err != nil {
		t.Fatalf("restore from the stored file: %v", err)
	}

	// a wrong secret key is said so
	creds, _ := c.a.keys.SecretCredentials(backupCredID(c.dest.ID))
	creds[credS3Secret] = "definitely-not-the-secret"
	c.a.keys.SetSecretCredentials(backupCredID(c.dest.ID), creds)
	_, err = c.a.runControllerBackup("manual", "admin")
	if err == nil || !strings.Contains(err.Error(), "refused the secret key") || strings.Contains(err.Error(), "definitely-not-the-secret") {
		t.Errorf("a wrong secret key: %v", err)
	}
}

func TestIntegrationControllerBackupOverHTTP(t *testing.T)  { runAgainstVersity(t, false) }
func TestIntegrationControllerBackupOverHTTPS(t *testing.T) { runAgainstVersity(t, true) }

// Without the CA, the certificate is not trusted and the sentence says so.
func TestIntegrationControllerBackupRefusesAnUnknownCA(t *testing.T) {
	endpoint, ca := startVersity(t, true)
	c, _ := realCtlFixture(t, endpoint, ca)
	dest, _ := c.a.store.GetBackupDestination(c.dest.ID)
	delete(dest.Config, "ca_pem")
	c.a.store.UpdateBackupDestination(dest.ID, dest.Name, dest.Config)
	_, err := c.a.testControllerBackupDestination(c.dest.ID)
	if err == nil || !strings.Contains(err.Error(), "certificate is not trusted") {
		t.Errorf("err = %v (explained: %s)", err, s3client.Explain(err))
	}
}
