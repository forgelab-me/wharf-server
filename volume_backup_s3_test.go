package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func testCAPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func s3Form(name string) url.Values {
	return url.Values{"type": {"s3"}, "name": {name}, "endpoint": {"https://s3.example.lan:7070/"}, "bucket": {"wharf-backups"},
		"prefix": {"/prod/"}, "region": {"eu-west-1"}, "access_key": {"AKIAEXAMPLE"}, "secret_key": {"the-s3-secret-key"}}
}

func (f *vbFixture) createS3Dest(t *testing.T, name string, form url.Values) (store.BackupDestination, string) {
	t.Helper()
	w := postPath(f.a.createVolumeBackupDestinationHandler, "/settings/backup-destinations", form, nil)
	if w.Code != 200 {
		t.Fatalf("create S3 destination: %d %s", w.Code, w.Header().Get("Location"))
	}
	m := regexp.MustCompile(`value="([0-9a-f]{64})"`).FindStringSubmatch(w.Body.String())
	if m == nil {
		t.Fatalf("the repository password is shown once: %s", w.Body.String())
	}
	dests, _ := f.a.store.ListBackupDestinations()
	for _, d := range dests {
		if d.Name == name {
			return d, m[1]
		}
	}
	t.Fatal("destination not stored")
	return store.BackupDestination{}, ""
}

func TestS3FieldsAreValidatedLikeTheAgentDoes(t *testing.T) {
	base := func() s3Fields {
		return s3Fields{Name: "s3", Endpoint: "https://s3.example.lan:7070", Bucket: "wharf-backups", Prefix: "prod", Region: "eu-west-1",
			AccessKey: "AKIAEXAMPLE", SecretKey: "the-s3-secret-key"}
	}
	if err := base().validate(true); err != nil {
		t.Fatalf("a good destination: %v", err)
	}
	for name, mutate := range map[string]func(*s3Fields){
		"no name":                  func(f *s3Fields) { f.Name = "" },
		"an endpoint without http": func(f *s3Fields) { f.Endpoint = "s3.example.lan" },
		"an endpoint with a path":  func(f *s3Fields) { f.Endpoint = "https://s3.example.lan/bucket" },
		"credentials in the URL":   func(f *s3Fields) { f.Endpoint = "https://u:p@s3.example.lan" },
		"another scheme":           func(f *s3Fields) { f.Endpoint = "ftp://s3.example.lan" },
		"a bucket in capitals":     func(f *s3Fields) { f.Bucket = "Wharf" },
		"a bucket with a slash":    func(f *s3Fields) { f.Bucket = "a/b/c" },
		"a prefix going up":        func(f *s3Fields) { f.Prefix = "a/../b" },
		"a prefix with a space":    func(f *s3Fields) { f.Prefix = "my backups" },
		"a bad region":             func(f *s3Fields) { f.Region = "eu west" },
		"no access key":            func(f *s3Fields) { f.AccessKey = "" },
		"a space in the access":    func(f *s3Fields) { f.AccessKey = "a b" },
		"no secret key":            func(f *s3Fields) { f.SecretKey = "" },
		"a newline in the secret":  func(f *s3Fields) { f.SecretKey = "a\nb" },
		"a CA that is no PEM":      func(f *s3Fields) { f.CAPEM = "hello" },
		"a CA with a plain URL":    func(f *s3Fields) { f.Endpoint = "http://s3.example.lan"; f.CAPEM = testCAPEM(t) },
		"a private key in the CA":  func(f *s3Fields) { f.CAPEM = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" },
		"a broken certificate":     func(f *s3Fields) { f.CAPEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" },
		"text after the CA":        func(f *s3Fields) { f.CAPEM = testCAPEM(t) + "\nrm -rf /" },
	} {
		f := base()
		mutate(&f)
		if f.validate(true) == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	f := base()
	f.SecretKey, f.Prefix, f.Region = "", "", ""
	if err := f.validate(false); err != nil {
		t.Errorf("an edit may leave the secret blank, and prefix and region are optional: %v", err)
	}
	f = base()
	f.CAPEM = testCAPEM(t)
	if err := f.validate(true); err != nil {
		t.Errorf("a CA over https: %v", err)
	}
}

func TestCreatingAnS3DestinationKeepsTheSecretOutOfEverythingButTheKeyStore(t *testing.T) {
	f := newVBFixture(t)
	dest, repoPw := f.createS3Dest(t, "s3", s3Form("s3"))

	if dest.Type != "s3" || dest.Config["endpoint"] != "https://s3.example.lan:7070" || dest.Config["prefix"] != "prod" ||
		dest.Config["bucket"] != "wharf-backups" || dest.Config["access_key"] != "AKIAEXAMPLE" {
		t.Fatalf("destination = %+v (the slashes around the endpoint and the prefix are tidied)", dest)
	}
	creds, err := f.a.keys.SecretCredentials(backupCredID(dest.ID))
	if err != nil || creds[credS3Secret] != "the-s3-secret-key" || creds[credRepoPassword] != repoPw || creds[credSMBPassword] != "" {
		t.Fatalf("credentials = %v %v", creds, err)
	}
	cfg, _ := json.Marshal(dest.Config)
	if strings.Contains(string(cfg), "the-s3-secret-key") || strings.Contains(string(cfg), repoPw) {
		t.Errorf("the main database holds the settings and no secret: %s", cfg)
	}

	entries, _ := f.a.store.ListAudit(10)
	var found bool
	for _, e := range entries {
		if strings.Contains(e.Detail+e.Target, "the-s3-secret-key") || strings.Contains(e.Detail+e.Target, repoPw) {
			t.Errorf("a secret reached the audit log: %+v", e)
		}
		if e.Action == "volume_backup.destination_create" && strings.Contains(e.Detail, "s3 https://s3.example.lan:7070/wharf-backups/prod") {
			found = true
		}
	}
	if !found {
		t.Errorf("audit = %+v", entries)
	}

	page := get(f.a.volumeBackupDestinationFormHandler, "/settings/backup-destinations/"+dest.ID, map[string]string{"id": dest.ID}).Body.String()
	if strings.Contains(page, "the-s3-secret-key") || strings.Contains(page, repoPw) {
		t.Error("a secret is in the edit page")
	}
	if !strings.Contains(page, `value="AKIAEXAMPLE"`) || !strings.Contains(page, "S3 bucket") || strings.Contains(page, `name="server"`) {
		t.Errorf("the edit page of an S3 destination shows the S3 fields: %.400s", page)
	}

	list := get(f.a.volumeBackupDestinationsHandler, "/settings/backup-destinations", nil).Body.String()
	if !strings.Contains(list, "https://s3.example.lan:7070/wharf-backups/prod") || !strings.Contains(list, "<td>S3</td>") {
		t.Errorf("the list shows where it is and that it is S3: %s", list)
	}
}

func TestTheNewDestinationPageOffersBothTypes(t *testing.T) {
	f := newVBFixture(t)
	smb := get(f.a.volumeBackupDestinationFormHandler, "/settings/backup-destinations/new", nil).Body.String()
	s3 := get(f.a.volumeBackupDestinationFormHandler, "/settings/backup-destinations/new?type=s3", nil).Body.String()
	if !strings.Contains(smb, `name="share"`) || strings.Contains(smb, `name="bucket"`) || strings.Contains(smb, `name="type"`) {
		t.Error("the default is a SMB share, as before")
	}
	if !strings.Contains(s3, `name="bucket"`) || !strings.Contains(s3, `<input type="hidden" name="type" value="s3">`) || strings.Contains(s3, `name="share"`) {
		t.Error("?type=s3 shows the S3 form and posts its type")
	}
}

func TestRefusedS3FormsCreateNothing(t *testing.T) {
	f := newVBFixture(t)
	for name, mutate := range map[string]func(url.Values){
		"no secret":    func(v url.Values) { v.Del("secret_key") },
		"bad endpoint": func(v url.Values) { v.Set("endpoint", "https://s3.example.lan/path") },
		"bad bucket":   func(v url.Values) { v.Set("bucket", "Bad_Bucket") },
	} {
		form := s3Form("x")
		mutate(form)
		code, loc := call(f.a.createVolumeBackupDestinationHandler, "/settings/backup-destinations", form, nil)
		if code != 303 || redirectParam(t, loc, "error") == "" || !strings.HasPrefix(loc, "/settings/backup-destinations/new?type=s3") {
			t.Errorf("%s: %d %s (back to the S3 form, with the reason)", name, code, loc)
		}
	}
	if dests, _ := f.a.store.ListBackupDestinations(); len(dests) != 0 {
		t.Errorf("destinations = %+v", dests)
	}
}

func TestUpdatingAnS3DestinationKeepsTheSecretWhenLeftBlank(t *testing.T) {
	f := newVBFixture(t)
	dest, repoPw := f.createS3Dest(t, "s3", s3Form("s3"))

	form := s3Form("s3-renamed")
	form.Del("secret_key")
	form.Set("bucket", "other-bucket")
	if code, loc := call(f.a.updateVolumeBackupDestinationHandler, "/x", form, map[string]string{"id": dest.ID}); code != 303 || redirectParam(t, loc, "error") != "" {
		t.Fatalf("update: %d %s", code, loc)
	}
	creds, _ := f.a.keys.SecretCredentials(backupCredID(dest.ID))
	if creds[credS3Secret] != "the-s3-secret-key" || creds[credRepoPassword] != repoPw {
		t.Errorf("a blank secret keeps the stored one, and the repository password never changes: %v", creds)
	}
	if got, _ := f.a.store.GetBackupDestination(dest.ID); got.Name != "s3-renamed" || got.Config["bucket"] != "other-bucket" || got.Type != "s3" {
		t.Errorf("destination = %+v (the type never changes)", got)
	}

	form.Set("secret_key", "a-new-secret")
	call(f.a.updateVolumeBackupDestinationHandler, "/x", form, map[string]string{"id": dest.ID})
	if creds, _ := f.a.keys.SecretCredentials(backupCredID(dest.ID)); creds[credS3Secret] != "a-new-secret" || creds[credRepoPassword] != repoPw {
		t.Errorf("a new secret replaces only the S3 one: %v", creds)
	}

	// a form that claims another type cannot turn the destination into a share
	smb := smbForm("hijack")
	call(f.a.updateVolumeBackupDestinationHandler, "/x", smb, map[string]string{"id": dest.ID})
	if got, _ := f.a.store.GetBackupDestination(dest.ID); got.Type != "s3" || got.Config["server"] != "" {
		t.Errorf("destination = %+v", got)
	}
}

func TestTheAgentIsToldAnS3DestinationAndAShareStaysByteForByteTheSame(t *testing.T) {
	f := newVBFixture(t)
	s3, repoPw := f.createS3Dest(t, "s3", s3Form("s3"))
	ca := testCAPEM(t)
	form := s3Form("s3")
	form.Set("ca_pem", ca)
	call(f.a.updateVolumeBackupDestinationHandler, "/x", form, map[string]string{"id": s3.ID})

	req, err := f.a.requestForHost(s3.ID, f.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	d := req.Dest
	if d.Kind != "s3" || d.Endpoint != "https://s3.example.lan:7070" || d.Bucket != "wharf-backups" || d.Subdir != "prod" || d.Region != "eu-west-1" ||
		d.AccessKey != "AKIAEXAMPLE" || d.SecretKey != "the-s3-secret-key" || d.CAPEM != strings.TrimSpace(ca) || d.RepoDir != f.host.ID || d.RepoPassword != repoPw || d.Password != "" {
		t.Fatalf("dest = %+v", d)
	}
	if req.HostTag != "wharf-"+f.host.ID {
		t.Errorf("host tag = %q", req.HostTag)
	}

	smbDest, _ := f.createDest(t, "nas")
	smbReq, err := f.a.requestForHost(smbDest.ID, f.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(smbReq.Dest)
	for _, absent := range []string{`"kind"`, `"endpoint"`, `"bucket"`, `"secret_key"`, `"ca_pem"`, `"access_key"`, `"region"`} {
		if strings.Contains(string(raw), absent) {
			t.Errorf("a share destination must not carry %s: an older agent must read it as before: %s", absent, raw)
		}
	}
	if smbReq.Dest.Kind != "" || smbReq.Dest.Server != "nas.example.lan" {
		t.Errorf("share request = %+v", smbReq.Dest)
	}
}

func TestAnS3DestinationWithoutItsSecretIsRefusedWithAClearMessage(t *testing.T) {
	f := newVBFixture(t)
	dest, _ := f.createS3Dest(t, "s3", s3Form("s3"))
	if err := f.a.keys.SetSecretCredentials(backupCredID(dest.ID), map[string]string{credRepoPassword: "x"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.a.requestForHost(dest.ID, f.host.ID); err == nil || !strings.Contains(err.Error(), "no secret key") {
		t.Errorf("err = %v", err)
	}
}

func TestOnlyAgentsThatKnowS3AreSentAnS3Destination(t *testing.T) {
	f := newVBFixture(t)
	s3, _ := f.createS3Dest(t, "s3", s3Form("s3"))
	smb, _ := f.createDest(t, "nas")

	for _, version := range []string{"0.9.1", "0.14.0", ""} {
		f.a.store.SetHostAgentVersion(f.host.ID, version)
		_, err := f.a.testDestination(t.Context(), s3.ID, f.host.ID)
		if err == nil || (version != "" && !strings.Contains(err.Error(), "needs agent 0.15.0")) {
			t.Errorf("agent %q: err = %v, want a refusal that says to update", version, err)
		}
		if len(f.agent.calls) != 0 {
			t.Fatalf("agent %q was sent something: %v", version, f.agent.calls)
		}
	}

	// a share still works with the same old agent
	f.a.store.SetHostAgentVersion(f.host.ID, "0.9.1")
	f.agent.replies = map[string][]byte{"backup_test": []byte(`{"mounted":true,"writable":true,"initialized":true}`)}
	if _, err := f.a.testDestination(t.Context(), smb.ID, f.host.ID); err != nil {
		t.Errorf("a share needs no new agent: %v", err)
	}
}

func TestTestingAnS3DestinationSaysWhatWasProved(t *testing.T) {
	f := newVBFixture(t)
	f.a.store.SetHostAgentVersion(f.host.ID, minAgentForS3)
	dest, _ := f.createS3Dest(t, "s3", s3Form("s3"))

	try := func(reply string) (string, error) {
		f.agent.replies = map[string][]byte{"backup_test": []byte(reply)}
		return f.a.testDestination(t.Context(), dest.ID, f.host.ID)
	}

	msg, err := try(`{"mounted":true,"writable":true,"initialized":true}`)
	if err != nil || !strings.Contains(msg, "initialized") || !strings.Contains(msg, "keys are accepted") || strings.Contains(msg, "share") {
		t.Errorf("ready: %q %v", msg, err)
	}
	if state, _ := f.a.repoState(dest.ID, f.host.ID); state != "ready" {
		t.Errorf("the repository state = %s", state)
	}
	msg, err = try(`{"mounted":true,"writable":true,"initialized":false,"message":"the bucket is reachable and the keys are accepted; the repository is not initialized yet"}`)
	if err != nil || !strings.Contains(msg, "no repository there yet") {
		t.Errorf("no repository yet: %q %v", msg, err)
	}
	if state, _ := f.a.repoState(dest.ID, f.host.ID); state != "missing" {
		t.Errorf("the repository state = %s", state)
	}
	for _, reason := range []string{"the endpoint refused the secret key (or the region is wrong)", "the bucket does not exist (initializing the repository creates it)"} {
		_, err = try(`{"mounted":true,"writable":true,"initialized":false,"message":"` + reason + `"}`)
		if err == nil || err.Error() != reason {
			t.Errorf("a failure is shown as the agent worded it: %v", err)
		}
	}

	// and the request the agent got was the S3 one
	last := f.agent.requests[len(f.agent.requests)-1]
	if last.Dest.Kind != "s3" || last.Dest.SecretKey != "the-s3-secret-key" {
		t.Errorf("request = %+v", last.Dest)
	}
}

func TestOnlyHostsThatCanReachABucketAreOfferedForTheTest(t *testing.T) {
	f := newVBFixture(t)
	f.a.tunnels.set(f.host.ID, &tunnelConn{})
	f.a.store.SetHostAgentVersion(f.host.ID, "0.14.0")
	if got := f.a.backupCapableHosts("s3"); len(got) != 0 {
		t.Errorf("an agent older than %s is not offered for S3: %v", minAgentForS3, got)
	}
	if got := f.a.backupCapableHosts("smb"); len(got) != 1 {
		t.Errorf("but it is for a share: %v", got)
	}
	f.a.store.SetHostAgentVersion(f.host.ID, minAgentForS3)
	if got := f.a.backupCapableHosts("s3"); len(got) != 1 {
		t.Errorf("hosts = %v", got)
	}
}
