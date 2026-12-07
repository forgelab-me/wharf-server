package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"

	"filippo.io/age"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// fakeBucket is an S3 endpoint in memory (path-style, bucket "wharf-backups").
type fakeBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    int
	failAll func() (int, string) // answer every request with this error
}

func newFakeBucket(t *testing.T) (*fakeBucket, string) {
	t.Helper()
	b := &fakeBucket{objects: map[string][]byte{}}
	srv := httptest.NewServer(http.HandlerFunc(b.serve))
	t.Cleanup(srv.Close)
	return b, srv.URL
}

func (b *fakeBucket) keys() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []string
	for k := range b.objects {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (b *fakeBucket) serve(w http.ResponseWriter, r *http.Request) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/") {
		http.Error(w, "unsigned", 403)
		return
	}
	if b.failAll != nil {
		if code, body := b.failAll(); code != 0 {
			w.WriteHeader(code)
			io.WriteString(w, body)
			return
		}
	}
	key := strings.TrimPrefix(r.URL.Path, "/wharf-backups/")
	switch {
	case r.Method == "PUT":
		data, _ := io.ReadAll(r.Body)
		b.objects[key] = data
		b.puts++
	case r.Method == "HEAD":
		data, ok := b.objects[key]
		if !ok {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
	case r.Method == "DELETE":
		delete(b.objects, key)
		w.WriteHeader(204)
	case r.Method == "GET":
		prefix := r.URL.Query().Get("prefix")
		var out strings.Builder
		out.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
		var ks []string
		for k := range b.objects {
			if strings.HasPrefix(k, prefix) {
				ks = append(ks, k)
			}
		}
		sort.Strings(ks)
		for _, k := range ks {
			fmt.Fprintf(&out, `<Contents><Key>%s</Key><Size>%d</Size></Contents>`, k, len(b.objects[k]))
		}
		out.WriteString(`</ListBucketResult>`)
		io.WriteString(w, out.String())
	}
}

// ctlFixture is a controller with a data directory, an S3 destination served by a
// fake bucket, and the scheduled backup not yet configured.
type ctlFixture struct {
	*vbFixture
	bucket *fakeBucket
	dest   store.BackupDestination
}

func newCtlFixture(t *testing.T) *ctlFixture {
	t.Helper()
	f := newVBFixture(t)
	f.a.dataDir = t.TempDir()
	id := filepath.Join(f.a.dataDir, "identity")
	if err := os.MkdirAll(id, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(id, "identity.cert.pem"), []byte("CERT"), 0o600)
	os.WriteFile(filepath.Join(id, "identity.key.pem"), []byte("KEY"), 0o600)

	bucket, endpoint := newFakeBucket(t)
	form := s3Form("bucket")
	form.Set("endpoint", endpoint)
	form.Set("bucket", "wharf-backups")
	form.Set("prefix", "prod")
	form.Set("access_key", "AKIAEXAMPLE")
	dest, _ := f.createS3Dest(t, "bucket", form)
	return &ctlFixture{vbFixture: f, bucket: bucket, dest: dest}
}

func scheduledForm(destID string) url.Values {
	return url.Values{"enabled": {"1"}, "destination_id": {destID}, "schedule": {"30 3 * * *"}, "keep_last": {"3"}}
}

// enable saves the scheduled backup through the real handler and returns the
// private key it showed.
func (c *ctlFixture) enable(t *testing.T, mutate func(url.Values)) string {
	t.Helper()
	form := scheduledForm(c.dest.ID)
	if mutate != nil {
		mutate(form)
	}
	w := postPath(c.a.saveScheduledBackupHandler, "/settings/backup/scheduled", form, nil)
	if w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Header().Get("Location"))
	}
	m := strings.Index(w.Body.String(), "AGE-SECRET-KEY-1")
	if m < 0 {
		t.Fatalf("the private key is shown once: %s", w.Body.String())
	}
	return w.Body.String()[m : m+len("AGE-SECRET-KEY-1")+58]
}

func TestSavingShowsThePrivateKeyOnceAndKeepsOnlyThePublicOne(t *testing.T) {
	c := newCtlFixture(t)
	priv := c.enable(t, nil)

	s, _ := c.a.store.GetControllerBackupSettings()
	if !s.Enabled || s.DestinationID != c.dest.ID || s.Schedule != "30 3 * * *" || s.KeepLast != 3 || !strings.HasPrefix(s.Recipient, "age1") {
		t.Fatalf("settings = %+v", s)
	}
	id, err := age.ParseX25519Identity(priv)
	if err != nil || id.Recipient().String() != s.Recipient {
		t.Fatalf("the shown key must be the private half of the stored public key: %v", err)
	}
	// nowhere does the private key live: not in the settings, not in the audit log, not in the page
	if strings.Contains(s.Recipient, "SECRET") {
		t.Error("the settings hold a secret")
	}
	entries, _ := c.a.store.ListAudit(10)
	var saw bool
	for _, e := range entries {
		if strings.Contains(e.Detail+e.Target, priv) || strings.Contains(e.Detail+e.Target, priv[len(priv)-20:]) {
			t.Errorf("the private key reached the audit log: %+v", e)
		}
		if e.Action == "backup.scheduled_settings" && strings.Contains(e.Detail, "key=generated") && strings.Contains(e.Detail, `destination="bucket"`) {
			saw = true
		}
	}
	if !saw {
		t.Errorf("audit = %+v", entries)
	}
	page := get(c.a.settingsBackupHandler, "/settings/backup", nil).Body.String()
	if strings.Contains(page, priv) || !strings.Contains(page, s.Recipient) || !strings.Contains(page, "30 3 * * *") {
		t.Error("the page shows the public key and never the private one")
	}

	// saving again keeps the key, shows nothing, and the schedule is live
	if len(c.a.cron.Entries()) != 1 {
		t.Errorf("cron entries = %d", len(c.a.cron.Entries()))
	}
	code, loc := call(c.a.saveScheduledBackupHandler, "/x", scheduledForm(c.dest.ID), nil)
	if code != 303 || redirectParam(t, loc, "error") != "" {
		t.Fatalf("second save: %d %s", code, loc)
	}
	if again, _ := c.a.store.GetControllerBackupSettings(); again.Recipient != s.Recipient {
		t.Error("a save without the new-key box must keep the key")
	}
	if len(c.a.cron.Entries()) != 1 {
		t.Errorf("saving twice must not schedule twice: %d", len(c.a.cron.Entries()))
	}

	// turning it off removes the schedule and keeps the key
	off := scheduledForm(c.dest.ID)
	off.Del("enabled")
	call(c.a.saveScheduledBackupHandler, "/x", off, nil)
	if len(c.a.cron.Entries()) != 0 {
		t.Errorf("a disabled backup leaves the scheduler: %d", len(c.a.cron.Entries()))
	}
	if s2, _ := c.a.store.GetControllerBackupSettings(); s2.Recipient != s.Recipient || s2.Enabled {
		t.Errorf("settings = %+v", s2)
	}
}

func TestANewKeyOrAPastedKeyReplacesTheRecipient(t *testing.T) {
	c := newCtlFixture(t)
	c.enable(t, nil)
	first, _ := c.a.store.GetControllerBackupSettings()

	form := scheduledForm(c.dest.ID)
	form.Set("new_key", "1")
	w := postPath(c.a.saveScheduledBackupHandler, "/x", form, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "AGE-SECRET-KEY-1") {
		t.Fatalf("a new pair is shown: %d", w.Code)
	}
	second, _ := c.a.store.GetControllerBackupSettings()
	if second.Recipient == first.Recipient {
		t.Error("the recipient must change")
	}

	own, _ := age.GenerateX25519Identity()
	form = scheduledForm(c.dest.ID)
	form.Set("recipient", own.Recipient().String())
	code, _ := call(c.a.saveScheduledBackupHandler, "/x", form, nil)
	if code != 303 {
		t.Fatalf("a pasted public key shows nothing: %d", code)
	}
	if third, _ := c.a.store.GetControllerBackupSettings(); third.Recipient != own.Recipient().String() {
		t.Errorf("recipient = %q", third.Recipient)
	}

	form.Set("recipient", "AGE-SECRET-KEY-1NOTAPUBLICKEY")
	if _, loc := call(c.a.saveScheduledBackupHandler, "/x", form, nil); redirectParam(t, loc, "error") == "" {
		t.Error("a private key in the public key field must be refused")
	}
}

func TestSavingRefusesWhatCannotWork(t *testing.T) {
	c := newCtlFixture(t)
	smb, _ := c.createDest(t, "nas")
	for name, mutate := range map[string]func(url.Values){
		"a SMB share":              func(v url.Values) { v.Set("destination_id", smb.ID) },
		"an unknown one":           func(v url.Values) { v.Set("destination_id", "nope") },
		"no destination":           func(v url.Values) { v.Set("destination_id", "") },
		"a bad cron":               func(v url.Values) { v.Set("schedule", "every night") },
		"no schedule":              func(v url.Values) { v.Set("schedule", "") },
		"a negative keep":          func(v url.Values) { v.Set("keep_last", "-1") },
		"a huge keep":              func(v url.Values) { v.Set("keep_last", "99999") },
		"a keep that is no number": func(v url.Values) { v.Set("keep_last", "many") },
	} {
		form := scheduledForm(c.dest.ID)
		mutate(form)
		code, loc := call(c.a.saveScheduledBackupHandler, "/x", form, nil)
		if code != 303 || redirectParam(t, loc, "error") == "" {
			t.Errorf("%s: %d %s", name, code, loc)
		}
	}
	if s, _ := c.a.store.GetControllerBackupSettings(); s.Enabled || s.Recipient != "" {
		t.Errorf("a refused save changed nothing: %+v", s)
	}
	if len(c.a.cron.Entries()) != 0 {
		t.Error("nothing scheduled")
	}
}

func TestARunUploadsAnArchiveOnlyThePrivateKeyOpens(t *testing.T) {
	c := newCtlFixture(t)
	priv := c.enable(t, nil)

	run, err := c.a.runControllerBackup("manual", "admin")
	if err != nil || run.Status != "success" {
		t.Fatalf("run = %+v %v", run, err)
	}
	keys := c.bucket.keys()
	if len(keys) != 1 || keys[0] != run.ObjectKey || !strings.HasPrefix(keys[0], "prod/controller-backups/wharf-controller-") || !strings.HasSuffix(keys[0], ".tar.gz.age") {
		t.Fatalf("keys = %v, run key %q", keys, run.ObjectKey)
	}
	payload := c.bucket.objects[keys[0]]
	if run.Size != int64(len(payload)) {
		t.Errorf("size %d, uploaded %d", run.Size, len(payload))
	}
	if strings.Contains(string(payload), "SQLite format") || strings.Contains(string(payload), "CERT") {
		t.Fatal("the archive must not be readable in the bucket")
	}

	// the private key opens it, and what it opens is a complete, restorable backup
	archive, err := decryptBackup(payload, priv)
	if err != nil {
		t.Fatalf("decrypt with the private key: %v", err)
	}
	staging := t.TempDir()
	if err := stageRestore(staging, archive); err != nil {
		t.Fatalf("the archive is not restorable: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(staging, "restore-pending", "identity", "identity.cert.pem")); string(b) != "CERT" {
		t.Errorf("identity cert = %q", b)
	}
	// a wrong key, and a passphrase, do not
	other, _ := age.GenerateX25519Identity()
	if _, err := decryptBackup(payload, other.String()); err == nil {
		t.Error("another private key must not open it")
	}
	if _, err := decryptBackup(payload, "hunter2"); err == nil {
		t.Error("a passphrase must not open it")
	}

	// recorded, and the history page lists it without the key
	runs, _ := c.a.store.ListControllerBackupRuns(5)
	if len(runs) != 1 || runs[0].Status != "success" || runs[0].ObjectKey != run.ObjectKey || runs[0].Trigger != "manual" {
		t.Fatalf("runs = %+v", runs)
	}
	page := get(c.a.settingsBackupHandler, "/settings/backup", nil).Body.String()
	if !strings.Contains(page, run.ObjectKey) || strings.Contains(page, priv) {
		t.Error("the history shows the object, never a key")
	}
}

func TestADownloadedBackupStillOpensWithItsPassphrase(t *testing.T) {
	archive := []byte("hello")
	enc, err := encryptBackup(archive, "correct horse")
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decryptBackup(enc, "correct horse"); err != nil || string(got) != "hello" {
		t.Errorf("passphrase round trip: %q %v", got, err)
	}
	if _, err := encryptBackupTo(archive, "not a key"); err == nil {
		t.Error("an invalid recipient must be refused")
	}
}

func TestRetentionRemovesOnlyOlderBackupsThisFeatureWrote(t *testing.T) {
	c := newCtlFixture(t)
	c.enable(t, func(v url.Values) { v.Set("keep_last", "2") })
	for _, k := range []string{
		"prod/controller-backups/wharf-controller-20260101-030000.tar.gz.age",
		"prod/controller-backups/wharf-controller-20260102-030000.tar.gz.age",
		"prod/controller-backups/wharf-controller-20260103-030000.tar.gz.age",
		"prod/controller-backups/notes.txt",                                       // not ours
		"prod/controller-backups/wharf-controller-manual-copy.tar.gz.age",         // not ours either
		"prod/0123456789abcdef/config",                                            // a host's restic repository
		"prod/controller-backups/sub/wharf-controller-20260101-030000.tar.gz.age", // deeper: not ours
	} {
		c.bucket.objects[k] = []byte("x")
	}

	run, err := c.a.runControllerBackup("schedule", "backup-schedule")
	if err != nil || run.Status != "success" {
		t.Fatalf("run = %+v %v", run, err)
	}
	got := strings.Join(c.bucket.keys(), "\n")
	for _, gone := range []string{"20260101-030000.tar.gz.age\n", "20260102-030000.tar.gz.age\n"} {
		if strings.Contains(got+"\n", "controller-backups/wharf-controller-"+gone) {
			t.Errorf("%s should have been removed:\n%s", gone, got)
		}
	}
	for _, kept := range []string{"wharf-controller-20260103-030000", "notes.txt", "wharf-controller-manual-copy", "prod/0123456789abcdef/config", "sub/wharf-controller-20260101", run.ObjectKey} {
		if !strings.Contains(got, kept) {
			t.Errorf("%s must be untouched:\n%s", kept, got)
		}
	}
	if !strings.Contains(run.Message, "removed 2 older") {
		t.Errorf("message = %q", run.Message)
	}
	// 0 keeps everything
	s, _ := c.a.store.GetControllerBackupSettings()
	s.KeepLast = 0
	c.a.store.SetControllerBackupSettings(s)
	before := len(c.bucket.keys())
	c.bucket.objects["prod/controller-backups/wharf-controller-20250101-030000.tar.gz.age"] = []byte("x")
	if _, err := c.a.runControllerBackup("manual", "admin"); err != nil {
		t.Fatal(err)
	}
	if len(c.bucket.keys()) < before+1 {
		t.Error("keep 0 removes nothing")
	}
}

func TestAFailedUploadIsRecordedExplainedAndNeverEchoesAKey(t *testing.T) {
	c := newCtlFixture(t)
	c.enable(t, nil)
	c.bucket.failAll = func() (int, string) {
		return 403, `<Error><Code>SignatureDoesNotMatch</Code><Message>the signature for the-s3-secret-key did not match</Message></Error>`
	}
	run, err := c.a.runControllerBackup("schedule", "backup-schedule")
	if err == nil || run.Status != "error" {
		t.Fatalf("run = %+v %v", run, err)
	}
	for _, text := range []string{err.Error(), run.Message} {
		if !strings.Contains(text, "refused the secret key") || strings.Contains(text, "the-s3-secret-key") {
			t.Errorf("message = %q", text)
		}
	}
	runs, _ := c.a.store.ListControllerBackupRuns(5)
	if len(runs) != 1 || runs[0].Status != "error" || runs[0].FinishedAt == "" {
		t.Errorf("runs = %+v", runs)
	}
	if len(c.bucket.keys()) != 0 {
		t.Error("nothing was written")
	}
}

func TestARunNeedsAKeyAndADestinationAndNeverOverlaps(t *testing.T) {
	c := newCtlFixture(t)
	if _, err := c.a.runControllerBackup("manual", "admin"); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Errorf("an unconfigured backup: %v", err)
	}
	if runs, _ := c.a.store.ListControllerBackupRuns(5); len(runs) != 1 || runs[0].Status != "error" {
		t.Errorf("the refusal is in the history: %+v", runs)
	}

	c.enable(t, nil)
	st := c.a.ctlBk()
	st.running.Lock()
	if _, err := c.a.runControllerBackup("manual", "admin"); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("an overlapping run: %v", err)
	}
	st.running.Unlock()
	if _, err := c.a.runControllerBackup("manual", "admin"); err != nil {
		t.Errorf("after the first finished: %v", err)
	}

	// a destination turned into a share's, or removed, is said plainly
	c.a.store.DeleteBackupDestination(c.dest.ID)
	if _, err := c.a.runControllerBackup("manual", "admin"); err == nil || !strings.Contains(err.Error(), "no longer exists") {
		t.Errorf("a removed destination: %v", err)
	}
}

func TestTheDestinationTestWritesAndRemovesAProbe(t *testing.T) {
	c := newCtlFixture(t)
	msg, err := c.a.testControllerBackupDestination(c.dest.ID)
	if err != nil || !strings.Contains(msg, "can write there") {
		t.Fatalf("test = %q %v", msg, err)
	}
	if c.bucket.puts != 1 || len(c.bucket.keys()) != 0 {
		t.Errorf("puts %d, left %v: the probe is written, then removed", c.bucket.puts, c.bucket.keys())
	}
	c.bucket.failAll = func() (int, string) { return 403, `<Error><Code>AccessDenied</Code></Error>` }
	if _, err := c.a.testControllerBackupDestination(c.dest.ID); err == nil || !strings.Contains(err.Error(), "not allowed to write") {
		t.Errorf("a read-only key: %v", err)
	}
	smb, _ := c.createDest(t, "nas")
	if _, err := c.a.testControllerBackupDestination(smb.ID); err == nil || !strings.Contains(err.Error(), "S3 destination") {
		t.Errorf("a share: %v", err)
	}
}

func TestInterruptedRunsAreMarkedAtStartup(t *testing.T) {
	c := newCtlFixture(t)
	c.a.store.CreateControllerBackupRun(store.ControllerBackupRun{ID: "left", Trigger: "schedule"})
	if err := startControllerBackup(c.a); err != nil {
		t.Fatal(err)
	}
	runs, _ := c.a.store.ListControllerBackupRuns(5)
	if len(runs) != 1 || runs[0].Status != "error" || !strings.Contains(runs[0].Message, "restarted") {
		t.Errorf("runs = %+v", runs)
	}
}

func TestObjectNamesSortByTime(t *testing.T) {
	cfg := map[string]string{"prefix": "a/b"}
	if got := controllerBackupPrefix(cfg); got != "a/b/controller-backups/" {
		t.Errorf("prefix = %q", got)
	}
	if got := controllerBackupPrefix(map[string]string{}); got != "controller-backups/" {
		t.Errorf("no prefix = %q", got)
	}
	if !controllerBackupNameRe.MatchString("wharf-controller-20261206-033000.tar.gz.age") || controllerBackupNameRe.MatchString("wharf-controller-x.tar.gz.age") {
		t.Error("name pattern")
	}
}
