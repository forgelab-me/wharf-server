package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"filippo.io/age"
	"github.com/forgelab-me/wharf-server/internal/s3client"
	"github.com/forgelab-me/wharf-server/internal/store"
	"github.com/robfig/cron/v3"
)

// The scheduled backup of the controller itself, to an S3 destination. The same
// archive as Settings → Backup & Restore (both databases and the identity), taken
// on a cron schedule, encrypted to an age public key and written to the bucket by
// the controller, which needs no mount for that: it is the one component that
// talks to S3 itself (internal/s3client), because it has no agent to do it.
//
// The archive holds every secret and private key, so it is never sent in clear and
// the controller holds nothing that can read it back: only the public half of the
// key stays here, the private half is shown once.

// controllerBackupState holds the live schedule and keeps two runs from overlapping.
type controllerBackupState struct {
	running sync.Mutex
	mu      sync.Mutex // guards entry
	entry   cron.EntryID
	has     bool
}

func (a *app) ctlBk() *controllerBackupState {
	a.ctlBackupOnce.Do(func() { a.ctlBackup = &controllerBackupState{} })
	return a.ctlBackup
}

const (
	controllerBackupFolder = "controller-backups"
	controllerBackupWait   = 15 * time.Minute
	maxKeepLast            = 3650
)

var controllerBackupNameRe = regexp.MustCompile(`^wharf-controller-\d{8}-\d{6}\.tar\.gz\.age$`)

// controllerBackupPrefix is where the archives go inside the destination's bucket:
// next to the hosts' restic repositories, in a folder of their own that no host id
// can be called.
func controllerBackupPrefix(cfg map[string]string) string {
	if p := cfg["prefix"]; p != "" {
		return path.Join(p, controllerBackupFolder) + "/"
	}
	return controllerBackupFolder + "/"
}

func controllerBackupObject(cfg map[string]string, at time.Time) string {
	return controllerBackupPrefix(cfg) + "wharf-controller-" + at.UTC().Format("20060102-150405") + ".tar.gz.age"
}

// s3ClientFor builds the client of an S3 destination, with its secret key from the key store.
func (a *app) s3ClientFor(destID string) (*s3client.Client, store.BackupDestination, error) {
	dest, err := a.store.GetBackupDestination(destID)
	if err != nil {
		return nil, dest, errors.New("the destination no longer exists")
	}
	if dest.Type != destTypeS3 {
		return nil, dest, errors.New("a scheduled controller backup needs an S3 destination: the controller writes to it itself, and cannot mount a SMB share")
	}
	creds, err := a.keys.SecretCredentials(backupCredID(destID))
	if err != nil {
		return nil, dest, err
	}
	if creds[credS3Secret] == "" {
		return nil, dest, errors.New("this destination has no secret key stored: edit it and set one")
	}
	cfg := dest.Config
	c, err := s3client.New(s3client.Config{Endpoint: cfg["endpoint"], Bucket: cfg["bucket"], Region: cfg["region"],
		AccessKey: cfg["access_key"], SecretKey: creds[credS3Secret], CAPEM: cfg["ca_pem"]})
	if err != nil {
		return nil, dest, err
	}
	return c, dest, nil
}

// runControllerBackup takes, encrypts and uploads one backup, then applies the
// retention. The run is recorded whatever happens, and a failure is notified.
func (a *app) runControllerBackup(trigger, actor string) (store.ControllerBackupRun, error) {
	st := a.ctlBk()
	if !st.running.TryLock() {
		return store.ControllerBackupRun{}, errors.New("a backup of the controller is already running")
	}
	defer st.running.Unlock()

	settings, err := a.store.GetControllerBackupSettings()
	if err != nil {
		return store.ControllerBackupRun{}, err
	}
	id, err := randomHex(8)
	if err != nil {
		return store.ControllerBackupRun{}, err
	}
	run := store.ControllerBackupRun{ID: id, Trigger: trigger, Actor: actor, Status: "running"}
	if err := a.store.CreateControllerBackupRun(run); err != nil {
		return run, err
	}
	fail := func(err error) (store.ControllerBackupRun, error) {
		msg := clip(err.Error(), 1000)
		if ferr := a.store.FinishControllerBackupRun(run.ID, "error", "", 0, msg); ferr != nil {
			log.Println("controller backup:", ferr)
		}
		run.Status, run.Message = "error", msg
		a.notify("Wharf: the backup of the controller failed — " + truncateForNotify(msg))
		return run, err
	}

	if settings.DestinationID == "" || settings.Recipient == "" {
		return fail(errors.New("the scheduled backup is not set up: pick a destination and an encryption key"))
	}
	client, dest, err := a.s3ClientFor(settings.DestinationID)
	if err != nil {
		return fail(err)
	}
	archive, err := a.buildControllerArchive()
	if err != nil {
		return fail(fmt.Errorf("could not take the snapshot: %w", err))
	}
	payload, err := encryptBackupTo(archive, settings.Recipient)
	if err != nil {
		return fail(err)
	}
	if len(payload) > maxBackupUploadSize {
		// the restore form refuses a larger file: better to say so now than on the day it is needed
		return fail(fmt.Errorf("the backup is %d MiB, more than the 200 MiB this controller can restore", len(payload)>>20))
	}

	ctx, cancel := context.WithTimeout(context.Background(), controllerBackupWait)
	defer cancel()
	key := controllerBackupObject(dest.Config, time.Now())
	if err := client.Put(ctx, key, payload); err != nil {
		return fail(fmt.Errorf("upload failed: %s", s3client.Explain(err)))
	}
	size, err := client.Head(ctx, key)
	if err != nil {
		return fail(fmt.Errorf("the upload could not be checked: %s", s3client.Explain(err)))
	}
	if size != int64(len(payload)) {
		return fail(fmt.Errorf("the destination holds %d bytes where %d were sent: the copy is not usable", size, len(payload)))
	}

	message := ""
	if removed, err := applyControllerBackupRetention(ctx, client, dest.Config, settings.KeepLast, key); err != nil {
		message = "uploaded, but the retention could not be applied: " + s3client.Explain(err)
	} else if removed > 0 {
		message = fmt.Sprintf("removed %d older backup(s)", removed)
	}
	if err := a.store.FinishControllerBackupRun(run.ID, "success", key, size, message); err != nil {
		log.Println("controller backup:", err)
	}
	run.Status, run.ObjectKey, run.Size, run.Message = "success", key, size, message
	return run, nil
}

// applyControllerBackupRetention keeps the newest `keep` archives of this folder
// and removes the others. Only names this feature writes are ever candidates, and
// the archive just uploaded never is. keep 0 keeps everything.
func applyControllerBackupRetention(ctx context.Context, c *s3client.Client, cfg map[string]string, keep int, justUploaded string) (int, error) {
	if keep <= 0 {
		return 0, nil
	}
	prefix := controllerBackupPrefix(cfg)
	objs, err := c.List(ctx, prefix)
	if err != nil {
		return 0, err
	}
	var ours []string
	for _, o := range objs {
		if controllerBackupNameRe.MatchString(strings.TrimPrefix(o.Key, prefix)) {
			ours = append(ours, o.Key)
		}
	}
	sort.Strings(ours) // the name carries the UTC time: oldest first
	removed := 0
	for len(ours)-removed > keep {
		victim := ours[removed]
		if victim == justUploaded {
			break
		}
		if err := c.Delete(ctx, victim); err != nil {
			return removed, err
		}
		removed++
	}
	return removed, nil
}

// testControllerBackupDestination writes a small object where the archives go and
// removes it: the proof of write access that a restic repository's read-only test
// cannot give.
func (a *app) testControllerBackupDestination(destID string) (string, error) {
	client, dest, err := a.s3ClientFor(destID)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	key := controllerBackupPrefix(dest.Config) + ".wharf-probe"
	if err := client.Put(ctx, key, []byte("wharf")); err != nil {
		return "", errors.New(s3client.Explain(err))
	}
	if err := client.Delete(ctx, key); err != nil {
		return "", fmt.Errorf("the probe was written but could not be removed: %s", s3client.Explain(err))
	}
	return "The bucket accepted and removed a test object under " + controllerBackupPrefix(dest.Config) + ": the controller can write there.", nil
}

// ---- schedule

// registerControllerBackup (re-)adds the cron entry when the backup is on.
func registerControllerBackup(a *app) error {
	st := a.ctlBk()
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.has {
		a.cron.Remove(st.entry)
		st.has = false
	}
	s, err := a.store.GetControllerBackupSettings()
	if err != nil {
		return err
	}
	if !s.Enabled || s.Schedule == "" {
		return nil
	}
	id, err := a.cron.AddFunc(s.Schedule, func() { runScheduledControllerBackup(a) })
	if err != nil {
		return fmt.Errorf("register the schedule %q of the controller backup: %w", s.Schedule, err)
	}
	st.entry, st.has = id, true
	return nil
}

func runScheduledControllerBackup(a *app) {
	run, err := a.runControllerBackup("schedule", "backup-schedule")
	if err != nil {
		log.Printf("controller backup: scheduled run failed: %v", err)
	}
	if run.ID != "" {
		a.auditSystem("backup-schedule", "backup.scheduled_run", "controller", describeControllerRun(run))
	}
}

func describeControllerRun(r store.ControllerBackupRun) string {
	if r.Status == "success" {
		return fmt.Sprintf("%s, %d bytes, encrypted to the configured key", r.ObjectKey, r.Size)
	}
	return "failed: " + r.Message
}

// startControllerBackup is called at startup: it schedules the backup, and gives
// up on a run that a restart interrupted.
func startControllerBackup(a *app) error {
	if n, err := a.store.FailRunningControllerBackupRuns("the controller restarted while this backup was running"); err != nil {
		log.Println("controller backup:", err)
	} else if n > 0 {
		log.Printf("controller backup: %d interrupted run(s) marked as failed", n)
	}
	return registerControllerBackup(a)
}

// ---- pages

type controllerBackupRunView struct {
	ID, When, Trigger, Status, ObjectKey, Size, Message string
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return strconv.FormatInt(n, 10) + " B"
}

// scheduledBackupView is what Settings → Backup & Restore shows of the scheduled backup.
func (a *app) scheduledBackupView() map[string]any {
	settings, _ := a.store.GetControllerBackupSettings()
	dests, _ := a.store.ListBackupDestinations()
	var s3 []hostChoice
	destName := ""
	for _, d := range dests {
		if d.Type == destTypeS3 {
			s3 = append(s3, hostChoice{ID: d.ID, Name: d.Name})
		}
		if d.ID == settings.DestinationID {
			destName = d.Name
		}
	}
	runs, _ := a.store.ListControllerBackupRuns(10)
	views := make([]controllerBackupRunView, 0, len(runs))
	for _, r := range runs {
		v := controllerBackupRunView{ID: r.ID, When: r.StartedAt, Trigger: r.Trigger, Status: r.Status, ObjectKey: r.ObjectKey, Message: r.Message}
		if r.Size > 0 {
			v.Size = humanBytes(r.Size)
		}
		views = append(views, v)
	}
	return map[string]any{"Settings": settings, "S3Dests": s3, "DestName": destName, "HasKey": settings.Recipient != "", "Runs": views}
}

func (a *app) saveScheduledBackupHandler(w http.ResponseWriter, r *http.Request) {
	back := "/settings/backup"
	cur, err := a.store.GetControllerBackupSettings()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	next := cur
	next.Enabled = r.FormValue("enabled") == "1"
	next.DestinationID = r.FormValue("destination_id")
	next.Schedule = strings.TrimSpace(r.FormValue("schedule"))
	keep, kerr := strconv.Atoi(strings.TrimSpace(r.FormValue("keep_last")))
	if kerr != nil || keep < 0 || keep > maxKeepLast {
		redirectWithError(w, r, back, fmt.Sprintf("keep a number of backups between 0 (all of them) and %d", maxKeepLast))
		return
	}
	next.KeepLast = keep

	destName := ""
	if next.DestinationID != "" {
		d, err := a.store.GetBackupDestination(next.DestinationID)
		if err != nil {
			redirectWithError(w, r, back, "that destination no longer exists")
			return
		}
		if d.Type != destTypeS3 {
			redirectWithError(w, r, back, "pick an S3 destination: the controller writes to it itself, and cannot mount a SMB share")
			return
		}
		destName = d.Name
	}
	if next.Schedule != "" {
		if _, err := cronParser.Parse(next.Schedule); err != nil {
			redirectWithError(w, r, back, "the schedule is not a valid 5-field cron expression")
			return
		}
	}
	if next.Enabled && (next.DestinationID == "" || next.Schedule == "") {
		redirectWithError(w, r, back, "pick a destination and a schedule to turn the scheduled backup on")
		return
	}

	// the encryption key: keep the current one, use a public key the admin gives, or make a pair
	var privateKey, keyAction string
	pasted := strings.TrimSpace(r.FormValue("recipient"))
	switch {
	case pasted != "":
		if _, err := age.ParseX25519Recipient(pasted); err != nil {
			redirectWithError(w, r, back, "that is not an age public key (it starts with age1)")
			return
		}
		next.Recipient, keyAction = pasted, "provided"
	case r.FormValue("new_key") == "1" || (next.Enabled && next.Recipient == ""):
		id, err := age.GenerateX25519Identity()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		next.Recipient, privateKey, keyAction = id.Recipient().String(), id.String(), "generated"
	default:
		keyAction = "kept"
	}

	if err := a.store.SetControllerBackupSettings(next); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := registerControllerBackup(a); err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	a.audit(r, "backup.scheduled_settings", "controller", fmt.Sprintf("enabled=%v destination=%q schedule=%q keep=%d key=%s",
		next.Enabled, destName, next.Schedule, next.KeepLast, keyAction))

	if privateKey != "" {
		// shown here once, in this response and not in a redirect URL; nothing keeps it
		render(w, r, "layout", "controller_backup_key.html", map[string]any{
			"Title": "Encryption key", "Nav": "backup", "PrivateKey": privateKey, "Recipient": next.Recipient,
		})
		return
	}
	redirectWithSavedMessage(w, r, back, "Scheduled backup saved")
}

func (a *app) runScheduledBackupNowHandler(w http.ResponseWriter, r *http.Request) {
	back := "/settings/backup"
	run, err := a.runControllerBackup("manual", usernameFromContext(r.Context()))
	if run.ID != "" {
		a.audit(r, "backup.scheduled_run", "controller", describeControllerRun(run))
	}
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	msg := "Backup written to " + run.ObjectKey
	if run.Message != "" {
		msg += " (" + run.Message + ")"
	}
	redirectWithSavedMessage(w, r, back, msg)
}

func (a *app) testScheduledBackupHandler(w http.ResponseWriter, r *http.Request) {
	back := "/settings/backup"
	destID := r.FormValue("destination_id")
	if destID == "" {
		s, _ := a.store.GetControllerBackupSettings()
		destID = s.DestinationID
	}
	if destID == "" {
		redirectWithError(w, r, back, "pick a destination first")
		return
	}
	msg, err := a.testControllerBackupDestination(destID)
	a.audit(r, "backup.scheduled_test", "controller", map[bool]string{true: "ok", false: "failed"}[err == nil])
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	redirectWithSavedMessage(w, r, back, msg)
}
