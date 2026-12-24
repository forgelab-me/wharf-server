package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// Browsing a snapshot of a volume backup: the files of a volume as they were when
// a snapshot was taken, listed by the agent that holds the repository's keys and
// sent back one file, or one folder as an archive, at a time. Nothing is
// restored and nothing is written: the repository is only read.
//
// The data goes agent → controller → browser as a stream: the controller keeps
// no copy, and the person never gets more than the one file or folder they asked
// for. The agent opens its own HTTPS request to the controller (it already does
// so to report a run), because the tunnel carries commands, not gigabytes.

// maxBrowseDownload cuts a single download: a folder bigger than this is
// restored into a volume, not sent through a browser.
var maxBrowseDownload int64 = 4 << 30 // a variable only so a test can lower it

// ---- the rendezvous between the browser's request and the agent's

type downloadSource struct {
	body io.Reader
	msg  string       // why there is no stream, when set
	done chan<- error // the browser's request tells the agent's how the copy ended
}

type pendingDownload struct {
	hostID string
	ch     chan downloadSource
}

// downloadRegistry holds the downloads that are waiting for their agent. An
// identifier is used once, and is only good for the host it was made for.
type downloadRegistry struct {
	mu sync.Mutex
	m  map[string]*pendingDownload
}

func (r *downloadRegistry) add(hostID string) (string, *pendingDownload, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", nil, err
	}
	id := "dl" + hex.EncodeToString(b[:])
	p := &pendingDownload{hostID: hostID, ch: make(chan downloadSource, 1)}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]*pendingDownload{}
	}
	r.m[id] = p
	return id, p, nil
}

// take removes and returns the download: the second call for an id finds nothing.
func (r *downloadRegistry) take(id string) (*pendingDownload, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p, ok := r.m[id]
	delete(r.m, id)
	return p, ok
}

func (r *downloadRegistry) drop(id string) {
	r.mu.Lock()
	delete(r.m, id)
	r.mu.Unlock()
}

// deliverDownload hands the agent's stream (or its message) to the browser's
// request and waits until that request has finished with it: the stream is the
// body of the agent's request, which must stay open until then.
func (a *app) deliverDownload(ctx context.Context, id, hostID string, body io.Reader, msg string) error {
	p, ok := a.downloads.take(id)
	if !ok {
		return errUnknownDownload
	}
	if p.hostID != hostID {
		return errWrongHost
	}
	done := make(chan error, 1)
	p.ch <- downloadSource{body: body, msg: msg, done: done}
	select {
	case <-done:
	case <-ctx.Done():
	}
	return nil
}

var (
	errUnknownDownload = errors.New("unknown download")
	errWrongHost       = errors.New("this download belongs to another host")
)

// backupDownloadFromAgentHandler serves POST /agent/backup-downloads/{id}: the
// agent sends the bytes of a file or a folder, or says why it cannot.
func (a *app) backupDownloadFromAgentHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	a.downloads.mu.Lock()
	p, ok := a.downloads.m[id]
	a.downloads.mu.Unlock()
	if !ok {
		http.Error(w, errUnknownDownload.Error(), http.StatusNotFound)
		return
	}
	if err := verifyCaller(r, a.store, p.hostID); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	msg := ""
	if raw := r.Header.Get("X-Wharf-Error"); raw != "" {
		msg, _ = url.QueryUnescape(raw)
		msg = clip(strings.TrimSpace(msg), 600)
		if msg == "" {
			msg = "the agent could not read the snapshot"
		}
	}
	if err := a.deliverDownload(r.Context(), id, p.hostID, r.Body, msg); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// ---- the page

type browseCrumb struct{ Name, Path string }

type browseRow struct {
	Name, Type, Size, Time, Mode string
	Path                         string
	IsDir, IsFile                bool
}

type browseListing struct {
	Path    string `json:"path"`
	Entries []struct {
		Name string `json:"name"`
		Type string `json:"type"`
		Size int64  `json:"size"`
		Time string `json:"mtime"`
		Mode string `json:"mode"`
	} `json:"entries"`
	Total     int  `json:"total"`
	Truncated bool `json:"truncated"`
}

// cleanSnapshotPath: an absolute path inside the volume, "/" for its root. The
// agent checks it again; this one keeps a link from ever being built with ..
func cleanSnapshotPath(p string) (string, error) {
	if p == "" {
		return "/", nil
	}
	if len(p) > 1024 || !strings.HasPrefix(p, "/") {
		return "", errors.New("invalid path")
	}
	for _, r := range p {
		if r < ' ' || r == 0x7f {
			return "", errors.New("invalid path")
		}
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == ".." {
			return "", errors.New("invalid path")
		}
	}
	return path.Clean(p), nil
}

func browseURL(jobID, volume, snapshot, p string) string {
	q := url.Values{"volume": {volume}}
	if snapshot != "" {
		q.Set("snapshot", snapshot)
	}
	if p != "" && p != "/" {
		q.Set("path", p)
	}
	return "/backups/jobs/" + jobID + "/browse?" + q.Encode()
}

func crumbsFor(volume, p string) []browseCrumb {
	out := []browseCrumb{{Name: volume, Path: "/"}}
	cur := ""
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		if seg == "" {
			continue
		}
		cur += "/" + seg
		out = append(out, browseCrumb{Name: seg, Path: cur})
	}
	return out
}

// volumeBackupBrowseHandler serves GET /backups/jobs/{id}/browse: a folder of one
// volume in one snapshot.
func (a *app) volumeBackupBrowseHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	volumes := a.restorableVolumes(job)
	volume := r.URL.Query().Get("volume")
	if volume == "" && len(volumes) > 0 {
		volume = volumes[0]
	}
	if !slices.Contains(volumes, volume) {
		http.NotFound(w, r)
		return
	}
	p, perr := cleanSnapshotPath(r.URL.Query().Get("path"))
	if perr != nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{"Title": "Browse " + volume, "Nav": "backups", "Job": job, "Volume": volume, "Volumes": volumes,
		"Path": p, "Crumbs": crumbsFor(volume, p)}

	err = a.loadBrowse(r.Context(), job, volume, p, r.URL.Query().Get("snapshot"), data)
	if err != nil {
		data["LoadError"] = err.Error()
	}
	render(w, r, "layout", "volume_backup_browse.html", data)
}

func (a *app) loadBrowse(ctx context.Context, job store.BackupJob, volume, p, wanted string, data map[string]any) error {
	h, err := a.store.GetHost(job.HostID)
	if err != nil {
		return errors.New("that host no longer exists")
	}
	if agentCannotBrowse(h.AgentVersion) {
		return errors.New(agentTooOldForBrowse(h.AgentVersion))
	}
	req, err := a.requestForHost(job.DestinationID, job.HostID)
	if err != nil {
		return err
	}
	tc, err := a.connectedAgent(job.HostID, req.Dest.Kind)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, backupQuickWait+10*time.Second)
	defer cancel()

	req.Volume = volume
	raw, err := tc.backupCommand(ctx, "backup_snapshots", req)
	if err != nil {
		return err
	}
	snaps, err := parseSnapshotList(raw)
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		return errors.New("no snapshot of this volume yet")
	}
	sort.Slice(snaps, func(i, j int) bool { return snaps[i].Time > snaps[j].Time })
	chosen := snaps[0]
	if wanted != "" {
		found := false
		for _, s := range snaps {
			if s.ID == wanted {
				chosen, found = s, true
				break
			}
		}
		if !found {
			return errors.New("that snapshot is not one of this volume's snapshots on this host")
		}
	}
	type snapRow struct {
		ID, ShortID, Time string
		Selected          bool
	}
	rows := make([]snapRow, 0, len(snaps))
	for _, s := range snaps {
		rows = append(rows, snapRow{ID: s.ID, ShortID: s.ShortID, Time: snapshotTime(s.Time), Selected: s.ID == chosen.ID})
	}
	data["Snapshots"], data["Snapshot"], data["SnapshotShort"] = rows, chosen.ID, chosen.ShortID

	req.Snapshot, req.Path = chosen.ID, p
	raw, err = tc.backupCommand(ctx, "backup_ls", req)
	if err != nil {
		return err
	}
	var list browseListing
	if err := json.Unmarshal(raw, &list); err != nil {
		return errors.New("the agent answered something unexpected")
	}
	out := make([]browseRow, 0, len(list.Entries))
	for _, e := range list.Entries {
		row := browseRow{Name: e.Name, Type: e.Type, Mode: e.Mode, Path: path.Join(p, e.Name),
			IsDir: e.Type == "dir", IsFile: e.Type == "file"}
		if row.IsFile {
			row.Size = humanSize(e.Size)
		}
		if e.Time != "" {
			row.Time = snapshotTime(e.Time)
		}
		out = append(out, row)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].IsDir != out[j].IsDir {
			return out[i].IsDir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	data["Rows"], data["Total"], data["Truncated"] = out, list.Total, list.Truncated
	data["Parent"] = ""
	if p != "/" {
		data["Parent"] = browseURL(job.ID, volume, chosen.ID, path.Dir(p))
	}
	data["BrowseBase"] = "/backups/jobs/" + job.ID + "/browse"
	return nil
}

// ---- the download

func downloadFileName(volume, snapshot, p, archive string) string {
	base := path.Base(p)
	if p == "/" || base == "." || base == "" {
		base = volume + "-" + snapshot
	}
	clean := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '"' || r == '\\' || r == '/' {
			return '_'
		}
		return r
	}, base)
	if archive != "" {
		clean += "." + archive
	}
	return clean
}

// volumeBackupDownloadHandler serves POST /backups/jobs/{id}/browse/download.
func (a *app) volumeBackupDownloadHandler(w http.ResponseWriter, r *http.Request) {
	job, err := a.store.GetBackupJob(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	volume := r.FormValue("volume")
	snapshot := r.FormValue("snapshot")
	archive := r.FormValue("archive")
	p, perr := cleanSnapshotPath(r.FormValue("path"))
	if !slices.Contains(a.restorableVolumes(job), volume) || perr != nil || !snapshotIDPattern.MatchString(snapshot) ||
		(archive != "" && archive != "tar" && archive != "zip") {
		http.NotFound(w, r)
		return
	}
	back := browseURL(job.ID, volume, snapshot, path.Dir(p))
	if archive == "" && p == "/" {
		redirectWithError(w, r, back, "pick a file, or a folder as an archive")
		return
	}

	h, err := a.store.GetHost(job.HostID)
	if err != nil {
		redirectWithError(w, r, back, "that host no longer exists")
		return
	}
	if agentCannotBrowse(h.AgentVersion) {
		redirectWithError(w, r, back, agentTooOldForBrowse(h.AgentVersion))
		return
	}
	req, err := a.requestForHost(job.DestinationID, job.HostID)
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	tc, err := a.connectedAgent(job.HostID, req.Dest.Kind)
	if err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}

	id, pending, err := a.downloads.add(job.HostID)
	if err != nil {
		redirectWithError(w, r, back, "could not prepare the download")
		return
	}
	defer a.downloads.drop(id)
	req.Snapshot, req.Volume, req.Path, req.Archive, req.DownloadID = snapshot, volume, p, archive, id

	ctx, cancel := context.WithTimeout(r.Context(), backupQuickWait)
	defer cancel()
	if err := tc.startBackupAction(ctx, "backup_dump", req); err != nil {
		redirectWithError(w, r, back, err.Error())
		return
	}
	var src downloadSource
	select {
	case src = <-pending.ch:
	case <-ctx.Done():
		redirectWithError(w, r, back, "the host did not start sending in time")
		return
	}
	if src.msg != "" {
		src.done <- nil
		redirectWithError(w, r, back, src.msg)
		return
	}

	a.audit(r, "volume_backup.browse_download", job.Name, fmt.Sprintf("%s %s from %s", volume, p, snapshot[:8]))
	ctype := "application/octet-stream"
	switch archive {
	case "zip":
		ctype = "application/zip"
	case "tar":
		ctype = "application/x-tar"
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": downloadFileName(volume, snapshot[:8], p, archive)}))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	n, err := io.Copy(w, io.LimitReader(src.body, maxBrowseDownload))
	if err == nil {
		var probe [1]byte
		if k, _ := src.body.Read(probe[:]); k > 0 {
			err = fmt.Errorf("more than %s: restore it into a volume instead", humanSize(maxBrowseDownload))
		}
	}
	src.done <- err
	if err != nil {
		log.Printf("browse download of %s (%s) stopped after %s: %v", p, job.Name, humanSize(n), err)
		// the headers are gone: the only honest answer left is a broken download, not a short file that looks whole
		panic(http.ErrAbortHandler)
	}
}
