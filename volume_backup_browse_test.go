package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// browseAgent plays an agent that streams: when the controller asks for a dump,
// `dump` runs in the background, as the real agent's own request would.
type browseAgent struct {
	*fakeBackupAgent
	dump func(req agentBackupRequest)
}

func (b *browseAgent) startBackupAction(ctx context.Context, action string, req agentBackupRequest) error {
	if err := b.fakeBackupAgent.startBackupAction(ctx, action, req); err != nil {
		return err
	}
	if action == "backup_dump" && b.dump != nil {
		go b.dump(req)
	}
	return nil
}

type errReader struct {
	data string
	err  error
	read bool
}

func (e *errReader) Read(p []byte) (int, error) {
	if !e.read {
		e.read = true
		return copy(p, e.data), nil
	}
	return 0, e.err
}

const snapA = "93351c4dd329843b16ff1e09fe6d4535afdf17107d07be22e0584c6a8c1e430f"
const snapB = "11111111d329843b16ff1e09fe6d4535afdf17107d07be22e0584c6a8c1e430f"

type browseFix struct {
	*vbFixture
	job   store.BackupJob
	agent *browseAgent
}

func newBrowseFixture(t *testing.T) *browseFix {
	t.Helper()
	f := newVBFixture(t)
	f.a.store.SetHostAgentVersion(f.host.ID, minAgentForBrowse)
	dest, _ := f.createDest(t, "nas")
	job := f.createJob(t, dest.ID, nil)
	ba := &browseAgent{fakeBackupAgent: f.agent}
	f.a.agentHook = func(string) (backupAgent, bool) { return ba, true }
	f.agent.replies = map[string][]byte{
		"backup_snapshots": []byte(`{"snapshots":[` +
			`{"id":"` + snapB + `","short_id":"11111111","time":"2026-12-05T03:00:00Z"},` +
			`{"id":"` + snapA + `","short_id":"93351c4d","time":"2026-12-06T03:00:00Z"}]}`),
		"backup_ls": []byte(`{"path":"/","entries":[` +
			`{"name":"top.txt","type":"file","size":4,"mtime":"2026-12-07T15:20:55Z","mode":"-rw-r--r--"},` +
			`{"name":"Zeta","type":"dir","mtime":"2026-12-07T15:20:55Z","mode":"drwxr-xr-x"},` +
			`{"name":"app","type":"dir","mtime":"2026-12-07T15:20:55Z","mode":"drwxr-xr-x"},` +
			`{"name":"link","type":"symlink","mode":"Lrwxrwxrwx"}],"total":4}`),
	}
	return &browseFix{vbFixture: f, job: job, agent: ba}
}

func (b *browseFix) download(form url.Values) *httptest.ResponseRecorder {
	return postPath(b.a.volumeBackupDownloadHandler, "/backups/jobs/"+b.job.ID+"/browse/download", form, map[string]string{"id": b.job.ID})
}

func (b *browseFix) page(query string) string {
	return get(b.a.volumeBackupBrowseHandler, "/backups/jobs/"+b.job.ID+"/browse"+query, map[string]string{"id": b.job.ID}).Body.String()
}

func TestADownloadIsUsedOnceAndOnlyByItsHost(t *testing.T) {
	var reg downloadRegistry
	id, _, err := reg.add("h1")
	if err != nil || !strings.HasPrefix(id, "dl") || len(id) < 30 {
		t.Fatalf("an identifier nobody can guess: %q %v", id, err)
	}
	if _, ok := reg.take(id); !ok {
		t.Fatal("the first use works")
	}
	if _, ok := reg.take(id); ok {
		t.Error("an identifier is good once")
	}
	a := &app{}
	id2, _, _ := a.downloads.add("h1")
	if err := a.deliverDownload(context.Background(), id2, "another-host", strings.NewReader("x"), ""); !errors.Is(err, errWrongHost) {
		t.Errorf("another host must not take it: %v", err)
	}
	if err := a.deliverDownload(context.Background(), "dl-nothing", "h1", strings.NewReader("x"), ""); !errors.Is(err, errUnknownDownload) {
		t.Errorf("an unknown id: %v", err)
	}
}

func TestTheAgentsRequestIsCheckedAgainstTheHostTheDownloadWasMadeFor(t *testing.T) {
	b := newBrowseFixture(t)
	id, pending, _ := b.a.downloads.add(b.host.ID)

	call := func(cert []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest("POST", "/agent/backup-downloads/"+id, strings.NewReader("data"))
		req.SetPathValue("id", id)
		req.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: cert}}}
		w := httptest.NewRecorder()
		b.a.backupDownloadFromAgentHandler(w, req)
		return w
	}
	if w := call([]byte("some other certificate")); w.Code != http.StatusForbidden {
		t.Errorf("a stranger: %d", w.Code)
	}
	// the stranger did not use the identifier up
	go func() {
		src := <-pending.ch
		got, _ := io.ReadAll(src.body)
		if string(got) != "data" {
			t.Errorf("the stream reaches the browser's side: %q", got)
		}
		src.done <- nil
	}()
	if w := call(resolveTestCert); w.Code != http.StatusNoContent {
		t.Errorf("the host's own certificate: %d %s", w.Code, w.Body.String())
	}
	if w := call(resolveTestCert); w.Code != http.StatusNotFound {
		t.Errorf("and only once: %d", w.Code)
	}
}

func TestTheFolderPageListsFoldersFirstAndLinksCarryTheSnapshotAndPath(t *testing.T) {
	b := newBrowseFixture(t)
	page := b.page("?volume=blog_data&snapshot=" + snapA + "&path=/app")
	for _, want := range []string{"top.txt", "Zeta", "app", "link", "93351c4d", "11111111",
		`name="archive" value="zip"`, "Download this folder"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q:\n%s", want, page)
		}
	}
	if strings.Index(page, "📁 app") > strings.Index(page, "📁 Zeta") || strings.Index(page, "📁 Zeta") > strings.Index(page, ">top.txt<") {
		t.Error("folders come first, then files, each in name order, ignoring the case")
	}
	if !strings.Contains(page, "path=%2fapp%2fZeta") && !strings.Contains(page, "path=%2Fapp%2FZeta") {
		t.Errorf("a folder's link carries the whole path: %s", page)
	}
	last := b.agent.requests[len(b.agent.requests)-1]
	if b.agent.calls[len(b.agent.calls)-1] != "backup_ls" || last.Snapshot != snapA || last.Volume != "blog_data" || last.Path != "/app" {
		t.Errorf("the agent was asked for %v %+v", b.agent.calls, last)
	}

	// no snapshot given: the newest one
	b.page("?volume=blog_data")
	if got := b.agent.requests[len(b.agent.requests)-1]; got.Snapshot != snapA || got.Path != "/" {
		t.Errorf("the newest snapshot, at the root: %+v", got)
	}
}

func TestTheFolderPageRefusesWhatIsNotThisVolumesAndSaysWhyItCannotLoad(t *testing.T) {
	b := newBrowseFixture(t)
	for _, q := range []string{"?volume=nope", "?volume=blog_data&path=/../etc", "?volume=blog_data&path=relative"} {
		if w := get(b.a.volumeBackupBrowseHandler, "/x"+q, map[string]string{"id": b.job.ID}); w.Code != 404 {
			t.Errorf("%s → %d", q, w.Code)
		}
	}
	if p := b.page("?volume=blog_data&snapshot=" + strings.Repeat("a", 40)); !strings.Contains(p, "not one of this volume") {
		t.Errorf("a snapshot the host does not list: %s", p)
	}
	b.agent.replies["backup_snapshots"] = []byte(`{"snapshots":[]}`)
	if p := b.page("?volume=blog_data"); !strings.Contains(p, "no snapshot of this volume yet") {
		t.Errorf("no snapshot: %s", p)
	}
	b.a.store.SetHostAgentVersion(b.host.ID, "0.15.0")
	if p := b.page("?volume=blog_data"); !strings.Contains(p, "needs agent "+minAgentForBrowse) {
		t.Errorf("an agent without the feature: %s", p)
	}
}

func TestAFileIsStreamedToTheBrowserAndTheDownloadIsAudited(t *testing.T) {
	b := newBrowseFixture(t)
	b.agent.dump = func(req agentBackupRequest) {
		b.a.deliverDownload(context.Background(), req.DownloadID, b.host.ID, strings.NewReader("hello\n"), "")
	}
	w := b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/app/a.txt"}})
	if w.Code != 200 || w.Body.String() != "hello\n" {
		t.Fatalf("%d %q", w.Code, w.Body.String())
	}
	if cd := w.Header().Get("Content-Disposition"); cd != `attachment; filename=a.txt` {
		t.Errorf("Content-Disposition = %q", cd)
	}
	if h := w.Header(); h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Cache-Control") != "no-store" {
		t.Errorf("a file is never rendered by the browser: %v", h)
	}
	req := b.agent.requests[len(b.agent.requests)-1]
	if b.agent.calls[len(b.agent.calls)-1] != "backup_dump" || req.Path != "/app/a.txt" || req.Archive != "" || req.Snapshot != snapA || req.Volume != "blog_data" || req.DownloadID == "" {
		t.Errorf("what the agent was asked: %+v", req)
	}
	entries, _ := b.a.store.ListAudit(10)
	found := false
	for _, e := range entries {
		if e.Action == "volume_backup.browse_download" && strings.Contains(e.Detail, "/app/a.txt") && strings.Contains(e.Detail, "93351c4d") {
			found = true
		}
	}
	if !found {
		t.Errorf("a download is in the audit log: %+v", entries)
	}
}

func TestAFolderComesAsAnArchiveNamedAfterIt(t *testing.T) {
	b := newBrowseFixture(t)
	b.agent.dump = func(req agentBackupRequest) {
		b.a.deliverDownload(context.Background(), req.DownloadID, b.host.ID, strings.NewReader("PK"), "")
	}
	w := b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/app"}, "archive": {"zip"}})
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || !strings.Contains(w.Header().Get("Content-Disposition"), "app.zip") {
		t.Errorf("%d %v", w.Code, w.Header())
	}
	if r := b.agent.requests[len(b.agent.requests)-1]; r.Archive != "zip" || r.Path != "/app" {
		t.Errorf("%+v", r)
	}
	w = b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/"}, "archive": {"tar"}})
	if w.Header().Get("Content-Type") != "application/x-tar" || !strings.Contains(w.Header().Get("Content-Disposition"), "blog_data-93351c4d.tar") {
		t.Errorf("the whole volume is named after the volume and snapshot: %v", w.Header())
	}
}

func TestWhatTheAgentCannotReadIsToldInsteadOfAnEmptyFile(t *testing.T) {
	b := newBrowseFixture(t)
	b.agent.dump = func(req agentBackupRequest) {
		b.a.deliverDownload(context.Background(), req.DownloadID, b.host.ID, nil, `path "/gone" not found in snapshot`)
	}
	w := b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/gone"}})
	if w.Code != 303 || !strings.Contains(redirectParam(t, w.Header().Get("Location"), "error"), "not found in snapshot") {
		t.Errorf("%d %s", w.Code, w.Header().Get("Location"))
	}
}

func TestATransferThatBreaksMidwayAbortsTheDownloadInsteadOfEndingAShortFile(t *testing.T) {
	b := newBrowseFixture(t)
	done := make(chan struct{})
	b.agent.dump = func(req agentBackupRequest) {
		b.a.deliverDownload(context.Background(), req.DownloadID, b.host.ID, &errReader{data: "half of it", err: errors.New("restic failed")}, "")
		close(done)
	}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/big"}})
	}()
	if recovered != http.ErrAbortHandler {
		t.Errorf("the connection must be cut, got %v", recovered)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the agent's request is released")
	}
}

func TestADownloadOverTheLimitIsCutAndNotPresentedAsWhole(t *testing.T) {
	b := newBrowseFixture(t)
	old := maxBrowseDownload
	maxBrowseDownload = 5
	t.Cleanup(func() { maxBrowseDownload = old })
	b.agent.dump = func(req agentBackupRequest) {
		b.a.deliverDownload(context.Background(), req.DownloadID, b.host.ID, strings.NewReader("123456789"), "")
	}
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/big"}})
	}()
	if recovered != http.ErrAbortHandler {
		t.Errorf("past the limit the download fails: %v", recovered)
	}
	// exactly the limit is fine
	b.agent.dump = func(req agentBackupRequest) {
		b.a.deliverDownload(context.Background(), req.DownloadID, b.host.ID, strings.NewReader("12345"), "")
	}
	if w := b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/ok"}}); w.Code != 200 || w.Body.String() != "12345" {
		t.Errorf("%d %q", w.Code, w.Body.String())
	}
}

func TestDownloadsAreRefusedBeforeTheAgentIsAskedWhenTheRequestIsNotSound(t *testing.T) {
	b := newBrowseFixture(t)
	ok := url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/a"}}
	with := func(k, v string) url.Values {
		f := url.Values{}
		for kk, vv := range ok {
			f[kk] = vv
		}
		f.Set(k, v)
		return f
	}
	for name, form := range map[string]url.Values{
		"a path going up":          with("path", "/../../etc/passwd"),
		"a relative path":          with("path", "a"),
		"a volume of another job":  with("volume", "other"),
		"a snapshot that is no id": with("snapshot", "latest"),
		"an unknown archive":       with("archive", "rar"),
	} {
		if w := b.download(form); w.Code != 404 {
			t.Errorf("%s → %d", name, w.Code)
		}
	}
	if len(b.agent.calls) != 0 {
		t.Errorf("the agent was never reached: %v", b.agent.calls)
	}
	if w := b.download(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/"}}); w.Code != 303 || redirectParam(t, w.Header().Get("Location"), "error") == "" {
		t.Errorf("the whole volume needs an archive format: %d", w.Code)
	}
	b.agent.connected = false
	b.agent.dump = nil
	b.a.agentHook = func(string) (backupAgent, bool) { return b.agent, false }
	if w := b.download(ok); w.Code != 303 || !strings.Contains(redirectParam(t, w.Header().Get("Location"), "error"), "not connected") {
		t.Errorf("an agent that is away: %d %s", w.Code, w.Header().Get("Location"))
	}
	b.a.store.SetHostAgentVersion(b.host.ID, "0.15.0")
	if w := b.download(ok); !strings.Contains(redirectParam(t, w.Header().Get("Location"), "error"), "needs agent") {
		t.Errorf("an agent without the feature: %s", w.Header().Get("Location"))
	}
}

func TestADownloadNobodyAnswersGivesUpInsteadOfHanging(t *testing.T) {
	b := newBrowseFixture(t)
	b.agent.dump = func(agentBackupRequest) {} // the agent accepted and never connects
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	req := httptest.NewRequest("POST", "/x", strings.NewReader(url.Values{"volume": {"blog_data"}, "snapshot": {snapA}, "path": {"/a"}}.Encode())).WithContext(ctx)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetPathValue("id", b.job.ID)
	w := httptest.NewRecorder()
	b.a.volumeBackupDownloadHandler(w, req)
	if w.Code != 303 || !strings.Contains(redirectParam(t, w.Header().Get("Location"), "error"), "did not start sending in time") {
		t.Errorf("%d %s", w.Code, w.Header().Get("Location"))
	}
	if len(b.a.downloads.m) != 0 {
		t.Error("the identifier is not kept")
	}
}

func TestDownloadFileNames(t *testing.T) {
	for _, c := range []struct{ volume, snap, p, archive, want string }{
		{"v", "93351c4d", "/a/b.txt", "", "b.txt"},
		{"v", "93351c4d", "/a/dir", "zip", "dir.zip"},
		{"v", "93351c4d", "/", "tar", "v-93351c4d.tar"},
		{"v", "93351c4d", `/a/we"ird\name`, "", "we_ird_name"},
		{"v", "93351c4d", "/a/été.txt", "", "été.txt"},
	} {
		if got := downloadFileName(c.volume, c.snap, c.p, c.archive); got != c.want {
			t.Errorf("%+v → %q, want %q", c, got, c.want)
		}
	}
}

func TestTheBreadcrumbStartsAtTheVolumeAndEveryStepKeepsItsPath(t *testing.T) {
	got := crumbsFor("blog_data", "/app/conf")
	want := []browseCrumb{{"blog_data", "/"}, {"app", "/app"}, {"conf", "/app/conf"}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if root := crumbsFor("v", "/"); len(root) != 1 || root[0].Path != "/" {
		t.Errorf("the root: %+v", root)
	}
}
