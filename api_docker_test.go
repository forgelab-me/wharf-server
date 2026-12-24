package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// leftovers is a connected host holding things to clean up: of each kind, one
// still in use and one not. Its agent refuses what is in use, as Docker does,
// and records what it was asked.
func leftovers(t *testing.T, f *apiFixture) (hostID string, asked func() []string) {
	t.Helper()
	h, _, err := f.a.store.UpsertHostByFingerprint("nas", "sha256:leftovers")
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		f.a.store.ApproveHost(h.ID, "root"),
		f.a.store.ReplaceHostContainers(h.ID, []store.HostContainer{
			{HostID: h.ID, ContainerID: "run1", Name: "web", Image: "nginx", ImageID: "aaaaaaaaaaaa", State: "running", Mounts: "data", Networks: "front"},
			{HostID: h.ID, ContainerID: "old1", Name: "old", Image: "busybox", State: "exited"},
		}),
		f.a.store.ReplaceHostImages(h.ID, []store.HostImage{
			{HostID: h.ID, ImageID: "aaaaaaaaaaaa", Repository: "nginx", Tag: "latest", Size: "70MB"},
			{HostID: h.ID, ImageID: "bbbbbbbbbbbb", Repository: "redis", Tag: "7", Size: "40MB"},
		}),
		f.a.store.ReplaceHostVolumes(h.ID, []store.HostVolume{{HostID: h.ID, Name: "data", Driver: "local"}, {HostID: h.ID, Name: "scratch", Driver: "local"}}),
		f.a.store.ReplaceHostNetworks(h.ID, []store.HostNetwork{{HostID: h.ID, Name: "front", Driver: "bridge", Scope: "local"}, {HostID: h.ID, Name: "spare", Driver: "bridge", Scope: "local"}}),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	var mu sync.Mutex
	var commands []string
	connectAgent(t, f.a, h.ID, func(cmd tunnelMessage) (bool, string) {
		mu.Lock()
		defer mu.Unlock()
		commands = append(commands, cmd.Action+" "+cmd.ContainerID)
		switch cmd.ContainerID {
		case "aaaaaaaaaaaa", "data", "front":
			return false, "Error response from daemon: " + cmd.ContainerID + " is in use\n"
		}
		return true, ""
	})
	return h.ID, func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(commands) }
}

func TestAPIScriptCleansUpAHost(t *testing.T) {
	f := newAPIFixture(t)
	host, asked := leftovers(t, f)
	script := f.patToken(t, "root", store.ScopeContainersRead, store.ScopeContainersWrite, store.ScopeImagesRead, store.ScopeImagesWrite,
		store.ScopeVolumesRead, store.ScopeVolumesWrite, store.ScopeNetworksRead, store.ScopeNetworksWrite)
	s := contract(t)

	for operationID, c := range map[string]struct{ path, want string }{
		"listImages":   {"/api/v1/images", `"used_by":["web"]`},
		"listVolumes":  {"/api/v1/volumes?host=" + host, `"used_by":["web"]`},
		"listNetworks": {"/api/v1/networks", `"containers":["web"]`},
	} {
		raw := f.expect(t, http.StatusOK, "GET", c.path, script, nil)
		s.conforms(t, operationID, json.RawMessage(raw))
		if !strings.Contains(raw, c.want) || strings.Contains(raw, "null") {
			t.Errorf("%s = %s", operationID, raw)
		}
	}
	if raw := f.expect(t, http.StatusOK, "GET", "/api/v1/images?host=elsewhere", script, nil); raw != `{"images":[]}` {
		t.Errorf("another host's images = %s", raw)
	}

	for kind, names := range map[string]struct{ used, unused string }{
		"images":   {"aaaaaaaaaaaa", "bbbbbbbbbbbb"},
		"volumes":  {"data", "scratch"},
		"networks": {"front", "spare"},
	} {
		base := "/api/v1/" + kind + "/" + host + "/"
		// Docker's refusal comes back in its own words.
		if raw := f.expect(t, http.StatusBadGateway, "DELETE", base+names.used, script, nil); !strings.Contains(raw, names.used+" is in use") {
			t.Errorf("%s in use = %s", kind, raw)
		}
		f.expect(t, http.StatusNoContent, "DELETE", base+names.unused, script, nil)
	}

	// What the host never listed does not reach its agent.
	before := len(asked())
	f.expect(t, http.StatusNotFound, "DELETE", "/api/v1/volumes/"+host+"/--force", script, nil)
	f.expect(t, http.StatusNotFound, "DELETE", "/api/v1/volumes/elsewhere/scratch", script, nil)
	if len(asked()) != before {
		t.Errorf("the agent was asked %v", asked()[before:])
	}

	f.expect(t, http.StatusConflict, "DELETE", "/api/v1/containers/run1", script, nil)
	f.expect(t, http.StatusNoContent, "DELETE", "/api/v1/containers/old1", script, nil)

	for _, want := range []string{"image_remove bbbbbbbbbbbb", "volume_remove scratch", "network_remove spare", "remove old1"} {
		if !slices.Contains(asked(), want) {
			t.Errorf("the agent was not asked %q: %v", want, asked())
		}
	}
	events, err := f.a.store.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	var done []string
	for _, e := range events {
		done = append(done, e.Action+" "+e.Target)
	}
	for _, want := range []string{"image.delete bbbbbbbbbbbb", "volume.delete scratch", "network.delete spare", "container.remove old"} {
		if !slices.Contains(done, want) {
			t.Errorf("%q is not in the audit log: %v", want, done)
		}
	}
	if slices.Contains(done, "volume.delete data") {
		t.Error("a refused removal is not a removal")
	}
}

func TestAPIRemovalKeepsTheWebRoles(t *testing.T) {
	f := newAPIFixture(t)
	host, asked := leftovers(t, f)
	operator := f.patToken(t, "alice", store.AllScopes()...)

	for _, path := range []string{"/api/v1/images/" + host + "/bbbbbbbbbbbb", "/api/v1/volumes/" + host + "/scratch", "/api/v1/networks/" + host + "/spare"} {
		f.expect(t, http.StatusForbidden, "DELETE", path, operator, nil)
	}
	if len(asked()) != 0 {
		t.Errorf("the agent was asked %v", asked())
	}
	// An operator removes a stopped container on the web, so here too.
	f.expect(t, http.StatusNoContent, "DELETE", "/api/v1/containers/old1", operator, nil)

	// A sign-in gets none of it, whatever it asks.
	s := f.loginScopes(t, "root", store.ScopeContainersWrite, store.ScopeVolumesWrite, store.ScopeVolumesRead)
	f.expect(t, http.StatusForbidden, "DELETE", "/api/v1/volumes/"+host+"/scratch", s.Token, nil)
}

// Removing several things from a list page: one refusal does not stop the
// others, and what was removed is in the journal all the same.
func TestAPartlyRefusedRemovalIsJournalled(t *testing.T) {
	f := newAPIFixture(t)
	host, _ := leftovers(t, f)

	form := url.Values{"names": {host + "|data", host + "|scratch", "elsewhere|x"}}
	req := httptest.NewRequest("POST", "/volumes/delete", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	f.a.deleteVolumesHandler(rec, req)

	message := redirectParam(t, rec.Header().Get("Location"), "error")
	if !strings.Contains(message, "2 of 3 volume(s) could not be removed") || !strings.Contains(message, "data is in use") {
		t.Errorf("message = %q", message)
	}
	events, err := f.a.store.ListAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Action != "volume.delete" || events[0].Detail != host+"|scratch" {
		t.Errorf("audit = %+v", events)
	}
}
