package main

import (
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
