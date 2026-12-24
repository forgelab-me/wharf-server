// Restart/Stop container actions — the controller->agent direction of
// the tunnel (cf. tunnel.go's tunnelConn/tunnelRegistry). Not a GitOps
// deployment, so nothing here touches the deployments table: the result
// of a restart/stop is already visible for free through the next
// docker-events-triggered state push, same as any other container
// change.
package main

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

func (a *app) restartContainerHandler(w http.ResponseWriter, r *http.Request) {
	a.runContainerAction(w, r, "restart")
}

func (a *app) stopContainerHandler(w http.ResponseWriter, r *http.Request) {
	a.runContainerAction(w, r, "stop")
}

// removeContainerHandler serves POST /containers/{id}/remove. What may be
// removed is actions.RemoveContainer's to say.
func (a *app) removeContainerHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c, err := actions.RemoveContainer(r.Context(), a.store, a.tunnels, id)
	if err != nil {
		webFail(w, r, containerPageOrList(r, id), err)
		return
	}
	// Unlike restart/stop, the container this page was ever about no
	// longer exists -- always land back on the list rather than a detail
	// page whose subject is now gone.
	a.audit(r, "container.remove", c.Name, "host "+c.HostID)
	redirectWithSavedMessage(w, r, "/containers", "Container removed")
}

func (a *app) runContainerAction(w http.ResponseWriter, r *http.Request, action string) {
	id := r.PathValue("id")
	target := containerPageOrList(r, id)

	// The rules (is there such a container, is its agent connected, did the
	// agent's docker call succeed) are actions.RunContainer's, shared with
	// the API; this only words the outcome.
	c, err := actions.RunContainer(r.Context(), a.store, a.tunnels, id, action)
	if err != nil {
		webFail(w, r, target, err)
		return
	}

	// The command already blocked until the agent's "docker restart/stop"
	// finished -- by the time this redirect lands, there's no "in
	// progress" state left to show, only a toast confirming it happened
	// (the container's own state badge on this page may already read the
	// same as before the click, e.g. "running" -> "running" again).
	msg := "Container " + action + "ed"
	if action == "stop" {
		msg = "Container stopped"
	}
	a.audit(r, "container."+action, c.Name, "host "+c.HostID)
	redirectWithSavedMessage(w, r, target, msg)
}

// removeSelected removes each "hostID|name" a list page posted, one failure not
// stopping the others. It says what was removed, and why the rest was not.
func (a *app) removeSelected(ctx context.Context, kind string, refs []string) (done, failed []string) {
	for _, ref := range refs {
		hostID, name, ok := strings.Cut(ref, "|")
		if !ok {
			continue
		}
		switch err := actions.RemoveFromHost(ctx, a.store, a.tunnels, kind, hostID, name); {
		case errors.Is(err, actions.ErrAgentOffline):
			failed = append(failed, name+" (host not connected)")
		case err != nil:
			failed = append(failed, name+" ("+err.Error()+")")
		default:
			done = append(done, ref)
		}
	}
	return done, failed
}

// containerPageOrList is where to go back to. Both the containers list and a
// container's own page post these forms, and a click from the list stays on the
// list instead of being dragged into a page nobody asked for. Restricted to our
// own /containers path (never the raw Referer) so this can't become an open
// redirect off a spoofed header.
func containerPageOrList(r *http.Request, id string) string {
	if ref := r.Referer(); ref != "" {
		if u, err := url.Parse(ref); err == nil && u.Path == "/containers" {
			return "/containers"
		}
	}
	return "/containers/" + id
}
