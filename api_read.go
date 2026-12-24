package main

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// The read side of the API: what the app shows. Nothing here returns what the
// UI hides from its own users -- no environment variables, no secrets, no
// deploy keys -- and nothing needs more than a device that can read.

type apiHost struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Status       string `json:"status"` // "pending" | "connected" (approved)
	Online       bool   `json:"online"` // its agent has its tunnel open right now
	Address      string `json:"address,omitempty"`
	AgentVersion string `json:"agent_version,omitempty"`
	LastSeenAt   string `json:"last_seen_at,omitempty"`
}

func (a *app) apiHostsHandler(w http.ResponseWriter, r *http.Request) {
	hosts, err := a.store.ListHosts()
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the hosts")
		return
	}
	out := make([]apiHost, 0, len(hosts))
	for _, h := range hosts {
		_, online := a.tunnels.get(h.ID)
		out = append(out, apiHost{
			ID: h.ID, Name: h.Name, Status: h.Status, Online: online, Address: h.Address,
			AgentVersion: h.AgentVersion, LastSeenAt: apiTime(h.LastSeenAt),
		})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

type apiStack struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Host       string `json:"host"`
	Trigger    string `json:"trigger"`
	LastStatus string `json:"last_deployment_status,omitempty"`
	State      string `json:"state"`       // ok | warn | bad | muted
	StateLabel string `json:"state_label"` // "running 3/3", "partial 2/3", …
	Running    int    `json:"running"`
	Total      int    `json:"total"`
}

func (a *app) apiStacksHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := a.stackRows()
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the stacks")
		return
	}
	out := make([]apiStack, 0, len(rows))
	for _, s := range rows {
		out = append(out, apiStack{
			ID: s.ID, Name: s.Name, Host: s.Host, Trigger: s.Trigger, LastStatus: s.LastStatus,
			State: s.StateClass, StateLabel: s.StateLabel, Running: s.Running, Total: s.Total,
		})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"stacks": out})
}

type apiDeployment struct {
	ID        string `json:"id"`
	StackID   string `json:"stack_id"`
	Stack     string `json:"stack"`
	Host      string `json:"host"`
	Action    string `json:"action"`  // "up", "down", …
	Trigger   string `json:"trigger"` // "manual", "webhook" or "polling"
	Status    string `json:"status"`  // queued | running | succeeded | failed
	CreatedAt string `json:"created_at"`
}

// apiDeploymentsHandler serves GET /api/v1/deployments: the dashboard's
// activity feed, newest first. Only what the dashboard already shows -- the
// deployment's output (compose logs) stays in the UI.
func (a *app) apiDeploymentsHandler(w http.ResponseWriter, r *http.Request) {
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			apiFail(w, http.StatusBadRequest, "invalid_request", "limit must be a positive number")
			return
		}
		limit = min(n, 100)
	}
	recent, err := a.store.ListRecentDeployments(limit)
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the deployments")
		return
	}
	out := make([]apiDeployment, 0, len(recent))
	for _, d := range recent {
		out = append(out, toAPIDeployment(d))
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"deployments": out})
}

func toAPIDeployment(d store.RecentDeployment) apiDeployment {
	return apiDeployment{
		ID: d.ID, StackID: d.StackID, Stack: d.StackName, Host: d.HostName, Action: d.Action, Trigger: d.Trigger,
		Status: d.Status, CreatedAt: apiTime(d.CreatedAt),
	}
}

// apiDeploymentHandler serves GET /api/v1/deployments/{id}: how one deployment
// is going, for whoever asked for it.
func (a *app) apiDeploymentHandler(w http.ResponseWriter, r *http.Request) {
	d, err := a.store.GetRecentDeployment(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		apiFail(w, http.StatusNotFound, "not_found", "no such deployment")
		return
	}
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not read the deployment")
		return
	}
	apiWriteJSON(w, http.StatusOK, toAPIDeployment(d))
}

type apiContainer struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Image    string `json:"image"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Ports    string `json:"ports,omitempty"`
	Created  string `json:"created,omitempty"`
	HostID   string `json:"host_id"`
	HostName string `json:"host_name,omitempty"`
	StackID  string `json:"stack_id,omitempty"`
	Service  string `json:"service,omitempty"`
}

func toAPIContainer(c store.HostContainer) apiContainer {
	return apiContainer{
		ID: c.ContainerID, Name: c.Name, Image: c.Image, State: c.State, Status: c.Status, Ports: c.Ports,
		Created: c.Created, HostID: c.HostID, HostName: c.HostName, StackID: c.StackID, Service: c.ServiceName,
	}
}

func (a *app) apiContainersHandler(w http.ResponseWriter, r *http.Request) {
	all, err := a.store.ListHostContainers()
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the containers")
		return
	}
	host, stack, state := r.URL.Query().Get("host"), r.URL.Query().Get("stack"), r.URL.Query().Get("state")
	out := make([]apiContainer, 0, len(all))
	for _, c := range all {
		if (host != "" && c.HostID != host) || (stack != "" && c.StackID != stack) || (state != "" && c.State != state) {
			continue
		}
		out = append(out, toAPIContainer(c))
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"containers": out})
}

func (a *app) apiContainerHandler(w http.ResponseWriter, r *http.Request) {
	c, err := a.store.GetHostContainerByID(r.PathValue("id"))
	if err != nil {
		apiFail(w, http.StatusNotFound, "not_found", "no such container")
		return
	}
	apiWriteJSON(w, http.StatusOK, toAPIContainer(c))
}

// apiContainerLogsHandler serves GET /api/v1/containers/{id}/logs?tail=N, with
// the UI page's values of tail (cf. logTailFromQuery) except "all": a log past
// the tunnel's read limit closes the agent's connection, and a device that can
// only read must not be able to do that.
func (a *app) apiContainerLogsHandler(w http.ResponseWriter, r *http.Request) {
	c, err := a.store.GetHostContainerByID(r.PathValue("id"))
	if err != nil {
		apiFail(w, http.StatusNotFound, "not_found", "no such container")
		return
	}
	tc, ok := a.tunnels.get(c.HostID)
	if !ok {
		apiFail(w, http.StatusServiceUnavailable, "agent_offline", actions.ErrAgentOffline.Error())
		return
	}
	tail := apiLogTail(r)
	result, err := tc.sendLogsCommand(r.Context(), c.ContainerID, tail)
	if err != nil {
		apiFail(w, http.StatusGatewayTimeout, "agent_error", err.Error())
		return
	}
	if !result.OK {
		apiFail(w, http.StatusBadGateway, "agent_error", result.Output)
		return
	}
	lines := splitLogLines(result.Output)
	if lines == nil {
		lines = []string{}
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"container": c.Name, "tail": tail, "lines": lines})
}

// apiLogTail is logTailFromQuery without "all", taken as the default like any
// other value the API does not offer.
func apiLogTail(r *http.Request) string {
	if tail := logTailFromQuery(r); tail != "all" {
		return tail
	}
	return "500"
}

type apiEvent struct {
	ID          int64  `json:"id"`
	HostID      string `json:"host_id"`
	HostName    string `json:"host_name"`
	Time        string `json:"time"`
	TimeNano    int64  `json:"time_nano"`
	Kind        string `json:"kind"`
	ContainerID string `json:"container_id,omitempty"`
	Name        string `json:"name,omitempty"`
	Image       string `json:"image,omitempty"`
	StackID     string `json:"stack_id,omitempty"`
	Service     string `json:"service,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// apiEventsHandler serves GET /api/v1/events, newest first. Page with
// before=<time_nano of the last item>.
func (a *app) apiEventsHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.HostEventFilter{HostID: q.Get("host"), Kind: q.Get("kind"), StackID: q.Get("stack"), Limit: 100}
	if v := q.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			apiFail(w, http.StatusBadRequest, "invalid_request", "before must be a time_nano value")
			return
		}
		f.BeforeNano = n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			apiFail(w, http.StatusBadRequest, "invalid_request", "limit must be a positive number")
			return
		}
		f.Limit = min(n, 200)
	}
	events, err := a.store.ListHostEvents(f)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the events")
		return
	}
	out := make([]apiEvent, 0, len(events))
	for _, e := range events {
		out = append(out, apiEvent{
			ID: e.ID, HostID: e.HostID, HostName: e.HostName, Time: e.At().UTC().Format(time.RFC3339Nano), TimeNano: e.TimeNano,
			Kind: e.Kind, ContainerID: e.ContainerID, Name: e.Name, Image: e.Image, StackID: e.StackID, Service: e.Service, Detail: e.Detail,
		})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"events": out})
}
