package main

import (
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

// CPU and memory for the app, measured on demand by the hosts' agents: the same
// commands and figures as the UI's pages. Nothing is stored.

type apiContainerStats struct {
	CPUPercent    float64 `json:"cpu_percent"` // percent of one core, docker's own figure
	MemUsedBytes  int64   `json:"mem_used_bytes"`
	MemLimitBytes int64   `json:"mem_limit_bytes"`
}

type apiHostStats struct {
	CPUPercent    float64 `json:"cpu_percent"` // every container added up, in percent of one core
	CPUCores      int     `json:"cpu_cores"`
	MemUsedBytes  int64   `json:"mem_used_bytes"` // every container added up, not the whole machine
	MemTotalBytes int64   `json:"mem_total_bytes"`
	Containers    int     `json:"containers"` // how many were measured
}

type apiStackStats struct {
	StackID      string  `json:"stack_id"`
	State        string  `json:"state"` // ok | disconnected | old_agent | error
	Message      string  `json:"message,omitempty"`
	CPUPercent   float64 `json:"cpu_percent"`
	MemUsedBytes int64   `json:"mem_used_bytes"`
}

// apiAgentStats runs a stats command on a host's agent. A failure is answered
// here, with the same codes as the logs, and false is returned.
func (a *app) apiAgentStats(w http.ResponseWriter, r *http.Request, hostID, action, containerID string) (string, bool) {
	tc, ok := a.tunnels.get(hostID)
	if !ok {
		apiFail(w, http.StatusServiceUnavailable, "agent_offline", actions.ErrAgentOffline.Error())
		return "", false
	}
	result, err := tc.sendCommand(r.Context(), action, containerID)
	if err != nil {
		apiFail(w, http.StatusGatewayTimeout, "agent_error", err.Error())
		return "", false
	}
	if !result.OK {
		apiFail(w, http.StatusBadGateway, "agent_error", result.Output)
		return "", false
	}
	return result.Output, true
}

// apiHostMeasureTTL: measuring a host runs `docker stats` and `docker system
// df`, slow and heavy there, so callers share one measure this recent.
const apiHostMeasureTTL = 15 * time.Second

// sharedMeasure is the last measure of one host. Its lock is held while the
// agent works, so a host is never measured twice at once.
type sharedMeasure struct {
	mu     sync.Mutex
	output string
	at     time.Time
}

func (a *app) apiMeasureHost(w http.ResponseWriter, r *http.Request, hostID string) (string, bool) {
	v, _ := a.hostMeasures.LoadOrStore(hostID, &sharedMeasure{})
	m := v.(*sharedMeasure)
	m.mu.Lock()
	defer m.mu.Unlock()
	if time.Since(m.at) < apiHostMeasureTTL {
		return m.output, true
	}
	out, ok := a.apiAgentStats(w, r, hostID, "host_stats", "")
	if ok {
		m.output, m.at = out, time.Now()
	}
	return out, ok
}

func (a *app) apiContainerStatsHandler(w http.ResponseWriter, r *http.Request) {
	c, err := a.store.GetHostContainerByID(r.PathValue("id"))
	if err != nil {
		apiFail(w, http.StatusNotFound, "not_found", "no such container")
		return
	}
	out, ok := a.apiAgentStats(w, r, c.HostID, "stats", c.ContainerID)
	if !ok {
		return
	}
	lines := parseDockerStatsLines(out)
	if len(lines) == 0 {
		apiFail(w, http.StatusBadGateway, "agent_error", "no stats returned")
		return
	}
	used, limit, _ := strings.Cut(lines[0].MemUsage, " / ")
	apiWriteJSON(w, http.StatusOK, apiContainerStats{
		CPUPercent:    parsePercent(lines[0].CPUPerc),
		MemUsedBytes:  int64(parseHumanBytes(used)),
		MemLimitBytes: int64(parseHumanBytes(limit)),
	})
}

func (a *app) apiHostStatsHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := a.store.GetHost(id); err != nil {
		apiFail(w, http.StatusNotFound, "not_found", "no such host")
		return
	}
	out, ok := a.apiMeasureHost(w, r, id)
	if !ok {
		return
	}
	h := parseHostStats(out)
	apiWriteJSON(w, http.StatusOK, apiHostStats{
		CPUPercent: h.CPUPercent, CPUCores: h.Info.NCPU,
		MemUsedBytes: int64(h.MemUsedBytes), MemTotalBytes: h.Info.MemTotal,
		Containers: len(h.Containers),
	})
}

// apiStackStatsHandler serves GET /api/v1/stats/stacks from the collector the
// UI's stacks list uses, so phones and browsers share one measure.
func (a *app) apiStackStatsHandler(w http.ResponseWriter, r *http.Request) {
	measured := a.statsCollector().get().Stacks
	out := make([]apiStackStats, 0, len(measured))
	for id, s := range measured {
		out = append(out, apiStackStats{
			StackID: id, State: s.State, Message: s.Message,
			CPUPercent: s.Totals.CPU, MemUsedBytes: int64(s.Totals.MemBytes),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].StackID < out[j].StackID })
	apiWriteJSON(w, http.StatusOK, map[string]any{"stacks": out})
}
