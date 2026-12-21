package apidemo

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// ErrorBody is the API's error shape.
type ErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func fail(status int, code, message string) (int, any) {
	var b ErrorBody
	b.Error.Code, b.Error.Message = code, message
	return status, b
}

// offlineMessage is what the controller says of a host whose agent is away.
const offlineMessage = "agent for this host is not currently connected"

var validTails = map[string]bool{"100": true, "200": true, "500": true, "1000": true, "2000": true, "all": true}

// Respond answers a read of the API the way the controller does: the same
// paths, filters, limits and errors. rawURL is the path and query of the
// request ("/api/v1/containers?host=h-nas"). It is the reference an
// implementation elsewhere (a gateway extension, an app's demo mode) is held
// to by golden.json. Sign-in, devices and actions are not here: they need a
// state and an identity, which are the host's business.
func (d *Dataset) Respond(method, rawURL string) (int, any) {
	u, err := url.Parse(rawURL)
	if err != nil || method != http.MethodGet || !strings.HasPrefix(u.Path, "/api/v1/") {
		return fail(http.StatusNotFound, "not_found", "no such endpoint")
	}
	q := u.Query()
	path := strings.TrimPrefix(u.Path, "/api/v1")
	switch {
	case path == "/hosts":
		return http.StatusOK, map[string]any{"hosts": d.Hosts}
	case path == "/stacks":
		return http.StatusOK, map[string]any{"stacks": d.Stacks}
	case path == "/stats/stacks":
		return http.StatusOK, map[string]any{"stacks": d.StackStats}
	case path == "/backups":
		return http.StatusOK, d.Backups
	case strings.HasPrefix(path, "/hosts/") && strings.HasSuffix(path, "/stats"):
		host, ok := d.host(strings.TrimSuffix(strings.TrimPrefix(path, "/hosts/"), "/stats"))
		if !ok {
			return fail(http.StatusNotFound, "not_found", "no such host")
		}
		if s, ok := d.HostStats[host.ID]; ok && host.Online {
			return http.StatusOK, s
		}
		return fail(http.StatusServiceUnavailable, "agent_offline", offlineMessage)
	case path == "/containers":
		return http.StatusOK, map[string]any{"containers": d.ListContainers(q.Get("host"), q.Get("stack"), q.Get("state"))}
	case path == "/deployments":
		limit := 0
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return fail(http.StatusBadRequest, "invalid_request", "limit must be a positive number")
			}
			limit = n
		}
		return http.StatusOK, map[string]any{"deployments": d.LatestDeployments(limit)}
	case path == "/events":
		f := EventFilter{Host: q.Get("host"), Kind: q.Get("kind"), Stack: q.Get("stack")}
		if v := q.Get("before"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n <= 0 {
				return fail(http.StatusBadRequest, "invalid_request", "before must be a time_nano value")
			}
			f.Before = n
		}
		if v := q.Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return fail(http.StatusBadRequest, "invalid_request", "limit must be a positive number")
			}
			f.Limit = n
		}
		return http.StatusOK, map[string]any{"events": d.ListEvents(f)}
	case strings.HasPrefix(path, "/containers/"):
		rest := strings.TrimPrefix(path, "/containers/")
		id, tail, hasTail := strings.Cut(rest, "/")
		if tail == "stats" {
			if _, ok := d.Container(id); !ok {
				return fail(http.StatusNotFound, "not_found", "no such container")
			}
			if s, ok := d.ContainerStats[id]; ok {
				return http.StatusOK, s
			}
			return fail(http.StatusServiceUnavailable, "agent_offline", offlineMessage)
		}
		if hasTail && tail != "logs" {
			break
		}
		if !hasTail {
			if c, ok := d.Container(id); ok {
				return http.StatusOK, c
			}
			return fail(http.StatusNotFound, "not_found", "no such container")
		}
		t := q.Get("tail")
		if !validTails[t] {
			t = "500"
		}
		if l, ok := d.ContainerLogs(id, t); ok {
			return http.StatusOK, l
		}
		return fail(http.StatusNotFound, "not_found", "no such container")
	}
	return fail(http.StatusNotFound, "not_found", "no such endpoint")
}
