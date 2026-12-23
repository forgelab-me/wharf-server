package apidemo

import "time"

// The account of the demo. It is public, and it protects nothing: the data is made up.
const (
	DemoUser     = "demo"
	DemoPassword = "wharf-demo"
	demoToken    = "demo0000000000000000000000000000000000000000"
)

// The demo signs in as an administrator who can act, so the app shows everything.
var demoScopes = []string{
	"hosts:read", "stacks:read", "containers:read", "containers:logs",
	"containers:operate", "events:read", "backups:read",
}

// MockDefinition is the dataset written for DynamicMock, an API mock for the Sentinet gateway
// (github.com/forgelab-me/sentinet-extensions): the data, and the routes that serve it with
// the controller's own filters, limits and errors. It is written to mock.json.
//
// What it leaves out, on purpose, is what a demo never sends: a malformed ?before= or ?limit=.
// Nothing changes between two calls: a restart answers 204 and the container stays as it was.
//
// The demo account is public, and is the only one that signs in.
func (d *Dataset) MockDefinition() map[string]any {
	notFound := func(message string) map[string]any {
		return map[string]any{"error": map[string]any{"code": "not_found", "message": message}}
	}

	// A container's logs, as the logs route serves them
	var logs []map[string]any
	for _, c := range d.Containers {
		lines := d.logs[c.ID]
		if len(lines) == 0 {
			lines = []string{"(nothing logged recently)"}
		}
		logs = append(logs, map[string]any{"id": c.ID, "container": c.Name, "lines": lines})
	}

	// The figures of one host or container, found by id; those of an offline host
	// are refused first, the way the controller refuses them.
	var hostStats, containerStats []map[string]any
	var offline []map[string]any
	refuse := func(path string) {
		offline = append(offline, map[string]any{"path": path, "status": 503,
			"body": map[string]any{"error": map[string]any{"code": "agent_offline", "message": offlineMessage}}})
	}
	const api = "/api/v1"
	for _, h := range d.Hosts {
		if s, ok := d.HostStats[h.ID]; ok && h.Online {
			hostStats = append(hostStats, map[string]any{"id": h.ID, "cpu_percent": s.CPUPercent, "cpu_cores": s.CPUCores,
				"mem_used_bytes": s.MemUsedBytes, "mem_total_bytes": s.MemTotalBytes, "containers": s.Containers})
		} else {
			refuse(api + "/hosts/" + h.ID + "/stats")
		}
	}
	for _, c := range d.Containers {
		if s, ok := d.ContainerStats[c.ID]; ok {
			containerStats = append(containerStats, map[string]any{"id": c.ID, "cpu_percent": s.CPUPercent,
				"mem_used_bytes": s.MemUsedBytes, "mem_limit_bytes": s.MemLimitBytes})
		} else {
			refuse(api + "/containers/" + c.ID + "/stats")
		}
	}

	device := map[string]any{
		"id": "d-demo", "name": "iPhone", "scopes": demoScopes,
		"created_at": d.Now.UTC().Add(-24 * time.Hour).Format(time.RFC3339),
		"expires_at": d.Now.UTC().Add(89 * 24 * time.Hour).Format(time.RFC3339),
	}
	// An administrator, so that the demo shows the backups.
	user := map[string]any{"username": DemoUser, "role": "admin"}
	definition := map[string]any{
		"notFound": notFound("no such endpoint"),
		"time":     map[string]any{"reference": d.Now.UTC().Format(time.RFC3339), "nanos": []string{"time_nano"}},
		"data": map[string]any{
			"hosts": d.Hosts, "stacks": d.Stacks, "containers": d.Containers,
			"deployments": d.Deployments, "events": d.Events, "logs": logs,
			"host_stats": hostStats, "container_stats": containerStats,
		},
		"routes": []map[string]any{
			{"path": api + "/info", "body": map[string]any{"api_version": 1, "local_auth": true, "sso": map[string]any{"enabled": false}}},
			{"method": "POST", "path": api + "/auth/login", "status": 201,
				"when": map[string]any{"username": DemoUser, "password": DemoPassword},
				"body": map[string]any{"token": "wdt_" + demoToken, "device": device, "user": user}},
			{"method": "POST", "path": api + "/auth/login", "status": 401,
				"body": map[string]any{"error": map[string]any{"code": "invalid_credentials", "message": "invalid username or password"}}},
			{"method": "POST", "path": api + "/auth/logout", "status": 204},
			{"path": api + "/me", "body": map[string]any{"user": user, "device": device, "scopes": demoScopes}},
			{"method": "POST", "path": api + "/containers/{id}/restart", "status": 204},
			{"method": "POST", "path": api + "/containers/{id}/stop", "status": 204},
			{"path": api + "/hosts", "list": "hosts", "wrap": "hosts"},
			{"path": api + "/stacks", "list": "stacks", "wrap": "stacks"},
			{"path": api + "/containers", "list": "containers", "wrap": "containers",
				"filters": map[string]string{"host": "host_id", "stack": "stack_id", "state": "state"}},
			{"path": api + "/containers/{id}", "item": "containers", "by": "id",
				"notFound": notFound("no such container")},
			{"path": api + "/containers/{id}/logs", "item": "logs", "by": "id", "omit": []string{"id"},
				"tail":     map[string]any{"param": "tail", "field": "lines", "values": []string{"100", "200", "500", "1000", "2000"}, "default": "500"},
				"notFound": notFound("no such container")},
			{"path": api + "/events", "list": "events", "wrap": "events",
				"filters": map[string]string{"host": "host_id", "kind": "kind", "stack": "stack_id"},
				"page":    map[string]any{"before": "time_nano", "limit": 100, "max": 200}},
			{"path": api + "/deployments", "list": "deployments", "wrap": "deployments",
				"page": map[string]any{"limit": 20, "max": 100}},
			{"path": api + "/backups", "body": d.Backups},
			{"path": api + "/stats/stacks", "body": map[string]any{"stacks": d.StackStats}},
		},
	}
	// The refusals come before the routes they are exceptions to.
	routes := append(offline,
		map[string]any{"path": api + "/hosts/{id}/stats", "item": "host_stats", "by": "id", "omit": []string{"id"},
			"notFound": notFound("no such host")},
		map[string]any{"path": api + "/containers/{id}/stats", "item": "container_stats", "by": "id", "omit": []string{"id"},
			"notFound": notFound("no such container")},
	)
	definition["routes"] = append(routes, definition["routes"].([]map[string]any)...)
	return definition
}
