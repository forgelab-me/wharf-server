package main

// docs/openapi.yaml says what the API answers; api_openapi_test.go holds its
// routes to the code. This file holds its *content*: a response that has a
// field the contract does not name, lacks one it requires, or says a number
// where it promised a string is a mistake an app would find in a user's hands.
//
// It checks two things against the schemas: what the real handlers send, and
// the fictional dataset (internal/apidemo) that demos and screenshots are made
// from -- so a demo cannot show what the controller would never say.
//
// The checker is deliberately small. It knows the few keywords the contract
// uses, and refuses any other (oneOf, allOf…) instead of passing silently.

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/apidemo"
	"github.com/forgelab-me/wharf-server/internal/store"
)

type specDoc map[string]any

func contract(t *testing.T) specDoc { return specDoc(loadSpec(t)) }

func pick(v any, keys ...string) any {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		v = m[k]
	}
	return v
}

// responseSchema is the schema of an operation's successful JSON answer (200, or 201 for a sign-in).
func (s specDoc) responseSchema(operationID string) (any, bool) {
	for _, item := range pick(map[string]any(s), "paths").(map[string]any) {
		for _, op := range item.(map[string]any) {
			if pick(op, "operationId") != operationID {
				continue
			}
			for _, code := range []string{"200", "201"} {
				if schema := pick(op, "responses", code, "content", "application/json", "schema"); schema != nil {
					return schema, true
				}
			}
		}
	}
	return nil, false
}

func (s specDoc) schema(name string) any {
	return pick(map[string]any(s), "components", "schemas", name)
}

var supportedKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "items": true, "enum": true, "format": true,
	"$ref": true, "description": true, "examples": true, "default": true, "minimum": true, "maximum": true,
	"pattern": true, "title": true, "additionalProperties": true,
}

// check appends what is wrong with value, a decoded JSON value, against schema.
func (s specDoc) check(schema, value any, path string, errs *[]string) {
	sc, ok := schema.(map[string]any)
	if !ok {
		*errs = append(*errs, path+": no schema")
		return
	}
	if ref, ok := sc["$ref"].(string); ok {
		name, found := strings.CutPrefix(ref, "#/components/schemas/")
		if !found || s.schema(name) == nil {
			*errs = append(*errs, fmt.Sprintf("%s: dangling $ref %s", path, ref))
			return
		}
		s.check(s.schema(name), value, path, errs)
		return
	}
	for k := range sc {
		if !supportedKeywords[k] {
			*errs = append(*errs, fmt.Sprintf("%s: the checker does not know %q, so it cannot vouch for it", path, k))
		}
	}
	if enum, ok := sc["enum"].([]any); ok {
		match := false
		for _, e := range enum {
			if fmt.Sprint(e) == fmt.Sprint(value) {
				match = true
			}
		}
		if !match {
			*errs = append(*errs, fmt.Sprintf("%s: %v is not one of %v", path, value, enum))
		}
	}
	switch sc["type"] {
	case "object":
		obj, ok := value.(map[string]any)
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want an object, got %T", path, value))
			return
		}
		props, _ := sc["properties"].(map[string]any)
		if req, ok := sc["required"].([]any); ok {
			for _, r := range req {
				if _, present := obj[r.(string)]; !present {
					*errs = append(*errs, fmt.Sprintf("%s: %q is required and missing", path, r))
				}
			}
		}
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p, declared := props[k]
			if other, open := sc["additionalProperties"].(map[string]any); open && !declared {
				p, declared = other, true // a map: any key, one kind of value
			}
			if !declared {
				*errs = append(*errs, fmt.Sprintf("%s: %q is not in the contract", path, k))
				continue
			}
			s.check(p, obj[k], path+"."+k, errs)
		}
	case "array":
		arr, ok := value.([]any)
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want an array, got %T (an empty list is [], not null)", path, value))
			return
		}
		for i, v := range arr {
			s.check(sc["items"], v, fmt.Sprintf("%s[%d]", path, i), errs)
		}
	case "string":
		str, ok := value.(string)
		if !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want a string, got %T", path, value))
			return
		}
		if sc["format"] == "date-time" {
			if _, err := time.Parse(time.RFC3339Nano, str); err != nil {
				*errs = append(*errs, fmt.Sprintf("%s: %q is not a date-time", path, str))
			}
		}
	case "integer":
		n, ok := value.(float64)
		if !ok || n != float64(int64(n)) {
			*errs = append(*errs, fmt.Sprintf("%s: want an integer, got %v", path, value))
		}
	case "number":
		if _, ok := value.(float64); !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want a number, got %T", path, value))
		}
	case "boolean":
		if _, ok := value.(bool); !ok {
			*errs = append(*errs, fmt.Sprintf("%s: want a boolean, got %T", path, value))
		}
	default:
		*errs = append(*errs, fmt.Sprintf("%s: the checker does not know the type %v", path, sc["type"]))
	}
}

// conforms decodes raw JSON and checks it against the successful answer of an operation.
func (s specDoc) conforms(t *testing.T, operationID string, raw []byte) {
	t.Helper()
	schema, ok := s.responseSchema(operationID)
	if !ok {
		t.Fatalf("%s has no successful JSON answer in the contract", operationID)
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("%s: not JSON: %v", operationID, err)
	}
	var errs []string
	s.check(schema, v, operationID, &errs)
	if len(errs) > 0 {
		t.Errorf("%s does not match the contract:\n  %s\nbody: %s", operationID, strings.Join(errs, "\n  "), raw)
	}
}

func TestTheCheckerCatchesWhatItIsMeantTo(t *testing.T) {
	s := contract(t)
	bad := map[string]string{
		`{"hosts":[{"id":"a","name":"n","status":"connected"}]}`:                                     `"online" is required`,
		`{"hosts":[{"id":"a","name":"n","status":"connected","online":true,"secret":"x"}]}`:          `"secret" is not in the contract`,
		`{"hosts":[{"id":"a","name":"n","status":"weird","online":true}]}`:                           `is not one of`,
		`{"hosts":[{"id":"a","name":"n","status":"connected","online":"yes"}]}`:                      `want a boolean`,
		`{"hosts":[{"id":"a","name":"n","status":"connected","online":true,"last_seen_at":"soon"}]}`: `not a date-time`,
		`{"hosts":null}`: `want an array`,
		`{"hosts":[{"id":1,"name":"n","status":"connected","online":true}]}`: `want a string`,
	}
	for body, want := range bad {
		var errs []string
		var v any
		_ = json.Unmarshal([]byte(body), &v)
		schema, _ := s.responseSchema("listHosts")
		s.check(schema, v, "listHosts", &errs)
		if !strings.Contains(strings.Join(errs, "\n"), want) {
			t.Errorf("%s: wanted %q among %v", body, want, errs)
		}
	}
	var errs []string
	s.check(map[string]any{"oneOf": []any{}}, map[string]any{}, "x", &errs)
	if len(errs) == 0 {
		t.Error("a keyword the checker does not know must fail, not pass")
	}
}

// The fictional dataset is held to the same contract as the controller.
func TestTheDemoDatasetMatchesTheContract(t *testing.T) {
	s := contract(t)
	d, err := apidemo.Load(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	conform := func(operationID string, v any) {
		t.Helper()
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		s.conforms(t, operationID, raw)
	}
	conform("listHosts", map[string]any{"hosts": d.Hosts})
	conform("listStacks", map[string]any{"stacks": d.Stacks})
	conform("listContainers", map[string]any{"containers": d.ListContainers("", "", "")})
	conform("listDeployments", map[string]any{"deployments": d.LatestDeployments(100)})
	conform("listEvents", map[string]any{"events": d.ListEvents(apidemo.EventFilter{Limit: 200})})
	for _, c := range d.Containers {
		conform("getContainer", c)
		for _, tail := range []string{"100", "2000"} {
			l, _ := d.ContainerLogs(c.ID, tail)
			conform("getContainerLogs", l)
		}
	}
	conform("getBackups", d.Backups)
	conform("listStackStats", map[string]any{"stacks": d.StackStats})
	for _, s := range d.HostStats {
		conform("getHostStats", s)
	}
	for _, s := range d.ContainerStats {
		conform("getContainerStats", s)
	}
	// Empty answers are [] and not null: an app's list view relies on it.
	conform("listEvents", map[string]any{"events": d.ListEvents(apidemo.EventFilter{Kind: "nothing-of-this-kind"})})
	conform("listContainers", map[string]any{"containers": d.ListContainers("nobody", "", "")})
}

// And so are the controller's own answers.
func TestTheRealAnswersMatchTheContract(t *testing.T) {
	s := contract(t)
	f := newAPIFixture(t)
	c := seedContainer(t, f)
	if err := f.a.store.CreateStack(store.Stack{ID: "st1", Name: "web", Host: c.HostID, SourceType: "git", Trigger: "manual"}); err != nil {
		t.Fatal(err)
	}
	for _, action := range []string{"up", "down"} {
		if _, err := f.a.store.EnqueueDeployment("st1", c.HostID, "manual", action); err != nil {
			t.Fatal(err)
		}
	}
	sess := f.login(t, "alice", "write")

	get := func(operationID, path string) {
		t.Helper()
		var raw json.RawMessage
		if resp := f.do(t, "GET", path, sess.Token, nil, &raw); resp.StatusCode != 200 {
			t.Fatalf("%s %s = %d", operationID, path, resp.StatusCode)
		}
		s.conforms(t, operationID, raw)
	}
	get("getMe", "/api/v1/me")
	get("listHosts", "/api/v1/hosts")
	get("listStacks", "/api/v1/stacks")
	get("listContainers", "/api/v1/containers")
	get("getContainer", "/api/v1/containers/"+c.ContainerID)
	get("listDeployments", "/api/v1/deployments")
	get("listEvents", "/api/v1/events")

	if err := f.a.store.ApproveHost(c.HostID, "root"); err != nil {
		t.Fatal(err)
	}
	writer := f.patToken(t, "alice", store.ScopeStacksRead, store.ScopeStacksWrite, store.ScopeStacksDeploy)
	if resp := f.do(t, "POST", "/api/v1/stacks", writer, map[string]string{"name": "notes", "source": "local", "host": c.HostID, "compose_content": "services: {}"}, nil); resp.StatusCode != 201 {
		t.Fatalf("createStack = %d", resp.StatusCode)
	}
	var queued struct {
		DeploymentID string `json:"deployment_id"`
	}
	f.do(t, "PUT", "/api/v1/stacks/notes/compose", writer, map[string]string{"compose_content": "services: {a: {image: nginx}}"}, nil)
	f.do(t, "POST", "/api/v1/stacks/notes/deploy", writer, nil, &queued)
	sess.Token = writer
	get("getStack", "/api/v1/stacks/notes")
	get("listStackRevisions", "/api/v1/stacks/notes/revisions")
	get("getDeployment", "/api/v1/deployments/"+queued.DeploymentID)

	var info json.RawMessage
	f.do(t, "GET", "/api/v1/info", "", nil, &info)
	s.conforms(t, "getInfo", info)

	var login json.RawMessage
	if resp := f.do(t, "POST", "/api/v1/auth/login", "", map[string]string{"username": "alice", "password": testPassword, "device_name": "x"}, &login); resp.StatusCode != 201 {
		t.Fatalf("login = %d", resp.StatusCode)
	}
	s.conforms(t, "login", login)
}

// The demo's sign-in and account answers are made of fixed bodies: they must say what the contract says.
func TestTheDemoSignInMatchesTheContract(t *testing.T) {
	s := contract(t)
	d, err := apidemo.Load(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	routes := d.MockDefinition()["routes"].([]map[string]any)
	body := func(method, path string, status int) []byte {
		t.Helper()
		for _, r := range routes {
			m, _ := r["method"].(string)
			if m == "" {
				m = "GET"
			}
			st, _ := r["status"].(int)
			if st == 0 {
				st = 200
			}
			if m == method && r["path"] == path && st == status {
				raw, err := json.Marshal(r["body"])
				if err != nil {
					t.Fatal(err)
				}
				return raw
			}
		}
		t.Fatalf("no %s %s answering %d", method, path, status)
		return nil
	}
	s.conforms(t, "getInfo", body("GET", "/api/v1/info", 200))
	s.conforms(t, "login", body("POST", "/api/v1/auth/login", 201))
	s.conforms(t, "getMe", body("GET", "/api/v1/me", 200))
	s.conforms(t, "getBackups", body("GET", "/api/v1/backups", 200))
	s.conforms(t, "listStackStats", body("GET", "/api/v1/stats/stacks", 200))

	var failure any
	if err := json.Unmarshal(body("POST", "/api/v1/auth/login", 401), &failure); err != nil {
		t.Fatal(err)
	}
	var errs []string
	s.check(s.schema("Error"), failure, "login 401", &errs)
	if len(errs) > 0 {
		t.Fatalf("the failed sign-in does not match the contract: %v", errs)
	}
}
