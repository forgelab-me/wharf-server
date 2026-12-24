package main

// docs/openapi.yaml is the machine-readable contract (it is what a Swift
// client gets generated from), and a contract nobody checks drifts. This test
// reads the routes out of apiMux's own source and holds the file to them: the
// same operations, the same need for a token, the same scope -- and a 401 (a
// 403 too where there is a scope) documented wherever one is needed, and no
// dangling $ref.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/forgelab-me/wharf-server/internal/store"
)

type routeInfo struct {
	secured bool   // wrapped in apiAuth
	scope   string // the scope apiRequireScope asks for, "" for none
}

// scopeConstants maps the store's constant names, as apiMux spells them.
var scopeConstants = map[string]string{
	"ScopeHostsRead": store.ScopeHostsRead, "ScopeStacksRead": store.ScopeStacksRead,
	"ScopeStacksWrite": store.ScopeStacksWrite, "ScopeStacksDeploy": store.ScopeStacksDeploy,
	"ScopeHostsWrite": store.ScopeHostsWrite, "ScopeGitRead": store.ScopeGitRead, "ScopeGitWrite": store.ScopeGitWrite,
	"ScopeRegistriesRead": store.ScopeRegistriesRead, "ScopeRegistriesWrite": store.ScopeRegistriesWrite,
	"ScopeContainersWrite": store.ScopeContainersWrite,
	"ScopeImagesRead":      store.ScopeImagesRead, "ScopeImagesWrite": store.ScopeImagesWrite,
	"ScopeVolumesRead": store.ScopeVolumesRead, "ScopeVolumesWrite": store.ScopeVolumesWrite,
	"ScopeNetworksRead": store.ScopeNetworksRead, "ScopeNetworksWrite": store.ScopeNetworksWrite,
	"ScopeContainersRead": store.ScopeContainersRead, "ScopeContainersLogs": store.ScopeContainersLogs,
	"ScopeContainersOperate": store.ScopeContainersOperate, "ScopeEventsRead": store.ScopeEventsRead,
	"ScopeBackupsRead": store.ScopeBackupsRead, "ScopeBackupsWrite": store.ScopeBackupsWrite,
	"ScopeNotificationsRead": store.ScopeNotificationsRead, "ScopeNotificationsWrite": store.ScopeNotificationsWrite,
	"ScopeScansRead": store.ScopeScansRead, "ScopeScansWrite": store.ScopeScansWrite,
	"ScopeSecretProvidersRead": store.ScopeSecretProvidersRead, "ScopeSecretProvidersWrite": store.ScopeSecretProvidersWrite,
}

// apiRoutes reads the "METHOD /path" patterns registered in apiMux. What is
// not the API's own -- the health check, the webhook receiver the API carries
// when the UI is off, the JSON 404 catch-all -- is not part of the contract.
func apiRoutes(t *testing.T) map[string]routeInfo {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "api.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	mentions := func(e ast.Expr, name string) bool {
		found := false
		ast.Inspect(e, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.SelectorExpr:
				found = found || x.Sel.Name == name
			case *ast.Ident:
				found = found || x.Name == name
			}
			return true
		})
		return found
	}
	routes := map[string]routeInfo{}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "apiMux" {
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 2 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || sel.Sel.Name != "HandleFunc" {
				return true
			}
			lit, ok := call.Args[0].(*ast.BasicLit)
			if !ok {
				return true
			}
			pattern, _ := strconv.Unquote(lit.Value)
			if !strings.HasPrefix(pattern, "GET /api/") && !strings.HasPrefix(pattern, "POST /api/") && !strings.HasPrefix(pattern, "PUT /api/") && !strings.HasPrefix(pattern, "DELETE /api/") {
				return true // /healthz, /hooks/{id}, the catch-all
			}
			info := routeInfo{secured: mentions(call.Args[1], "apiAuth")}
			for name, scope := range scopeConstants {
				if mentions(call.Args[1], name) {
					info.scope = scope
				}
			}
			routes[pattern] = info
			return true
		})
	}
	if len(routes) == 0 {
		t.Fatal("no API routes found in apiMux: the test is reading the wrong thing")
	}
	return routes
}

func loadSpec(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("docs/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec map[string]any
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("docs/openapi.yaml is not valid YAML: %v", err)
	}
	return spec
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func TestOpenAPIMatchesTheRoutes(t *testing.T) {
	routes := apiRoutes(t)
	spec := loadSpec(t)
	if spec["openapi"] == nil {
		t.Fatal("no openapi version in the spec")
	}
	global, _ := spec["security"].([]any)

	documented := map[string]map[string]any{} // "GET /api/v1/me" -> operation
	for path, item := range asMap(spec["paths"]) {
		for method, op := range asMap(item) {
			if m := strings.ToUpper(method); m == "GET" || m == "POST" || m == "DELETE" || m == "PUT" || m == "PATCH" {
				documented[m+" "+path] = asMap(op)
			}
		}
	}

	var missing, extra []string
	for pattern := range routes {
		if documented[pattern] == nil {
			missing = append(missing, pattern)
		}
	}
	for pattern := range documented {
		if _, ok := routes[pattern]; !ok {
			extra = append(extra, pattern)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("served but not in docs/openapi.yaml: %s", strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		t.Errorf("in docs/openapi.yaml but not served: %s", strings.Join(extra, ", "))
	}

	ids := map[string]string{}
	for pattern, op := range documented {
		route, ok := routes[pattern]
		if !ok {
			continue
		}
		// Does the operation say it needs a token? Its own `security` wins
		// over the document's; an empty list means "no token".
		sec, own := op["security"].([]any)
		needsToken := len(global) > 0
		if own {
			needsToken = len(sec) > 0
		}
		if needsToken != route.secured {
			t.Errorf("%s: the spec says token=%v, the route is wrapped in apiAuth=%v", pattern, needsToken, route.secured)
		}
		scope, _ := op["x-scope"].(string)
		if scope != route.scope {
			t.Errorf("%s: x-scope=%q in the spec, the route asks for %q", pattern, scope, route.scope)
		}
		responses := asMap(op["responses"])
		if len(responses) == 0 {
			t.Errorf("%s: no responses documented", pattern)
		}
		if route.scope != "" && responses["403"] == nil {
			t.Errorf("%s: needs %s but documents no 403", pattern, route.scope)
		}
		if route.secured && responses["401"] == nil {
			t.Errorf("%s: needs a token but documents no 401", pattern)
		}
		id, _ := op["operationId"].(string)
		if id == "" {
			t.Errorf("%s: no operationId (a generated client names its methods from it)", pattern)
		} else if other, dup := ids[id]; dup {
			t.Errorf("operationId %q is on both %s and %s", id, other, pattern)
		}
		ids[id] = pattern
	}
}

func TestOpenAPIRefsResolve(t *testing.T) {
	spec := loadSpec(t)
	var walk func(v any, where string)
	walk = func(v any, where string) {
		switch x := v.(type) {
		case map[string]any:
			for k, child := range x {
				if k == "$ref" {
					ref, _ := child.(string)
					cur := any(spec)
					for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
						cur = asMap(cur)[part]
					}
					if !strings.HasPrefix(ref, "#/") || cur == nil {
						t.Errorf("%s: $ref %q points at nothing", where, ref)
					}
					continue
				}
				walk(child, where+"/"+k)
			}
		case []any:
			for i, child := range x {
				walk(child, where+"/"+strconv.Itoa(i))
			}
		}
	}
	walk(spec, "")
}
