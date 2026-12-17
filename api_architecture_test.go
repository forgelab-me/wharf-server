package main

// The rule that keeps the UI and the API from disagreeing: what an action *is*
// (cf. actions_containers.go) is written once, in an actions_*.go file, and
// the two doors only translate its answer. For that to hold -- and for the
// files to be movable into a package of their own one day -- an actions file
// must know nothing of HTTP and must not reach for the application struct.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

var forbiddenInActions = map[string]string{
	"net/http":          "an action must not know about HTTP",
	"html/template":     "an action must not render pages",
	"net/http/httptest": "an action must not know about HTTP",
}

func TestActionsKnowNothingOfHTTPNorTheAppStruct(t *testing.T) {
	files, err := filepath.Glob("actions_*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no actions_*.go files found (%v): the rule has nothing to check, which is itself a mistake", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if why, bad := forbiddenInActions[path]; bad {
				t.Errorf("%s imports %q: %s", name, path, why)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			// *app, as a receiver, a parameter or a field: the application
			// struct is the UI and the API's business, not an action's.
			if star, ok := n.(*ast.StarExpr); ok {
				if id, ok := star.X.(*ast.Ident); ok && id.Name == "app" {
					t.Errorf("%s:%d uses *app: an action takes the small interface it needs instead",
						name, fset.Position(star.Pos()).Line)
				}
			}
			return true
		})
	}
}
