package actions

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
)

// What keeps the UI and the API from disagreeing: an operation is written once,
// here, and the two doors only translate its answer. The compiler already keeps
// this package off the application struct (it cannot import main); this keeps it
// off HTTP and pages.
func TestActionsKnowNothingOfHTTPNorPages(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no Go files found (%v): the rule has nothing to check, which is itself a mistake", err)
	}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, imp := range f.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if strings.HasPrefix(path, "net/http") || path == "html/template" {
				t.Errorf("%s imports %q: an operation must not know how it was asked", name, path)
			}
		}
	}
}
