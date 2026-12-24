package main

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A page must ask for the stylesheet of its own build: without the fingerprint, a cache
// serves the previous release's file and the new markup is left unstyled.
func TestStylesheetAddressCarriesItsFingerprint(t *testing.T) {
	css, err := staticFS.ReadFile("web/static/style.css")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(css)
	want := `href="/static/style.css?v=` + hex.EncodeToString(sum[:4]) + `"`

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/change-password", nil)
	render(w, r, "auth_layout", "change_password.html", map[string]any{"Title": "Change password"})
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), want) {
		t.Errorf("the page does not link %s", want)
	}

	// Both layouts, the signed-in one and the sign-in one.
	layout, err := templatesFS.ReadFile("web/templates/layout.html")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(layout), `href="{{styleURL}}"`); n != 2 {
		t.Errorf("layout.html links the stylesheet through styleURL %d times, want 2", n)
	}
}
