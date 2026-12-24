package main

import (
	"html"
	"net/url"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func TestAnSSHGitConnection(t *testing.T) {
	f := newWebFixture(t)

	rec := f.post(f.root, "/git-connections", url.Values{"name": {"Home Gitea"}, "auth_kind": {"ssh_key"}})
	f.done(t, rec)
	if rec.Header().Get("Location") != "/git-connections/home-gitea" {
		t.Fatalf("redirected to %s", rec.Header().Get("Location"))
	}
	pub, err := f.a.keys.ConnectionSSHPublicKey("home-gitea")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.audited(t); got != "root git_connection.create Home Gitea ssh_key" {
		t.Errorf("audit = %q", got)
	}
	// The template escapes the "+" of a key.
	if page := html.UnescapeString(f.get(f.alice, "/git-connections/home-gitea").Body.String()); !strings.Contains(page, strings.Fields(pub)[1]) || strings.Contains(page, "PRIVATE KEY") {
		t.Error("the page shows the public key, never the private one")
	}
	if rec := f.get(f.alice, "/git-connections"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "Home Gitea") {
		t.Errorf("list = %d", rec.Code)
	}

	f.done(t, f.post(f.root, "/git-connections/home-gitea/regenerate-key", nil))
	if after, _ := f.a.keys.ConnectionSSHPublicKey("home-gitea"); after == pub || after == "" {
		t.Error("the key must have changed")
	}
	f.done(t, f.post(f.root, "/git-connections/home-gitea/rename", url.Values{"name": {"Forge"}}))
	if c, _ := f.a.store.GetGitConnection("home-gitea"); c.Name != "Forge" {
		t.Errorf("name = %q", c.Name)
	}
	f.refused(t, f.post(f.root, "/git-connections/home-gitea/rename", url.Values{"name": {" "}}), "can't be empty")
	f.refused(t, f.post(f.root, "/git-connections/home-gitea/credential", url.Values{"username": {"me"}, "password": {"x"}}), "does not use a username")

	// A connection a stack still uses stays.
	f.stack(t, store.Stack{ID: "repo", SourceType: "git", Branch: "main", GitConnectionID: "home-gitea"})
	f.refused(t, f.post(f.root, "/git-connections/home-gitea/delete", nil), "still use this connection")
	if err := f.a.store.DeleteStack("repo"); err != nil {
		t.Fatal(err)
	}
	f.done(t, f.post(f.root, "/git-connections/home-gitea/delete", nil))
	if _, err := f.a.store.GetGitConnection("home-gitea"); err == nil {
		t.Error("the connection is still stored")
	}
	if _, err := f.a.keys.ConnectionSSHPrivateKey("home-gitea"); err == nil {
		t.Error("its key is still in the custodian")
	}
}

func TestAPasswordGitConnection(t *testing.T) {
	f := newWebFixture(t)
	f.done(t, f.post(f.root, "/git-connections", url.Values{
		"name": {"azure"}, "auth_kind": {"http_password"}, "username": {"me"}, "password": {"pat-one"}}))

	credential := func(user, password string) {
		t.Helper()
		f.done(t, f.post(f.root, "/git-connections/azure/credential", url.Values{"username": {user}, "password": {password}}))
	}
	check := func(user, password string) {
		t.Helper()
		if u, p, err := f.a.keys.ConnectionHTTPCredential("azure"); err != nil || u != user || p != password {
			t.Errorf("credential = %q %q %v", u, p, err)
		}
	}
	check("me", "pat-one")
	credential("you", "") // a blank password keeps the stored one
	check("you", "pat-one")
	credential("you", "pat-two")
	check("you", "pat-two")

	if page := f.get(f.root, "/git-connections/azure").Body.String(); !strings.Contains(page, "you") || strings.Contains(page, "pat-two") {
		t.Error("the page shows the user name, never the password")
	}
	f.refused(t, f.post(f.root, "/git-connections/azure/credential", url.Values{"username": {" "}}), "can't be empty")
	if rec := f.post(f.root, "/git-connections/azure/regenerate-key", nil); rec.Code != 400 {
		t.Errorf("regenerating a key it does not have = %d", rec.Code)
	}
}

func TestGitConnectionsAreManagedByAdmins(t *testing.T) {
	f := newWebFixture(t)
	f.done(t, f.post(f.root, "/git-connections", url.Values{"name": {"forge"}}))

	for _, path := range []string{"", "/forge/regenerate-key", "/forge/rename", "/forge/credential", "/forge/delete"} {
		if rec := f.post(f.alice, "/git-connections"+path, url.Values{"name": {"mine"}}); rec.Code != 403 {
			t.Errorf("an operator on %q = %d", path, rec.Code)
		}
	}
	if rec := f.get(f.root, "/git-connections/new"); rec.Code != 200 {
		t.Errorf("form = %d", rec.Code)
	}
	for _, path := range []string{"/ghost/regenerate-key", "/ghost/credential", "/ghost/delete"} {
		if rec := f.post(f.root, "/git-connections"+path, nil); rec.Code != 404 {
			t.Errorf("%s = %d", path, rec.Code)
		}
	}
}

func TestRefusedGitConnection(t *testing.T) {
	f := newWebFixture(t)

	if rec := f.post(f.root, "/git-connections", url.Values{"name": {" "}}); rec.Code != 400 {
		t.Errorf("no name = %d", rec.Code)
	}
	// A refused connection leaves nothing behind, so the name stays free.
	for name, form := range map[string]url.Values{
		"no password": {"name": {"halfway"}, "auth_kind": {"http_password"}, "username": {"me"}},
		"bad key":     {"name": {"badkey"}, "key_source": {"import"}, "private_key": {"not a key"}},
	} {
		if rec := f.post(f.root, "/git-connections", form); rec.Code != 400 {
			t.Errorf("%s = %d", name, rec.Code)
		}
	}
	if left, _ := f.a.store.ListGitConnections(); len(left) != 0 {
		t.Errorf("%d connections left behind", len(left))
	}
	f.done(t, f.post(f.root, "/git-connections", url.Values{"name": {"halfway"}}))
	if rec := f.post(f.root, "/git-connections", url.Values{"name": {"halfway"}}); rec.Code != 409 {
		t.Errorf("the same name twice = %d", rec.Code)
	}
	if _, err := f.a.keys.ConnectionSSHPublicKey("halfway"); err != nil {
		t.Error("the refused second one must not have touched the first one's key:", err)
	}
}
