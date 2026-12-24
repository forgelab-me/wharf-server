package main

import (
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// loginScopes signs user in asking for exactly these scopes.
func (f *apiFixture) loginScopes(t *testing.T, user string, scopes ...string) apiSession {
	t.Helper()
	var s apiSession
	resp := f.do(t, "POST", "/api/v1/auth/login", "", map[string]any{
		"username": user, "password": testPassword, "device_name": user + "'s phone", "scopes": scopes,
	}, &s)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("login %s %v = %d", user, scopes, resp.StatusCode)
	}
	return s
}

// patToken is a personal access token of user holding exactly these scopes,
// the way a script gets the ones a sign-in never gives.
func (f *apiFixture) patToken(t *testing.T, user string, scopes ...string) string {
	t.Helper()
	_, token, err := f.a.store.CreateAccessToken(user, "script", scopes, time.Hour)
	if err != nil {
		t.Fatalf("token for %s %v: %v", user, scopes, err)
	}
	return token
}

// signInScopes is every scope a sign-in can give.
func signInScopes() []string {
	return slices.DeleteFunc(store.AllScopes(), store.Configures)
}

// Every route behind a token opens for its own scope and for no other.
func TestAPIEachRouteNeedsItsScope(t *testing.T) {
	routes := []struct{ method, path, scope string }{
		{"GET", "/api/v1/notifications", store.ScopeNotificationsRead},
		{"PUT", "/api/v1/notifications/target", store.ScopeNotificationsWrite},
		{"DELETE", "/api/v1/notifications/target", store.ScopeNotificationsWrite},
		{"POST", "/api/v1/notifications/test", store.ScopeNotificationsWrite},
		{"PUT", "/api/v1/notifications/alerts", store.ScopeNotificationsWrite},
		{"GET", "/api/v1/vulnerability-scanning", store.ScopeScansRead},
		{"PUT", "/api/v1/vulnerability-scanning", store.ScopeScansWrite},
		{"POST", "/api/v1/vulnerability-scanning/scan", store.ScopeScansWrite},
		{"POST", "/api/v1/vulnerability-scanning/update-database", store.ScopeScansWrite},
		{"DELETE", "/api/v1/vulnerability-scanning/data", store.ScopeScansWrite},
		{"PUT", "/api/v1/vulnerability-scanning/threat-intel", store.ScopeScansWrite},
		{"POST", "/api/v1/vulnerability-scanning/threat-intel/refresh", store.ScopeScansWrite},
		{"GET", "/api/v1/secret-providers", store.ScopeSecretProvidersRead},
		{"POST", "/api/v1/secret-providers", store.ScopeSecretProvidersWrite},
		{"PUT", "/api/v1/secret-providers/nope", store.ScopeSecretProvidersWrite},
		{"DELETE", "/api/v1/secret-providers/nope", store.ScopeSecretProvidersWrite},
		{"POST", "/api/v1/secret-providers/nope/test", store.ScopeSecretProvidersWrite},
		{"GET", "/api/v1/stacks/nope/secret-bindings", store.ScopeSecretProvidersRead},
		{"PUT", "/api/v1/stacks/nope/secret-bindings/vault", store.ScopeSecretProvidersWrite},
		{"DELETE", "/api/v1/stacks/nope/secret-bindings/vault", store.ScopeSecretProvidersWrite},
		{"POST", "/api/v1/stacks/nope/secret-bindings/vault/test", store.ScopeSecretProvidersWrite},
		{"GET", "/api/v1/stacks/nope/updates", store.ScopeStacksRead},
		{"PUT", "/api/v1/stacks/nope/images/web/policy", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/images/web/apply", store.ScopeStacksDeploy},
		{"PUT", "/api/v1/stacks/nope/certificates/policy", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/certificates/apply", store.ScopeStacksDeploy},
		{"GET", "/api/v1/hosts", store.ScopeHostsRead},
		{"GET", "/api/v1/hosts/nope/stats", store.ScopeHostsRead},
		{"POST", "/api/v1/hosts/enrollment-token", store.ScopeHostsWrite},
		{"POST", "/api/v1/hosts/nope/approve", store.ScopeHostsWrite},
		{"POST", "/api/v1/hosts/nope/reject", store.ScopeHostsWrite},
		{"POST", "/api/v1/hosts/nope/rename", store.ScopeHostsWrite},
		{"POST", "/api/v1/hosts/nope/address", store.ScopeHostsWrite},
		{"GET", "/api/v1/git-connections", store.ScopeGitRead},
		{"POST", "/api/v1/git-connections", store.ScopeGitWrite},
		{"DELETE", "/api/v1/git-connections/nope", store.ScopeGitWrite},
		{"POST", "/api/v1/git-connections/nope/rename", store.ScopeGitWrite},
		{"PUT", "/api/v1/git-connections/nope/credential", store.ScopeGitWrite},
		{"POST", "/api/v1/git-connections/nope/regenerate-key", store.ScopeGitWrite},
		{"GET", "/api/v1/registries", store.ScopeRegistriesRead},
		{"PUT", "/api/v1/registries/ghcr.io", store.ScopeRegistriesWrite},
		{"DELETE", "/api/v1/registries/ghcr.io", store.ScopeRegistriesWrite},
		{"GET", "/api/v1/images", store.ScopeImagesRead},
		{"GET", "/api/v1/volumes", store.ScopeVolumesRead},
		{"GET", "/api/v1/networks", store.ScopeNetworksRead},
		{"DELETE", "/api/v1/images/h/nope", store.ScopeImagesWrite},
		{"DELETE", "/api/v1/volumes/h/nope", store.ScopeVolumesWrite},
		{"DELETE", "/api/v1/networks/h/nope", store.ScopeNetworksWrite},
		{"DELETE", "/api/v1/containers/nope", store.ScopeContainersWrite},
		{"GET", "/api/v1/stacks", store.ScopeStacksRead},
		{"GET", "/api/v1/deployments", store.ScopeStacksRead},
		{"GET", "/api/v1/deployments/nope", store.ScopeStacksRead},
		{"POST", "/api/v1/stacks", store.ScopeStacksWrite},
		{"GET", "/api/v1/stacks/nope", store.ScopeStacksWrite},
		{"DELETE", "/api/v1/stacks/nope", store.ScopeStacksWrite},
		{"PUT", "/api/v1/stacks/nope/compose", store.ScopeStacksWrite},
		{"PUT", "/api/v1/stacks/nope/secrets", store.ScopeStacksWrite},
		{"DELETE", "/api/v1/stacks/nope/secrets", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/rename", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/trigger", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/source", store.ScopeStacksWrite},
		{"GET", "/api/v1/stacks/nope/revisions", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/revisions/1/restore", store.ScopeStacksWrite},
		{"POST", "/api/v1/stacks/nope/deploy", store.ScopeStacksDeploy},
		{"POST", "/api/v1/stacks/nope/undeploy", store.ScopeStacksDeploy},
		{"GET", "/api/v1/stats/stacks", store.ScopeStacksRead},
		{"GET", "/api/v1/containers", store.ScopeContainersRead},
		{"GET", "/api/v1/containers/abc123", store.ScopeContainersRead},
		{"GET", "/api/v1/containers/abc123/stats", store.ScopeContainersRead},
		{"GET", "/api/v1/containers/abc123/logs", store.ScopeContainersLogs},
		{"GET", "/api/v1/events", store.ScopeEventsRead},
		{"GET", "/api/v1/backups", store.ScopeBackupsRead},
		{"GET", "/api/v1/backup-destinations", store.ScopeBackupsRead},
		{"POST", "/api/v1/backup-destinations", store.ScopeBackupsWrite},
		{"PUT", "/api/v1/backup-destinations/nope", store.ScopeBackupsWrite},
		{"DELETE", "/api/v1/backup-destinations/nope", store.ScopeBackupsWrite},
		{"POST", "/api/v1/backup-destinations/nope/test", store.ScopeBackupsWrite},
		{"GET", "/api/v1/backup-jobs", store.ScopeBackupsRead},
		{"POST", "/api/v1/backup-jobs", store.ScopeBackupsWrite},
		{"PUT", "/api/v1/backup-jobs/nope", store.ScopeBackupsWrite},
		{"DELETE", "/api/v1/backup-jobs/nope", store.ScopeBackupsWrite},
		{"POST", "/api/v1/backup-jobs/nope/init", store.ScopeBackupsWrite},
		{"POST", "/api/v1/backup-jobs/nope/unlock", store.ScopeBackupsWrite},
		{"POST", "/api/v1/backup-jobs/nope/run", store.ScopeBackupsWrite},
		{"GET", "/api/v1/backup-jobs/nope/snapshots", store.ScopeBackupsRead},
		{"POST", "/api/v1/backup-jobs/nope/restore", store.ScopeBackupsWrite},
		{"GET", "/api/v1/backup-runs/nope", store.ScopeBackupsRead},
		{"POST", "/api/v1/containers/abc123/restart", store.ScopeContainersOperate},
		{"POST", "/api/v1/containers/abc123/stop", store.ScopeContainersOperate},
	}
	f := newAPIFixture(t)
	seedContainer(t, f)
	for _, route := range routes {
		var others []string
		for _, scope := range store.AllScopes() {
			if scope != route.scope {
				others = append(others, scope)
			}
		}
		// Tokens made on the web: the only ones that can hold every scope.
		without := f.patToken(t, "root", others...)
		if st, code := errCode(t, f, route.method, route.path, without, nil); st != 403 || code != "insufficient_scope" {
			t.Errorf("%s %s without %s = %d %s", route.method, route.path, route.scope, st, code)
		}
		only := f.patToken(t, "root", route.scope)
		if _, code := errCode(t, f, route.method, route.path, only, nil); code == "insufficient_scope" || code == "unauthorized" {
			t.Errorf("%s %s with %s = %s", route.method, route.path, route.scope, code)
		}
		// An account holds a limited number of devices.
		tokens, err := f.a.store.ListAccessTokens("root")
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range tokens {
			if err := f.a.store.RevokeDevice(d.ID, "root"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestAPIScopesAskedAtSignIn(t *testing.T) {
	f := newAPIFixture(t)

	// Asking for nothing gives every read, and no way to act.
	s := f.loginScopes(t, "alice")
	reads := []string{"hosts:read", "stacks:read", "containers:read", "containers:logs", "events:read", "backups:read", "git:read", "registries:read", "images:read", "volumes:read", "networks:read", "notifications:read", "scans:read", "secret-providers:read"}
	if !slices.Equal(s.Device.Scopes, reads) {
		t.Errorf("default scopes = %v", s.Device.Scopes)
	}
	// A newer app may ask for a scope this controller has never heard of: it
	// is left out, and the answer says what was granted.
	s = f.loginScopes(t, "alice", "stacks:purge", "events:read", "hosts:read", "hosts:read")
	if !slices.Equal(s.Device.Scopes, []string{"hosts:read", "events:read"}) {
		t.Errorf("granted = %v", s.Device.Scopes)
	}
	// Changing and deploying stacks is root on the hosts, and nothing shows
	// what an app asks: a sign-in does not give it.
	s = f.loginScopes(t, "root", "stacks:write", "stacks:deploy", "hosts:read")
	if !slices.Equal(s.Device.Scopes, []string{"hosts:read"}) {
		t.Errorf("granted at sign-in = %v", s.Device.Scopes)
	}
	// Nothing known at all is a mistake, not a token that opens nothing.
	if st, code := errCode(t, f, "POST", "/api/v1/auth/login", "", map[string]any{
		"username": "alice", "password": testPassword, "scopes": []string{"write"},
	}); st != 400 || code != "invalid_request" {
		t.Errorf("unknown scopes only = %d %s", st, code)
	}
}

// /me says what the token can do today: the account's role takes its part.
func TestAPIMeReportsWhatTheRoleAllows(t *testing.T) {
	f := newAPIFixture(t)
	for _, c := range []struct {
		user string
		want []string
	}{
		{"root", signInScopes()},
		{"alice", []string{"hosts:read", "stacks:read", "containers:read", "containers:logs", "containers:operate", "events:read", "git:read", "images:read", "volumes:read", "networks:read"}},
	} {
		s := f.loginScopes(t, c.user, store.AllScopes()...)
		var me struct {
			Device apiDevice `json:"device"`
			Scopes []string  `json:"scopes"`
		}
		f.do(t, "GET", "/api/v1/me", s.Token, nil, &me)
		if !slices.Equal(me.Scopes, c.want) || !slices.Equal(me.Device.Scopes, signInScopes()) {
			t.Errorf("%s: me.scopes = %v, device.scopes = %v", c.user, me.Scopes, me.Device.Scopes)
		}
	}
}
