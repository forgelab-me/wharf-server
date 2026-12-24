package main

// The tokens made on the web for scripts: each account's own personal access
// tokens (on "Sessions & devices"), and the API clients, which belong to the
// controller and which every admin manages. Either way the clear secret is in
// the page that answers the creation, and nowhere after.

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// scopeChoice is one box of the creation forms.
type scopeChoice struct{ Scope, Label string }

var scopeLabels = map[string]string{
	store.ScopeHostsWrite:           "Enroll, approve and name hosts",
	store.ScopeGitRead:              "Shared Git connections",
	store.ScopeGitWrite:             "Change shared Git connections",
	store.ScopeRegistriesRead:       "Registry credentials (never the passwords)",
	store.ScopeRegistriesWrite:      "Change registry credentials",
	store.ScopeContainersWrite:      "Remove stopped containers",
	store.ScopeImagesRead:           "Images",
	store.ScopeImagesWrite:          "Remove images",
	store.ScopeVolumesRead:          "Volumes",
	store.ScopeVolumesWrite:         "Remove volumes, with their data",
	store.ScopeNetworksRead:         "Networks",
	store.ScopeNetworksWrite:        "Remove networks",
	store.ScopeHostsRead:            "Hosts",
	store.ScopeStacksRead:           "Stacks and deployments",
	store.ScopeStacksWrite:          "Create, change and delete stacks (with deploy: root on the hosts)",
	store.ScopeStacksDeploy:         "Deploy and undeploy stacks (with write: root on the hosts)",
	store.ScopeContainersRead:       "Containers",
	store.ScopeContainersLogs:       "Container logs (they can hold secrets)",
	store.ScopeContainersOperate:    "Restart and stop containers",
	store.ScopeEventsRead:           "Events",
	store.ScopeBackupsRead:          "Backups",
	store.ScopeBackupsWrite:         "Change, run and restore volume backups",
	store.ScopeNotificationsRead:    "Notification settings (never the webhook URL)",
	store.ScopeNotificationsWrite:   "Change notification settings",
	store.ScopeScansRead:            "Vulnerability scanning settings",
	store.ScopeScansWrite:           "Change vulnerability scanning and run it",
	store.ScopeSecretProvidersRead:  "Secret providers (never their credentials)",
	store.ScopeSecretProvidersWrite: "Change secret providers and what stacks read from them",
}

// scopeChoices lists what can be ticked: some are an admin's.
func scopeChoices(admin bool) []scopeChoice {
	var out []scopeChoice
	for _, s := range store.AllScopes() {
		if admin || !store.AdminScope(s) {
			out = append(out, scopeChoice{Scope: s, Label: scopeLabels[s]})
		}
	}
	return out
}

// tokenLifetimes are the choices of the "Expires" list; 0 is until revoked.
var tokenLifetimes = map[string]time.Duration{
	"30": 30 * 24 * time.Hour, "90": 90 * 24 * time.Hour, "365": 365 * 24 * time.Hour, "0": 0,
}

func (a *app) createAccessTokenHandler(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r.Context())
	name := strings.TrimSpace(r.PostFormValue("name"))
	ttl, ok := tokenLifetimes[r.PostFormValue("days")]
	if name == "" || !ok {
		redirectWithError(w, r, "/sessions", "Give the token a name and an expiry.")
		return
	}
	var scopes []string
	for _, s := range r.PostForm["scope"] {
		if !store.AdminScope(s) || isAdmin(r.Context()) {
			scopes = append(scopes, s)
		}
	}
	d, token, err := a.store.CreateAccessToken(username, name, scopes, ttl)
	switch {
	case errors.Is(err, store.ErrNoScope):
		redirectWithError(w, r, "/sessions", "Tick what the token may do.")
		return
	case errors.Is(err, store.ErrTooManyDevices):
		redirectWithError(w, r, "/sessions", "This account has as many tokens as it can: revoke one first.")
		return
	case err != nil:
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "token.create", d.Name, d.Scope)
	w.Header().Set("Cache-Control", "no-store")
	a.renderSessions(w, r, token)
}

func (a *app) revokeAccessTokenHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := a.store.GetDevice(id)
	if err == nil && d.Kind != store.KindPAT {
		err = store.ErrNotFound
	}
	if err == nil {
		err = a.store.RevokeDevice(id, ownerFilter(r))
	}
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "token.revoke", d.Name, "token of "+d.Username)
	redirectWithSavedMessage(w, r, sessionsURL(r), "Token revoked")
}

func (a *app) apiClientsHandler(w http.ResponseWriter, r *http.Request) {
	a.renderAPIClients(w, r, store.APIClient{}, "", false)
}

// renderAPIClients lists the clients; shown and secret are set right after a
// creation or a rotation, the one time the secret is shown.
func (a *app) renderAPIClients(w http.ResponseWriter, r *http.Request, shown store.APIClient, secret string, rotated bool) {
	clients, err := a.store.ListAPIClients()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	render(w, r, "layout", "api_clients.html", map[string]any{
		"Title":        "API clients",
		"Nav":          "api-clients",
		"Clients":      clients,
		"Shown":        shown,
		"Secret":       secret,
		"Rotated":      rotated,
		"ScopeChoices": scopeChoices(true),
	})
}

func (a *app) createAPIClientHandler(w http.ResponseWriter, r *http.Request) {
	name := r.PostFormValue("name")
	c, secret, err := a.store.CreateAPIClient(name, r.PostForm["scope"], usernameFromContext(r.Context()))
	switch {
	case errors.Is(err, store.ErrNoScope):
		redirectWithError(w, r, "/settings/api-clients", "Tick what the client may do.")
		return
	case errors.Is(err, store.ErrClientName):
		redirectWithError(w, r, "/settings/api-clients", "Choose a name no other API client has.")
		return
	case err != nil:
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "api_client.create", c.Name, c.Scope)
	w.Header().Set("Cache-Control", "no-store")
	a.renderAPIClients(w, r, c, secret, false)
}

func (a *app) rotateAPIClientHandler(w http.ResponseWriter, r *http.Request) {
	c, secret, err := a.store.RotateAPIClientSecret(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "api_client.rotate", c.Name, "")
	w.Header().Set("Cache-Control", "no-store")
	a.renderAPIClients(w, r, c, secret, true)
}

func (a *app) deleteAPIClientHandler(w http.ResponseWriter, r *http.Request) {
	c, err := a.store.DeleteAPIClient(r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "api_client.delete", c.Name, "")
	redirectWithSavedMessage(w, r, "/settings/api-clients", "API client deleted")
}
