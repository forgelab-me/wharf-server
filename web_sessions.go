package main

// The "Sessions & devices" page: what is signed in to an account, its browsers
// and the phones running the app (cf. api_devices.go), and the buttons that sign
// them out. Every account manages its own. An admin can also see everyone's and
// disconnect them one at a time (the lost phone).

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func (a *app) sessionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /sessions", a.sessionsHandler)
	mux.HandleFunc("POST /sessions/phones/disconnect-all", a.disconnectPhonesHandler)
	mux.HandleFunc("POST /sessions/phones/{id}/disconnect", a.disconnectPhoneHandler)
	mux.HandleFunc("POST /sessions/browsers/disconnect-others", a.disconnectOtherBrowsersHandler)
	mux.HandleFunc("POST /sessions/browsers/{id}/disconnect", a.disconnectBrowserHandler)
	mux.HandleFunc("POST /sessions/tokens", a.createAccessTokenHandler)
	mux.HandleFunc("POST /sessions/tokens/{id}/revoke", a.revokeAccessTokenHandler)
}

func sessionToken(r *http.Request) string {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// ownerFilter is whose phones and browsers the caller may sign out: their own,
// or anybody's ("") for an admin.
func ownerFilter(r *http.Request) string {
	if isAdmin(r.Context()) {
		return ""
	}
	return usernameFromContext(r.Context())
}

// sessionsURL is the list the caller came from.
func sessionsURL(r *http.Request) string {
	if isAdmin(r.Context()) && r.FormValue("all") == "1" {
		return "/sessions?all=1"
	}
	return "/sessions"
}

func (a *app) sessionsHandler(w http.ResponseWriter, r *http.Request) {
	a.renderSessions(w, r, "")
}

// renderSessions draws the page; newToken is set right after a personal access
// token is made, the one time it is shown.
func (a *app) renderSessions(w http.ResponseWriter, r *http.Request, newToken string) {
	all := isAdmin(r.Context()) && r.URL.Query().Get("all") == "1"
	owner := usernameFromContext(r.Context())
	if all {
		owner = ""
	}
	phones, err := a.store.ListDevices(owner)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	tokens, err := a.store.ListAccessTokens(owner)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	browsers, err := a.store.ListSessions(owner, sessionToken(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	render(w, r, "layout", "sessions.html", map[string]any{
		"Title":    "Sessions & devices",
		"Nav":      "sessions",
		"All":      all,
		"Phones":   phones,
		"Browsers": browsers,

		"Tokens":       tokens,
		"NewToken":     newToken,
		"NeverExpires": store.NeverExpires,
		"ScopeChoices": scopeChoices(isAdmin(r.Context())),
	})
}

func (a *app) disconnectPhoneHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	d, err := a.store.GetDevice(id)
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
	a.audit(r, "device.revoke", d.Name, "device of "+d.Username)
	redirectWithSavedMessage(w, r, sessionsURL(r), "Phone disconnected")
}

func (a *app) disconnectPhonesHandler(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r.Context())
	n, err := a.store.RevokeDevices(username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "device.revoke_all", username, fmt.Sprintf("%d device(s)", n))
	redirectWithSavedMessage(w, r, "/sessions", "Phones disconnected")
}

func (a *app) disconnectBrowserHandler(w http.ResponseWriter, r *http.Request) {
	s, err := a.store.RevokeSession(r.PathValue("id"), ownerFilter(r))
	if errors.Is(err, store.ErrNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "session.revoke", s.Username, "")
	redirectWithSavedMessage(w, r, sessionsURL(r), "Browser signed out")
}

func (a *app) disconnectOtherBrowsersHandler(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r.Context())
	n, err := a.store.RevokeOtherSessions(username, sessionToken(r))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	a.audit(r, "session.revoke_others", username, fmt.Sprintf("%d session(s)", n))
	redirectWithSavedMessage(w, r, "/sessions", "Other browsers signed out")
}
