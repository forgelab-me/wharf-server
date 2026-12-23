package main

// API clients (cf. internal/store/apiclients.go) at the API's door: the OAuth
// 2.0 token endpoint, client credentials grant only, and the check of the
// tokens it gives. The endpoint's requests and answers follow RFC 6749, not the
// rest of this API, so that any OAuth tool can use it.

import (
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func oauthFail(w http.ResponseWriter, status int, code string) {
	apiWriteJSON(w, status, map[string]string{"error": code})
}

// apiOAuthTokenHandler serves POST /api/v1/oauth/token. There is no lockout: a
// secret is 32 random bytes and cannot be guessed, and locking a client id out
// would let anyone who knows it stop the scripts that use it.
func (a *app) apiOAuthTokenHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		oauthFail(w, http.StatusBadRequest, "invalid_request")
		return
	}
	// PostForm only: a secret in the URL would end up in logs.
	if r.PostForm.Get("grant_type") != "client_credentials" {
		oauthFail(w, http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id == "" || secret == "" {
		oauthFail(w, http.StatusBadRequest, "invalid_request")
		return
	}

	token, scope, c, err := a.store.IssueClientToken(id, secret, strings.Fields(r.PostForm.Get("scope")))
	switch {
	case errors.Is(err, store.ErrInvalidClient):
		a.auditClientFailure(r, c)
		w.Header().Set("WWW-Authenticate", `Basic realm="wharf"`)
		oauthFail(w, http.StatusUnauthorized, "invalid_client")
	case errors.Is(err, store.ErrNoScope):
		oauthFail(w, http.StatusBadRequest, "invalid_scope")
	case err != nil:
		log.Println("api: client token:", err)
		oauthFail(w, http.StatusInternalServerError, "server_error")
	default:
		apiWriteJSON(w, http.StatusOK, map[string]any{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   int(store.ClientTokenTTL.Seconds()),
			"scope":        scope,
		})
	}
}

// auditClientFailure records a wrong secret for a client that exists. The login
// limiter only bounds how much of the journal a stranger can fill: it does not
// refuse the client anything.
func (a *app) auditClientFailure(r *http.Request, c store.APIClient) {
	if c.ID == "" {
		return
	}
	key := "client:" + c.ID
	if quiet, _ := globalLoginLimiter.check(key); quiet {
		return
	}
	globalLoginLimiter.recordFailure(key)
	from, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		from = r.RemoteAddr
	}
	a.auditSystem("anonymous", "auth.login_failed", c.Name, "api client · from "+from)
}

// apiClientAuth is apiAuth for a client's token. A client is not a person: it
// acts under its own name, and what it may do is exactly its scopes.
func (a *app) apiClientAuth(token string, next http.HandlerFunc, w http.ResponseWriter, r *http.Request) {
	c, scope, expiresAt, err := a.store.AuthenticateClientToken(token)
	if errors.Is(err, store.ErrInvalidDeviceToken) {
		apiUnauthorized(w)
		return
	}
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not check the token")
		return
	}
	d := store.Device{
		Kind: store.KindClient, ID: c.ID, Username: "client:" + c.Name, Name: c.Name,
		Scope: scope, CreatedAt: c.CreatedAt, ExpiresAt: expiresAt,
	}
	// The role only opens the routes reserved to admins, and only an admin can
	// give a client the scope those also ask for.
	ctx := withIdentity(r.Context(), d.Username, "admin")
	next(w, r.WithContext(contextWithDevice(ctx, d)))
}

// viaToken names what a call was made with, for the journal.
func viaToken(d store.Device) string {
	switch d.Kind {
	case store.KindPAT:
		return "via token " + d.Name
	case store.KindClient:
		return "via API client " + d.Name
	}
	return "via device " + d.Name
}
