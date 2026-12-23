// OIDC login — a second way onto the same session system auth.go
// already builds, not a parallel one. Any standard-compliant provider
// works (verified against Authelia specifically, cf. ARCHITECTURE.md),
// since this only ever speaks the OIDC discovery + authorization code
// protocol, never anything provider-specific.
//
// New accounts provisioned on first login start as "operator" unless
// the optional AdminGroup setting matches one of the provider's groups
// claim, in which case they start (and, on every later login, stay
// synced to) "admin" — cf. oidcCallbackHandler's role resolution below.
// With neither AdminGroup nor OperatorGroup configured, nothing here
// ever touches a role or gates sign-in: an admin promotes/demotes
// deliberately via /users, and anyone who can authenticate against the
// provider gets an operator account, same as before either setting
// existed. Configuring EITHER group turns sign-in itself into an
// allowlist — cf. keys.OIDCConfig's doc comment.
package main

import (
	"context"
	"log"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/forgelab-me/wharf-server/internal/keys"
)

const oidcStateCookieName = "wharf_oidc_state"

// oidcRedirectURL derives the callback URL Wharf will hand to the
// provider from the request that's actually hitting it -- the same
// derive-from-the-request pattern hostsHandler already uses for the
// agent enrollment command, rather than a second configured "base URL"
// setting that could drift from reality. The admin registers whatever
// this resolves to as the client's redirect URI on the provider's side.
func oidcRedirectURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host + "/auth/oidc/callback"
}

// oidcNewConfig builds the oauth2/OIDC client for the currently
// configured provider. Discovery (the provider's /.well-known/
// openid-configuration) runs fresh on every login rather than being
// cached -- login is not a hot path, and re-discovering avoids ever
// acting on a stale provider config after an admin changes it in
// /settings.
func oidcNewConfig(ctx context.Context, cfg keys.OIDCConfig, redirectURL string) (*oidc.Provider, *oauth2.Config, error) {
	// Trimmed again here, not just on save (cf. settings.go's
	// setOIDCConfigHandler) -- a config already stored with a trailing
	// slash before that fix existed would otherwise keep failing
	// discovery's exact issuer-string match forever, never self-healing
	// until an admin happened to re-save the form.
	issuerURL := strings.TrimSuffix(cfg.IssuerURL, "/")
	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		return nil, nil, err
	}
	scopes := []string{oidc.ScopeOpenID, "profile", "email"}
	if cfg.AdminGroup != "" || cfg.OperatorGroup != "" {
		// Only requested when group-based role/access mapping is
		// actually configured — a provider whose client registration
		// hasn't been updated to permit this scope (cf.
		// settings_authentication.html's note on Authelia) would
		// otherwise reject or silently drop it, breaking a login that
		// worked fine before either setting existed.
		scopes = append(scopes, "groups")
	}
	oauthCfg := &oauth2.Config{
		ClientID:     cfg.ClientID,
		ClientSecret: cfg.ClientSecret,
		RedirectURL:  redirectURL,
		Endpoint:     provider.Endpoint(),
		Scopes:       scopes,
	}
	return provider, oauthCfg, nil
}

// oidcUnreachable answers a sign-in that cannot reach the provider. Anyone can
// ask for that page, so the reason, which names the provider's address, goes to
// the log only.
func oidcUnreachable(w http.ResponseWriter, err error) {
	log.Println("sso: could not reach the identity provider:", err)
	http.Error(w, "could not reach the identity provider", http.StatusBadGateway)
}

// oidcLoginHandler serves GET /auth/oidc/login -- the "Continue with
// {DisplayName}" button on /login. state and nonce are generated here
// and round-tripped through a short-lived cookie rather than server-side
// storage: this is a single redirect-and-back a browser completes
// within seconds, not something worth a database row and a cleanup job
// for.
func (a *app) oidcLoginHandler(w http.ResponseWriter, r *http.Request) {
	cfg, ok, err := a.keys.GetOIDCConfig()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "SSO is not configured", http.StatusNotFound)
		return
	}

	_, oauthCfg, err := oidcNewConfig(r.Context(), cfg, oidcRedirectURL(r))
	if err != nil {
		oidcUnreachable(w, err)
		return
	}

	state, err := randomHex(16)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	nonce, err := randomHex(16)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state + "." + nonce,
		Path:     "/auth/oidc",
		MaxAge:   300,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, oauthCfg.AuthCodeURL(state, oidc.Nonce(nonce)), http.StatusSeeOther)
}

// oidcCallbackHandler serves GET /auth/oidc/callback. state defends
// against CSRF (a forged callback the user never actually started);
// nonce, checked inside the ID token itself by go-oidc's Verifier,
// defends against a replayed token. Both are single-use: the cookie
// carrying them is cleared here regardless of outcome.
func (a *app) oidcCallbackHandler(w http.ResponseWriter, r *http.Request) {
	clearOIDCStateCookie(w, r)

	cfg, ok, err := a.keys.GetOIDCConfig()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "SSO is not configured", http.StatusNotFound)
		return
	}

	stateCookie, err := r.Cookie(oidcStateCookieName)
	if err != nil {
		http.Error(w, "missing or expired SSO login attempt — please try again", http.StatusBadRequest)
		return
	}
	wantState, wantNonce, ok := strings.Cut(stateCookie.Value, ".")
	if !ok || wantState == "" || wantNonce == "" {
		http.Error(w, "invalid SSO login attempt — please try again", http.StatusBadRequest)
		return
	}
	if r.URL.Query().Get("state") != wantState {
		http.Error(w, "SSO state mismatch — please try signing in again", http.StatusBadRequest)
		return
	}

	provider, oauthCfg, err := oidcNewConfig(r.Context(), cfg, oidcRedirectURL(r))
	if err != nil {
		oidcUnreachable(w, err)
		return
	}

	// Everything between the provider's code and "which Wharf account is
	// this" lives in oidc_identity.go, shared with the mobile app's sign-in.
	username, fail := a.oidcAuthenticate(r.Context(), cfg, provider, oauthCfg, r.URL.Query().Get("code"), wantNonce)
	if fail != nil {
		http.Error(w, fail.msg, fail.status)
		return
	}

	if err := a.store.TouchUserLogin(username); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	session, err := a.store.CreateSession(username)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	setSessionCookie(w, r, session)
	// Not a.audit(r, ...) -- same reason as the local login path in
	// auth.go: this request is what establishes the session, so there's
	// no username in context yet for a.audit to read.
	if err := a.store.RecordAudit(username, "auth.login", username, "sso"); err != nil {
		log.Println("audit:", err)
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func clearOIDCStateCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/auth/oidc",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
}
