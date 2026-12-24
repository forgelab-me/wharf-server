// Signing in from the app: a password typed in the app, or the identity
// provider's page shown in a system browser sheet. Both end in the same
// place -- a device token -- and neither ever hands the app a cookie.
//
// The SSO flow, since it has three parties and a custom URL scheme in it:
//
//  1. The app opens GET /api/v1/auth/oidc/start in an ASWebAuthenticationSession
//     with a PKCE challenge (S256) it made up, and the name and scope it wants.
//  2. Wharf sends the browser sheet to the identity provider. The redirect URI
//     the provider calls back is this API's own /api/v1/auth/oidc/callback:
//     register it next to the UI's one.
//  3. Back from the provider, Wharf resolves the account exactly as the UI does
//     (oidcAuthenticate), then sends the sheet to wharf://auth?code=… -- a code
//     that is good once, for two minutes, and only for whoever knows the PKCE
//     verifier.
//  4. The app trades it at POST /api/v1/auth/token, with the verifier, for the
//     device token. Another app that registered the same URL scheme and caught
//     the redirect has the code but not the verifier, which never left the app.
package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"

	"github.com/forgelab-me/wharf-server/internal/store"
)

type apiUser struct {
	Username string `json:"username"`
	Role     string `json:"role"`
}

type apiDevice struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Scopes     []string `json:"scopes"`
	CreatedAt  string   `json:"created_at"`
	LastUsedAt string   `json:"last_used_at,omitempty"`
	ExpiresAt  string   `json:"expires_at"`
}

func toAPIDevice(d store.Device) apiDevice {
	return apiDevice{
		ID: d.ID, Name: d.Name, Scopes: d.Scopes(),
		CreatedAt: apiTime(d.CreatedAt), LastUsedAt: apiTime(d.LastUsedAt), ExpiresAt: apiTime(d.ExpiresAt),
	}
}

// apiSession is what a successful sign-in returns. The token is shown here
// and never again: only its hash is stored.
type apiSession struct {
	Token  string    `json:"token"`
	Device apiDevice `json:"device"`
	User   apiUser   `json:"user"`
}

func (a *app) apiInfoHandler(w http.ResponseWriter, r *http.Request) {
	// Nothing here that the sign-in page does not already say: no version, no
	// host count, nothing about the fleet.
	info := map[string]any{"api_version": apiVersion, "local_auth": true, "sso": map[string]any{"enabled": false}}
	if cfg, ok, err := a.keys.GetOIDCConfig(); err == nil && ok {
		info["local_auth"] = !cfg.DisableLocalAuth
		info["sso"] = map[string]any{"enabled": true, "display_name": cfg.DisplayName}
	}
	apiWriteJSON(w, http.StatusOK, info)
}

type apiLoginRequest struct {
	Username   string   `json:"username"`
	Password   string   `json:"password"`
	DeviceName string   `json:"device_name"`
	Scopes     []string `json:"scopes"`
}

// apiLoginHandler serves POST /api/v1/auth/login -- the password typed in the
// app. It is loginHandler's twin, with the same refusals in the same order,
// and it shares the failed-attempt limiter with it: the web form and the API
// are two ways to guess one password, and must not each get their own budget.
func (a *app) apiLoginHandler(w http.ResponseWriter, r *http.Request) {
	var req apiLoginRequest
	if !apiDecode(w, r, &req) {
		return
	}
	if cfg, ok, err := a.keys.GetOIDCConfig(); err == nil && ok && cfg.DisableLocalAuth {
		apiFail(w, http.StatusForbidden, "local_auth_disabled", "local sign-in is disabled — use SSO")
		return
	}
	scope, ok := apiSignInScopes(req.Scopes)
	if !ok {
		apiFail(w, http.StatusBadRequest, "invalid_request", apiNoKnownScope)
		return
	}
	username := strings.TrimSpace(req.Username)
	if username == "" || req.Password == "" {
		apiFail(w, http.StatusBadRequest, "invalid_request", "username and password are required")
		return
	}

	if locked, retryAfter := globalLoginLimiter.check(username); locked {
		w.Header().Set("Retry-After", strconv.Itoa(int(retryAfter.Round(time.Second)/time.Second)+1))
		apiFail(w, http.StatusTooManyRequests, "rate_limited", fmt.Sprintf("too many failed attempts, try again in %s", retryAfter.Round(time.Second)))
		return
	}
	good, err := a.store.VerifyUserCredentials(username, req.Password)
	if err != nil {
		log.Println("api login:", err)
		apiFail(w, http.StatusInternalServerError, "internal", "could not check the credentials")
		return
	}
	if !good {
		globalLoginLimiter.recordFailure(username)
		a.auditLoginFailure(r, username, "app")
		apiFail(w, http.StatusUnauthorized, "invalid_credentials", "invalid username or password")
		return
	}
	globalLoginLimiter.clear(username)

	user, err := a.store.GetUserByUsername(username)
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not load the account")
		return
	}
	if user.MustChangePassword {
		// The password was right, so saying why there is no token is not a leak.
		apiFail(w, http.StatusForbidden, "password_change_required", "change your password in the web interface first")
		return
	}
	a.apiIssueSession(w, user, req.DeviceName, scope, "password")
}

// apiIssueSession creates the device, audits it and answers with the token.
func (a *app) apiIssueSession(w http.ResponseWriter, user store.User, deviceName, scope, how string) {
	d, token, err := a.store.CreateDevice(user.Username, deviceName, scope)
	if errors.Is(err, store.ErrTooManyDevices) {
		apiFail(w, http.StatusConflict, "too_many_devices", fmt.Sprintf("this account already has %d devices — remove one first", store.MaxDevicesPerUser))
		return
	}
	if err != nil {
		log.Println("api: create device:", err)
		apiFail(w, http.StatusInternalServerError, "internal", "could not register the device")
		return
	}
	if err := a.store.TouchUserLogin(user.Username); err != nil {
		log.Println("api: touch login:", err)
	}
	a.auditSystem(user.Username, "device.login", d.Name, how+" · "+d.Scope)
	apiWriteJSON(w, http.StatusCreated, apiSession{
		Token:  token,
		Device: toAPIDevice(d),
		User:   apiUser{Username: user.Username, Role: user.Role},
	})
}

const apiNoKnownScope = "none of the scopes asked for is known to this controller"

// apiSignInScopes is what a sign-in may ask for: the reads, and restarting or
// stopping a container. Nothing shows the user what an app asks before the
// password or the identity provider's answer turns it into a token, so the
// scopes that configure the controller (some of which are root on the hosts)
// are given on the web only, to a personal access token or an API client, by
// someone who ticked them.
func apiSignInScopes(asked []string) (string, bool) {
	if len(asked) == 0 {
		return store.GrantScopes(nil)
	}
	kept := slices.DeleteFunc(slices.Clone(asked), store.Configures)
	if len(kept) == 0 {
		return "", false
	}
	return store.GrantScopes(kept)
}

// apiUsableScopes is what the token can do today: its scopes, less those the
// account's role does not reach. It is worked out at each request, as the role
// is, so a promotion or a demotion shows without signing in again.
func apiUsableScopes(d store.Device, admin bool) []string {
	out := []string{}
	for _, s := range d.Scopes() {
		if !admin && store.AdminScope(s) {
			continue
		}
		out = append(out, s)
	}
	return out
}

func (a *app) apiLogoutHandler(w http.ResponseWriter, r *http.Request) {
	d, _ := deviceFromContext(r)
	// A client only drops the token it called with: the client itself is an
	// admin's to delete, and scripts doing this hourly are not journal entries.
	if d.Kind == store.KindClient {
		if err := a.store.RevokeClientToken(bearerToken(r)); err != nil {
			apiFail(w, http.StatusInternalServerError, "internal", "could not sign out")
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := a.store.RevokeDevice(d.ID, d.Username); err != nil && !errors.Is(err, store.ErrNotFound) {
		apiFail(w, http.StatusInternalServerError, "internal", "could not sign out")
		return
	}
	action := "device.logout"
	if d.Kind == store.KindPAT {
		action = "token.revoke"
	}
	a.auditSystem(d.Username, action, d.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiMeHandler(w http.ResponseWriter, r *http.Request) {
	d, _ := deviceFromContext(r)
	apiWriteJSON(w, http.StatusOK, map[string]any{
		"user":   apiUser{Username: usernameFromContext(r.Context()), Role: roleFromContext(r.Context())},
		"device": toAPIDevice(d),
		"scopes": apiUsableScopes(d, isAdmin(r.Context())),
	})
}

// --- SSO ---------------------------------------------------------------

const (
	appOIDCCookieName = "wharf_app_oidc"
	appOIDCCookiePath = "/api/v1/auth/oidc"
	appOIDCAttemptTTL = 10 * time.Minute
	// appRedirectScheme is the only URL scheme the app may be sent back to. A
	// fixed scheme, not a parameter: a redirect target the caller chooses is
	// an open redirect for a code, PKCE or not.
	appRedirectScheme  = "wharf"
	appDefaultRedirect = "wharf://auth"
)

// pkceChallengeRe is the shape of an S256 challenge: the base64url of 32 bytes.
var pkceChallengeRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// pkceVerifierRe is RFC 7636's code_verifier: 43 to 128 unreserved characters.
var pkceVerifierRe = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)

// appOIDCAttempt is what Wharf has to remember between sending the sheet to
// the provider and getting it back. It is not remembered: it travels in a
// cookie of the sheet's browser, signed with a key only this process knows
// (cf. csrfSecret for the same idea), so a login that is started and never
// finished costs the server nothing -- there is no table for anyone to fill.
//
// Signed, not secret: the nonce and the challenge are in the URL sent to the
// provider anyway. What the signature guarantees is that the sheet comes back
// with what Wharf put there -- the scope and the device name the app asked
// for, and the URL it is sent back to.
type appOIDCAttempt struct {
	State      string `json:"s"`
	Nonce      string `json:"n"`
	Challenge  string `json:"c"`
	DeviceName string `json:"d"`
	Scope      string `json:"p"`
	Redirect   string `json:"r"`
	Expires    int64  `json:"e"` // unix seconds
}

// appOIDCKey signs the cookies above: fresh at every start, so a signed
// cookie dies with the process (a login in flight during a restart starts over).
var appOIDCKey = func() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("api: reading random secret: " + err.Error())
	}
	return b
}()

func appOIDCSignature(payload string) []byte {
	mac := hmac.New(sha256.New, appOIDCKey)
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}

// seal turns an attempt into a cookie value: base64url(JSON) "." base64url(HMAC).
func (at appOIDCAttempt) seal() string {
	raw, _ := json.Marshal(at)
	payload := base64.RawURLEncoding.EncodeToString(raw)
	return payload + "." + base64.RawURLEncoding.EncodeToString(appOIDCSignature(payload))
}

// openAppOIDCAttempt checks a cookie value and returns the attempt in it. It is
// false for a value that was not made by this process, was altered, or is old.
func openAppOIDCAttempt(value string) (appOIDCAttempt, bool) {
	payload, sig, ok := strings.Cut(value, ".")
	if !ok {
		return appOIDCAttempt{}, false
	}
	want, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(want, appOIDCSignature(payload)) {
		return appOIDCAttempt{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return appOIDCAttempt{}, false
	}
	var at appOIDCAttempt
	if json.Unmarshal(raw, &at) != nil || time.Now().Unix() > at.Expires {
		return appOIDCAttempt{}, false
	}
	return at, true
}

// appAuthCode is what the one-time code that ends an SSO sign-in stands for.
// It lives in memory, not in the database: two minutes long, single use, and
// worth nothing after a restart except a sign-in to start over.
type appAuthCode struct {
	username, deviceName, scope, challenge string
	expires                                time.Time
}

const (
	appAuthCodeTTL = 2 * time.Minute
	appMaxCodes    = 500
)

type appAuthCodes struct {
	mu sync.Mutex
	m  map[string]appAuthCode // keyed by the SHA-256 of the code, like every token here
}

var globalAppCodes = &appAuthCodes{m: map[string]appAuthCode{}}

func hashAppCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

// pkceChallenge is the S256 transform of a code verifier (RFC 7636).
func pkceChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// create mints a code for c. false when too many are waiting, so the table
// cannot be grown without bound.
func (p *appAuthCodes) create(c appAuthCode) (string, bool) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	code := base64.RawURLEncoding.EncodeToString(raw)
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	for k, v := range p.m {
		if now.After(v.expires) {
			delete(p.m, k)
		}
	}
	if len(p.m) >= appMaxCodes {
		return "", false
	}
	c.expires = now.Add(appAuthCodeTTL)
	p.m[hashAppCode(code)] = c
	return code, true
}

// consume trades a code for what it stands for. The code is spent before its
// binding is checked: a wrong verifier burns it, so the verifier cannot be
// guessed against one code.
func (p *appAuthCodes) consume(code, verifier string) (appAuthCode, bool) {
	h := hashAppCode(code)
	p.mu.Lock()
	c, ok := p.m[h]
	delete(p.m, h)
	p.mu.Unlock()
	if !ok || time.Now().After(c.expires) {
		return appAuthCode{}, false
	}
	if subtle.ConstantTimeCompare([]byte(pkceChallenge(verifier)), []byte(c.challenge)) != 1 {
		return appAuthCode{}, false
	}
	return c, true
}

// appRedirect validates the URL the app is sent back to.
func appRedirect(raw string) (*url.URL, bool) {
	if raw == "" {
		raw = appDefaultRedirect
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != appRedirectScheme || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return nil, false
	}
	return u, true
}

func apiOIDCRedirectURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return scheme + "://" + r.Host + "/api/v1/auth/oidc/callback"
}

// sendToApp ends the browser sheet by redirecting to the app's URL with the
// given query parameters.
func sendToApp(w http.ResponseWriter, r *http.Request, base *url.URL, params map[string]string) {
	u := *base
	q := u.Query()
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func clearAppOIDCCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: appOIDCCookieName, Value: "", Path: appOIDCCookiePath, MaxAge: -1,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
}

// apiOIDCStartHandler serves GET /api/v1/auth/oidc/start. It is opened in a
// browser sheet, not called by the app's own HTTP client, so a refusal here
// is a plain page: there is no trusted place to redirect it to yet.
func (a *app) apiOIDCStartHandler(w http.ResponseWriter, r *http.Request) {
	cfg, ok, err := a.keys.GetOIDCConfig()
	if err != nil {
		http.Error(w, "could not read the SSO settings", http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "SSO is not configured", http.StatusNotFound)
		return
	}
	q := r.URL.Query()
	challenge := q.Get("code_challenge")
	if !pkceChallengeRe.MatchString(challenge) || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "code_challenge (S256) is required", http.StatusBadRequest)
		return
	}
	scope, valid := apiSignInScopes(strings.Fields(q.Get("scopes")))
	if !valid {
		http.Error(w, apiNoKnownScope, http.StatusBadRequest)
		return
	}
	redirect, valid := appRedirect(q.Get("redirect_uri"))
	if !valid {
		http.Error(w, "redirect_uri must be a "+appRedirectScheme+"://… URL", http.StatusBadRequest)
		return
	}

	_, oauthCfg, err := oidcNewConfig(r.Context(), cfg, apiOIDCRedirectURL(r))
	if err != nil {
		oidcUnreachable(w, err)
		return
	}
	state, err := randomHex(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomHex(16)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Nothing is kept on the server: what the callback will need rides in a
	// signed cookie of this browser, which also ties the callback to the
	// browser that started it, as the UI's does.
	attempt := appOIDCAttempt{
		State: state, Nonce: nonce, Challenge: challenge, DeviceName: store.CleanDeviceName(q.Get("device_name")),
		Scope: scope, Redirect: redirect.String(), Expires: time.Now().Add(appOIDCAttemptTTL).Unix(),
	}
	http.SetCookie(w, &http.Cookie{
		Name: appOIDCCookieName, Value: attempt.seal(), Path: appOIDCCookiePath, MaxAge: int(appOIDCAttemptTTL.Seconds()),
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, oauthCfg.AuthCodeURL(state, oidc.Nonce(nonce)), http.StatusSeeOther)
}

// apiOIDCCallbackHandler serves GET /api/v1/auth/oidc/callback, where the
// provider sends the sheet back.
func (a *app) apiOIDCCallbackHandler(w http.ResponseWriter, r *http.Request) {
	clearAppOIDCCookie(w, r)
	state := r.URL.Query().Get("state")
	cookie, err := r.Cookie(appOIDCCookieName)
	var attempt appOIDCAttempt
	var redirect *url.URL
	found := false
	if err == nil {
		// Made by this process, unaltered, not expired, and for this very state.
		attempt, found = openAppOIDCAttempt(cookie.Value)
		found = found && state != "" && subtle.ConstantTimeCompare([]byte(state), []byte(attempt.State)) == 1
		if found {
			redirect, found = appRedirect(attempt.Redirect)
		}
	}
	if !found {
		http.Error(w, "missing or expired SSO sign-in — please try again from the app", http.StatusBadRequest)
		return
	}
	// From here the app's own URL is known and trusted, so failures go back
	// to it instead of ending on a page the sheet cannot close.
	fail := func(code, message string) {
		sendToApp(w, r, redirect, map[string]string{"error": code, "error_description": message})
	}
	if e := r.URL.Query().Get("error"); e != "" {
		fail("access_denied", "the identity provider refused the sign-in")
		return
	}

	cfg, ok, err := a.keys.GetOIDCConfig()
	if err != nil || !ok {
		fail("sso_unavailable", "SSO is not configured")
		return
	}
	provider, oauthCfg, err := oidcNewConfig(r.Context(), cfg, apiOIDCRedirectURL(r))
	if err != nil {
		fail("sso_unavailable", "could not reach the identity provider")
		return
	}
	username, failure := a.oidcAuthenticate(r.Context(), cfg, provider, oauthCfg, r.URL.Query().Get("code"), attempt.Nonce)
	if failure != nil {
		fail("sso_failed", failure.msg)
		return
	}
	code, ok := globalAppCodes.create(appAuthCode{
		username: username, deviceName: attempt.DeviceName, scope: attempt.Scope, challenge: attempt.Challenge,
	})
	if !ok {
		fail("busy", "too many sign-ins in progress — try again in a few minutes")
		return
	}
	sendToApp(w, r, redirect, map[string]string{"code": code})
}

type apiTokenRequest struct {
	Code         string `json:"code"`
	CodeVerifier string `json:"code_verifier"`
}

// apiTokenExchangeHandler serves POST /api/v1/auth/token: the app trades the
// code from the redirect, and the verifier only it knows, for a device token.
func (a *app) apiTokenExchangeHandler(w http.ResponseWriter, r *http.Request) {
	var req apiTokenRequest
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Code == "" || !pkceVerifierRe.MatchString(req.CodeVerifier) {
		apiFail(w, http.StatusBadRequest, "invalid_request", "code and code_verifier are required")
		return
	}
	got, ok := globalAppCodes.consume(req.Code, req.CodeVerifier)
	if !ok {
		apiFail(w, http.StatusBadRequest, "invalid_grant", "the code is invalid or expired — sign in again")
		return
	}
	user, err := a.store.GetUserByUsername(got.username)
	if err != nil {
		apiFail(w, http.StatusBadRequest, "invalid_grant", "the account no longer exists")
		return
	}
	a.apiIssueSession(w, user, got.deviceName, got.scope, "sso")
}
