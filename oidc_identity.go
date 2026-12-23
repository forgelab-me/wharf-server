// What an OIDC sign-in means for Wharf, shared by the two doors that lead to
// it: the browser (oidcCallbackHandler, cf. oidc.go) and the mobile app
// (apiOIDCCallbackHandler, cf. api_auth.go). Both end the same way -- an
// authorization code from the provider -- and both must resolve it to the
// same account with the same role rules, so the rules live here once and
// neither door has a copy that could drift.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/forgelab-me/wharf-server/internal/keys"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// oidcFailure is a sign-in that cannot go on, with the HTTP status and the
// sentence the UI shows for it. The API door turns it into a redirect back to
// the app instead.
type oidcFailure struct {
	status int
	msg    string
}

func oidcFail(status int, msg string) *oidcFailure { return &oidcFailure{status: status, msg: msg} }

// oidcFailLogged is oidcFail for a failure with an underlying error: the error
// goes to the log, the caller, who may be anyone, only gets msg.
func oidcFailLogged(status int, msg string, err error) *oidcFailure {
	log.Println("sso:", msg+":", err)
	return oidcFail(status, msg)
}

// oidcAuthenticate trades the provider's authorization code for an identity
// and returns the username of the Wharf account it maps to, provisioning the
// account on a first sign-in. It does not create a session: that is the
// caller's door's business (a cookie for the browser, a device for the app).
func (a *app) oidcAuthenticate(ctx context.Context, cfg keys.OIDCConfig, provider *oidc.Provider, oauthCfg *oauth2.Config, code, wantNonce string) (string, *oidcFailure) {
	if code == "" {
		return "", oidcFail(http.StatusBadRequest, "identity provider did not return an authorization code")
	}
	token, err := oauthCfg.Exchange(ctx, code)
	if err != nil {
		return "", oidcFailLogged(http.StatusBadGateway, "token exchange failed", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return "", oidcFail(http.StatusBadGateway, "identity provider did not return an ID token")
	}
	idToken, err := provider.Verifier(&oidc.Config{ClientID: cfg.ClientID}).Verify(ctx, rawIDToken)
	if err != nil {
		return "", oidcFailLogged(http.StatusBadGateway, "ID token verification failed", err)
	}
	if idToken.Nonce != wantNonce {
		return "", oidcFail(http.StatusBadRequest, "ID token nonce mismatch — please try signing in again")
	}

	var claims struct {
		Subject           string   `json:"sub"`
		PreferredUsername string   `json:"preferred_username"`
		Email             string   `json:"email"`
		Groups            []string `json:"groups"`
	}
	if err := idToken.Claims(&claims); err != nil {
		return "", oidcFailLogged(http.StatusBadGateway, "could not read the ID token claims", err)
	}

	// The ID token alone is often just {sub, iss, aud, exp, ...} with no
	// preferred_username/email at all -- confirmed against a real
	// Authelia instance while testing this, which puts both only in the
	// userinfo response despite the profile/email scopes being granted.
	// Per spec, userinfo's sub MUST match the ID token's; a mismatch here
	// would mean the provider handed back a different identity than the
	// one just verified, so it's treated as a hard failure, not a
	// fallback to ID-token-only data.
	userInfo, err := provider.UserInfo(ctx, oauth2.StaticTokenSource(token))
	if err == nil {
		if userInfo.Subject != claims.Subject {
			return "", oidcFail(http.StatusBadGateway, "identity provider returned inconsistent subject between ID token and userinfo")
		}
		var uiClaims struct {
			PreferredUsername string   `json:"preferred_username"`
			Email             string   `json:"email"`
			Groups            []string `json:"groups"`
		}
		if err := userInfo.Claims(&uiClaims); err == nil {
			if uiClaims.PreferredUsername != "" {
				claims.PreferredUsername = uiClaims.PreferredUsername
			}
			if uiClaims.Email != "" {
				claims.Email = uiClaims.Email
			}
			if len(uiClaims.Groups) > 0 {
				claims.Groups = uiClaims.Groups
			}
		}
	}

	username := claims.PreferredUsername
	if username == "" {
		username = claims.Email
	}
	if username == "" {
		username = claims.Subject
	}

	// The group mapping is opt-in and live: with neither field set,
	// nothing here ever touches an account's role or blocks a sign-in,
	// exactly the original "always operator, promote manually, anyone
	// who authenticates gets in" behavior. Set either one, and every
	// sign-in (not just the first) resolves the role fresh from the
	// current groups claim -- losing AD group membership demotes (or,
	// per the gate below, locks out) on the very next login, the same
	// way it would revoke any other AD-backed access, rather than
	// leaving a stale grant from a past group membership.
	//
	// Gate, not just role hint: once an admin has bothered to name a
	// specific group at all, the reasonable reading is "only these
	// people should get in" -- not "these people get promoted, but
	// literally anyone else with an AD account still gets an operator
	// seat for free." So AdminGroup/OperatorGroup double as an
	// allowlist the moment either is non-empty; leaving both blank keeps
	// the door open, same as always.
	role := "operator"
	gated := cfg.AdminGroup != "" || cfg.OperatorGroup != ""
	allowed := !gated
	for _, g := range claims.Groups {
		if cfg.AdminGroup != "" && g == cfg.AdminGroup {
			role = "admin"
			allowed = true
		}
		if cfg.OperatorGroup != "" && g == cfg.OperatorGroup {
			allowed = true
		}
	}
	if !allowed {
		return "", oidcFail(http.StatusForbidden, "your account is not a member of a group authorized to sign in to Wharf")
	}

	user, found, err := a.store.GetUserByOIDCSubject(cfg.IssuerURL, claims.Subject)
	if err != nil {
		return "", oidcFailLogged(http.StatusInternalServerError, "could not sign you in", err)
	}
	if !found {
		// A username collision here would mean silently handing an SSO
		// login control of an unrelated existing account (local, or a
		// different provider's identity) just because a name happens to
		// match -- refused outright rather than guessed at.
		if _, err := a.store.GetUserByUsername(username); err == nil {
			return "", oidcFail(http.StatusConflict, fmt.Sprintf("an account named %q already exists and isn't linked to this identity — ask an admin to resolve this before signing in with SSO", username))
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", oidcFailLogged(http.StatusInternalServerError, "could not sign you in", err)
		}
		if err := a.store.CreateOIDCUser(username, cfg.IssuerURL, claims.Subject, role); err != nil {
			return "", oidcFailLogged(http.StatusInternalServerError, "could not sign you in", err)
		}
		user.Username = username
	} else if gated && user.Role != role {
		// A demotion that would remove the last admin is refused by the
		// store itself (ErrLastAdmin) -- treated as a no-op here, not a
		// login failure: the account just keeps its current (admin) role
		// until a human resolves the situation via /users, same as the
		// manual path already behaves.
		if err := a.store.SetUserRole(user.Username, role); err != nil && !errors.Is(err, store.ErrLastAdmin) {
			return "", oidcFailLogged(http.StatusInternalServerError, "could not sign you in", err)
		}
	}
	return user.Username, nil
}
