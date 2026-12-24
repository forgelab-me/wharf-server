// The JSON API for the mobile app -- a third door on the controller, next to
// the UI (:8080/:9443, cookie + CSRF) and the agent channel (:8443, mTLS).
// It has a listener and a mux of its own (WHARF_API_ADDR, :9444 by default)
// and its own authentication: a bearer device token (cf. internal/store's
// devices.go), never the UI's cookie. A cookie is therefore worth nothing
// here and a device token is worth nothing on the UI, and the CSRF check
// (which exists because browsers attach cookies by themselves) has nothing to
// guard on this side.
//
// What an endpoint *does* is not decided here: the handlers in api_*.go are
// thin adapters, and anything with a rule in it (restarting a container, say)
// lives in internal/actions, which knows nothing about HTTP, so the UI and the
// API cannot disagree about it. A test in that package keeps it so.
//
// The contract (paths, bodies, error codes) is written in docs/api-v1.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// apiVersion is bumped only for a change an installed app could not follow;
// adding a field or an endpoint does not bump it.
const apiVersion = 1

// apiMaxBody bounds a request body, except where a compose file comes in (cf.
// apiMaxStackBody): elsewhere the largest thing accepted is a sign-in form.
const apiMaxBody = 64 << 10

const deviceCtxKey ctxKey = 2

func deviceFromContext(r *http.Request) (store.Device, bool) {
	d, ok := r.Context().Value(deviceCtxKey).(store.Device)
	return d, ok
}

func contextWithDevice(ctx context.Context, d store.Device) context.Context {
	return context.WithValue(ctx, deviceCtxKey, d)
}

// withIdentity puts who the request acts as where requireAuth puts it for the
// UI, so usernameFromContext, roleFromContext and isAdmin work unchanged.
func withIdentity(ctx context.Context, username, role string) context.Context {
	ctx = context.WithValue(ctx, usernameCtxKey, username)
	return context.WithValue(ctx, roleCtxKey, role)
}

// serveConfig says which doors this process opens. The agent channel (:8443)
// is not optional: agents are what the controller is for.
type serveConfig struct {
	UI      bool   // :8080 and :9443
	API     bool   // APIAddr
	APIAddr string // listen address of the API, HTTPS only
	// A certificate for the API alone (WHARF_API_TLS_CERT_FILE/KEY_FILE, PEM files); both or neither.
	APICertFile, APIKeyFile string
}

// loadServeConfig reads WHARF_ENABLE_UI and WHARF_ENABLE_API (both on by
// default, as before this existed) and WHARF_API_ADDR. A value that is not a
// boolean is an error, not a silent "off": a typo in a security switch must
// not quietly leave a door open or closed.
func loadServeConfig(getenv func(string) string) (serveConfig, error) {
	cfg := serveConfig{UI: true, API: true, APIAddr: ":9444"}
	for _, f := range []struct {
		name string
		dst  *bool
	}{{"WHARF_ENABLE_UI", &cfg.UI}, {"WHARF_ENABLE_API", &cfg.API}} {
		v := strings.TrimSpace(getenv(f.name))
		if v == "" {
			continue
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return cfg, fmt.Errorf("%s=%q is not a boolean (true/false)", f.name, v)
		}
		*f.dst = b
	}
	if v := strings.TrimSpace(getenv("WHARF_API_ADDR")); v != "" {
		cfg.APIAddr = v
	}
	cfg.APICertFile = strings.TrimSpace(getenv("WHARF_API_TLS_CERT_FILE"))
	cfg.APIKeyFile = strings.TrimSpace(getenv("WHARF_API_TLS_KEY_FILE"))
	// The messages are constants: the value may be the key itself, and they are logged.
	if strings.Contains(cfg.APICertFile, "-----BEGIN") {
		return cfg, errors.New("WHARF_API_TLS_CERT_FILE takes the path of a PEM file, not the PEM itself")
	}
	if strings.Contains(cfg.APIKeyFile, "-----BEGIN") {
		return cfg, errors.New("WHARF_API_TLS_KEY_FILE takes the path of a PEM file, not the PEM itself")
	}
	if (cfg.APICertFile == "") != (cfg.APIKeyFile == "") {
		return cfg, errors.New("WHARF_API_TLS_CERT_FILE and WHARF_API_TLS_KEY_FILE go together: set both or neither")
	}
	if !cfg.UI && !cfg.API {
		return cfg, errors.New("WHARF_ENABLE_UI and WHARF_ENABLE_API are both false: nothing would serve the web hooks or the health check")
	}
	return cfg, nil
}

// apiError is the one error shape: {"error":{"code":"…","message":"…"}}. The
// code is for the app to branch on and never changes; the message is for a
// person and may.
type apiErrorBody struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func apiWriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func apiFail(w http.ResponseWriter, status int, code, message string) {
	var b apiErrorBody
	b.Error.Code = code
	b.Error.Message = message
	apiWriteJSON(w, status, b)
}

// apiFailAction words a refused operation (cf. internal/actions) as the API's
// status and code. A fault that is not a refusal is logged, not described.
func apiFailAction(w http.ResponseWriter, err error) {
	status, code := http.StatusInternalServerError, "internal"
	switch actions.KindOf(err) {
	case actions.KindNotFound:
		status, code = http.StatusNotFound, "not_found"
	case actions.KindInvalid:
		status, code = http.StatusBadRequest, "invalid_request"
	case actions.KindConflict:
		status, code = http.StatusConflict, "conflict"
	case actions.KindAgentOffline:
		status, code = http.StatusServiceUnavailable, "agent_offline"
	case actions.KindAgentRefused:
		status, code = http.StatusBadGateway, "agent_error"
	case actions.KindAgentFailed:
		status, code = http.StatusGatewayTimeout, "agent_error"
	default:
		log.Println("api:", err)
		apiFail(w, status, code, "something went wrong")
		return
	}
	apiFail(w, status, code, err.Error())
}

// apiDecode reads a JSON body into v. A body that is too large or not JSON is
// answered here, and false is returned.
func apiDecode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, apiMaxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		apiFail(w, http.StatusBadRequest, "invalid_request", "the request body is not valid JSON")
		return false
	}
	return true
}

// apiTime turns the store's "2006-01-02 15:04:05" (UTC) into RFC 3339, which
// is what a Swift or Kotlin JSON decoder reads without help.
func apiTime(s string) string {
	if s == "" {
		return ""
	}
	t, err := time.ParseInLocation("2006-01-02 15:04:05", s, time.UTC)
	if err != nil {
		return s
	}
	return t.Format(time.RFC3339)
}

// apiMux builds the API's routes. withHooks adds the Git webhook receiver for
// a controller whose UI is turned off: the UI mux is what serves it
// otherwise, and a webhook is neither the UI's nor the API's business.
func (a *app) apiMux(withHooks bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", a.healthzHandler)
	if withHooks {
		mux.HandleFunc("POST /hooks/{id}", a.hooksHandler)
	}

	// Before a sign-in: what the app needs to show the right buttons, and the
	// ways to get a token.
	mux.HandleFunc("GET /api/v1/info", a.apiInfoHandler)
	mux.HandleFunc("POST /api/v1/auth/login", a.apiLoginHandler)
	mux.HandleFunc("GET /api/v1/auth/oidc/start", a.apiOIDCStartHandler)
	mux.HandleFunc("GET /api/v1/auth/oidc/callback", a.apiOIDCCallbackHandler)
	mux.HandleFunc("POST /api/v1/auth/token", a.apiTokenExchangeHandler)
	// For scripts and tools: a client id and secret for a short-lived token.
	mux.HandleFunc("POST /api/v1/oauth/token", a.apiOAuthTokenHandler)

	// After it.
	mux.HandleFunc("POST /api/v1/auth/logout", a.apiAuth(a.apiLogoutHandler))
	mux.HandleFunc("GET /api/v1/me", a.apiAuth(a.apiMeHandler))
	mux.HandleFunc("GET /api/v1/hosts", a.apiAuth(apiRequireScope(store.ScopeHostsRead, a.apiHostsHandler)))
	mux.HandleFunc("GET /api/v1/stacks", a.apiAuth(apiRequireScope(store.ScopeStacksRead, a.apiStacksHandler)))
	mux.HandleFunc("GET /api/v1/deployments", a.apiAuth(apiRequireScope(store.ScopeStacksRead, a.apiDeploymentsHandler)))
	mux.HandleFunc("GET /api/v1/deployments/{id}", a.apiAuth(apiRequireScope(store.ScopeStacksRead, a.apiDeploymentHandler)))

	// Stacks as something to change (cf. api_stacks.go).
	mux.HandleFunc("POST /api/v1/stacks", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiCreateStackHandler)))
	mux.HandleFunc("GET /api/v1/stacks/{id}", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiStackHandler)))
	mux.HandleFunc("DELETE /api/v1/stacks/{id}", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiDeleteStackHandler)))
	mux.HandleFunc("PUT /api/v1/stacks/{id}/compose", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiStackComposeHandler)))
	mux.HandleFunc("PUT /api/v1/stacks/{id}/secrets", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiStackSecretsHandler)))
	mux.HandleFunc("DELETE /api/v1/stacks/{id}/secrets", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiClearStackSecretsHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/rename", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiRenameStackHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/trigger", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiStackTriggerHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/source", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiStackSourceHandler)))
	mux.HandleFunc("GET /api/v1/stacks/{id}/revisions", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiStackRevisionsHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/revisions/{revision}/restore", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiRestoreStackRevisionHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/deploy", a.apiAuth(apiRequireScope(store.ScopeStacksDeploy, a.apiStackActionHandler("deploy"))))
	mux.HandleFunc("POST /api/v1/stacks/{id}/undeploy", a.apiAuth(apiRequireScope(store.ScopeStacksDeploy, a.apiStackActionHandler("undeploy"))))
	mux.HandleFunc("GET /api/v1/containers", a.apiAuth(apiRequireScope(store.ScopeContainersRead, a.apiContainersHandler)))
	mux.HandleFunc("GET /api/v1/containers/{id}", a.apiAuth(apiRequireScope(store.ScopeContainersRead, a.apiContainerHandler)))
	mux.HandleFunc("GET /api/v1/containers/{id}/logs", a.apiAuth(apiRequireScope(store.ScopeContainersLogs, a.apiContainerLogsHandler)))
	mux.HandleFunc("GET /api/v1/events", a.apiAuth(apiRequireScope(store.ScopeEventsRead, a.apiEventsHandler)))
	mux.HandleFunc("GET /api/v1/hosts/{id}/stats", a.apiAuth(apiRequireScope(store.ScopeHostsRead, a.apiHostStatsHandler)))
	mux.HandleFunc("GET /api/v1/containers/{id}/stats", a.apiAuth(apiRequireScope(store.ScopeContainersRead, a.apiContainerStatsHandler)))
	mux.HandleFunc("GET /api/v1/stats/stacks", a.apiAuth(apiRequireScope(store.ScopeStacksRead, a.apiStackStatsHandler)))
	// Hosts and what they reach Git and registries with (cf. api_hosts.go,
	// api_git_connections.go, api_registries.go).
	mux.HandleFunc("POST /api/v1/hosts/enrollment-token", a.apiAuth(apiRequireScope(store.ScopeHostsWrite, apiRequireAdmin(a.apiEnrollmentTokenHandler))))
	mux.HandleFunc("POST /api/v1/hosts/{id}/approve", a.apiAuth(apiRequireScope(store.ScopeHostsWrite, a.apiApproveHostHandler)))
	mux.HandleFunc("POST /api/v1/hosts/{id}/reject", a.apiAuth(apiRequireScope(store.ScopeHostsWrite, a.apiRejectHostHandler)))
	mux.HandleFunc("POST /api/v1/hosts/{id}/rename", a.apiAuth(apiRequireScope(store.ScopeHostsWrite, a.apiRenameHostHandler)))
	mux.HandleFunc("POST /api/v1/hosts/{id}/address", a.apiAuth(apiRequireScope(store.ScopeHostsWrite, a.apiHostAddressHandler)))
	mux.HandleFunc("GET /api/v1/git-connections", a.apiAuth(apiRequireScope(store.ScopeGitRead, a.apiGitConnectionsHandler)))
	mux.HandleFunc("POST /api/v1/git-connections", a.apiAuth(apiRequireScope(store.ScopeGitWrite, apiRequireAdmin(a.apiCreateGitConnectionHandler))))
	mux.HandleFunc("DELETE /api/v1/git-connections/{id}", a.apiAuth(apiRequireScope(store.ScopeGitWrite, apiRequireAdmin(a.apiDeleteGitConnectionHandler))))
	mux.HandleFunc("POST /api/v1/git-connections/{id}/rename", a.apiAuth(apiRequireScope(store.ScopeGitWrite, apiRequireAdmin(a.apiRenameGitConnectionHandler))))
	mux.HandleFunc("PUT /api/v1/git-connections/{id}/credential", a.apiAuth(apiRequireScope(store.ScopeGitWrite, apiRequireAdmin(a.apiGitConnectionCredentialHandler))))
	mux.HandleFunc("POST /api/v1/git-connections/{id}/regenerate-key", a.apiAuth(apiRequireScope(store.ScopeGitWrite, apiRequireAdmin(a.apiRegenerateGitKeyHandler))))
	mux.HandleFunc("GET /api/v1/registries", a.apiAuth(apiRequireScope(store.ScopeRegistriesRead, apiRequireAdmin(a.apiRegistriesHandler))))
	mux.HandleFunc("PUT /api/v1/registries/{host}", a.apiAuth(apiRequireScope(store.ScopeRegistriesWrite, apiRequireAdmin(a.apiSetRegistryHandler))))
	mux.HandleFunc("DELETE /api/v1/registries/{host}", a.apiAuth(apiRequireScope(store.ScopeRegistriesWrite, apiRequireAdmin(a.apiDeleteRegistryHandler))))
	// What Docker keeps on the hosts, and removing what is left over (api_docker.go).
	mux.HandleFunc("GET /api/v1/images", a.apiAuth(apiRequireScope(store.ScopeImagesRead, a.apiImagesHandler)))
	mux.HandleFunc("GET /api/v1/volumes", a.apiAuth(apiRequireScope(store.ScopeVolumesRead, a.apiVolumesHandler)))
	mux.HandleFunc("GET /api/v1/networks", a.apiAuth(apiRequireScope(store.ScopeNetworksRead, a.apiNetworksHandler)))
	mux.HandleFunc("DELETE /api/v1/images/{host}/{name}", a.apiAuth(apiRequireScope(store.ScopeImagesWrite, apiRequireAdmin(a.apiRemoveFromHostHandler(actions.Image)))))
	mux.HandleFunc("DELETE /api/v1/volumes/{host}/{name}", a.apiAuth(apiRequireScope(store.ScopeVolumesWrite, apiRequireAdmin(a.apiRemoveFromHostHandler(actions.Volume)))))
	mux.HandleFunc("DELETE /api/v1/networks/{host}/{name}", a.apiAuth(apiRequireScope(store.ScopeNetworksWrite, apiRequireAdmin(a.apiRemoveFromHostHandler(actions.Network)))))
	mux.HandleFunc("DELETE /api/v1/containers/{id}", a.apiAuth(apiRequireScope(store.ScopeContainersWrite, a.apiRemoveContainerHandler)))
	mux.HandleFunc("GET /api/v1/backups", a.apiAuth(apiRequireScope(store.ScopeBackupsRead, a.apiBackupsHandler)))
	// Volume backups: destinations, jobs, runs and restores (api_backups.go).
	mux.HandleFunc("GET /api/v1/backup-destinations", a.apiAuth(apiRequireScope(store.ScopeBackupsRead, apiRequireAdmin(a.apiBackupDestinationsHandler))))
	mux.HandleFunc("POST /api/v1/backup-destinations", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiCreateBackupDestinationHandler))))
	mux.HandleFunc("PUT /api/v1/backup-destinations/{id}", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiUpdateBackupDestinationHandler))))
	mux.HandleFunc("DELETE /api/v1/backup-destinations/{id}", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiDeleteBackupDestinationHandler))))
	mux.HandleFunc("POST /api/v1/backup-destinations/{id}/test", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiTestBackupDestinationHandler))))
	mux.HandleFunc("GET /api/v1/backup-jobs", a.apiAuth(apiRequireScope(store.ScopeBackupsRead, apiRequireAdmin(a.apiVolumeJobsHandler))))
	mux.HandleFunc("POST /api/v1/backup-jobs", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiCreateVolumeJobHandler))))
	mux.HandleFunc("PUT /api/v1/backup-jobs/{id}", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiUpdateVolumeJobHandler))))
	mux.HandleFunc("DELETE /api/v1/backup-jobs/{id}", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiDeleteVolumeJobHandler))))
	mux.HandleFunc("POST /api/v1/backup-jobs/{id}/init", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiWithJob(a.apiInitRepository)))))
	mux.HandleFunc("POST /api/v1/backup-jobs/{id}/unlock", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiWithJob(a.apiUnlockRepository)))))
	mux.HandleFunc("POST /api/v1/backup-jobs/{id}/run", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiWithJob(a.apiRunVolumeJob)))))
	mux.HandleFunc("GET /api/v1/backup-jobs/{id}/snapshots", a.apiAuth(apiRequireScope(store.ScopeBackupsRead, apiRequireAdmin(a.apiWithJob(a.apiSnapshots)))))
	mux.HandleFunc("POST /api/v1/backup-jobs/{id}/restore", a.apiAuth(apiRequireScope(store.ScopeBackupsWrite, apiRequireAdmin(a.apiWithJob(a.apiRestoreVolume)))))
	// Settings: notifications, vulnerability scanning, secret providers and each
	// stack's update policies (api_notifications.go, api_scanning.go,
	// api_secret_providers.go, api_update_policies.go).
	mux.HandleFunc("GET /api/v1/notifications", a.apiAuth(apiRequireScope(store.ScopeNotificationsRead, apiRequireAdmin(a.apiNotificationsHandler))))
	mux.HandleFunc("PUT /api/v1/notifications/target", a.apiAuth(apiRequireScope(store.ScopeNotificationsWrite, apiRequireAdmin(a.apiSetNotificationTargetHandler))))
	mux.HandleFunc("DELETE /api/v1/notifications/target", a.apiAuth(apiRequireScope(store.ScopeNotificationsWrite, apiRequireAdmin(a.apiDeleteNotificationTargetHandler))))
	mux.HandleFunc("POST /api/v1/notifications/test", a.apiAuth(apiRequireScope(store.ScopeNotificationsWrite, apiRequireAdmin(a.apiTestNotificationHandler))))
	mux.HandleFunc("PUT /api/v1/notifications/alerts", a.apiAuth(apiRequireScope(store.ScopeNotificationsWrite, apiRequireAdmin(a.apiSetAlertsHandler))))
	mux.HandleFunc("GET /api/v1/vulnerability-scanning", a.apiAuth(apiRequireScope(store.ScopeScansRead, apiRequireAdmin(a.apiScanningHandler))))
	mux.HandleFunc("PUT /api/v1/vulnerability-scanning", a.apiAuth(apiRequireScope(store.ScopeScansWrite, apiRequireAdmin(a.apiSetScanningHandler))))
	mux.HandleFunc("POST /api/v1/vulnerability-scanning/scan", a.apiAuth(apiRequireScope(store.ScopeScansWrite, apiRequireAdmin(a.apiScanTaskHandler("scan")))))
	mux.HandleFunc("POST /api/v1/vulnerability-scanning/update-database", a.apiAuth(apiRequireScope(store.ScopeScansWrite, apiRequireAdmin(a.apiScanTaskHandler("update-db")))))
	mux.HandleFunc("DELETE /api/v1/vulnerability-scanning/data", a.apiAuth(apiRequireScope(store.ScopeScansWrite, apiRequireAdmin(a.apiPurgeScansHandler))))
	mux.HandleFunc("PUT /api/v1/vulnerability-scanning/threat-intel", a.apiAuth(apiRequireScope(store.ScopeScansWrite, apiRequireAdmin(a.apiSetThreatIntelHandler))))
	mux.HandleFunc("POST /api/v1/vulnerability-scanning/threat-intel/refresh", a.apiAuth(apiRequireScope(store.ScopeScansWrite, apiRequireAdmin(a.apiRefreshThreatIntelHandler))))
	mux.HandleFunc("GET /api/v1/secret-providers", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersRead, apiRequireAdmin(a.apiSecretProvidersHandler))))
	mux.HandleFunc("POST /api/v1/secret-providers", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiCreateSecretProviderHandler))))
	mux.HandleFunc("PUT /api/v1/secret-providers/{id}", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiUpdateSecretProviderHandler))))
	mux.HandleFunc("DELETE /api/v1/secret-providers/{id}", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiDeleteSecretProviderHandler))))
	mux.HandleFunc("POST /api/v1/secret-providers/{id}/test", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiTestSecretProviderHandler))))
	mux.HandleFunc("GET /api/v1/stacks/{id}/secret-bindings", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersRead, apiRequireAdmin(a.apiSecretBindingsHandler))))
	mux.HandleFunc("PUT /api/v1/stacks/{id}/secret-bindings/{type}", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiSetSecretBindingHandler))))
	mux.HandleFunc("DELETE /api/v1/stacks/{id}/secret-bindings/{type}", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiDeleteSecretBindingHandler))))
	mux.HandleFunc("POST /api/v1/stacks/{id}/secret-bindings/{type}/test", a.apiAuth(apiRequireScope(store.ScopeSecretProvidersWrite, apiRequireAdmin(a.apiTestSecretBindingHandler))))
	mux.HandleFunc("GET /api/v1/stacks/{id}/updates", a.apiAuth(apiRequireScope(store.ScopeStacksRead, a.apiStackUpdatesHandler)))
	mux.HandleFunc("PUT /api/v1/stacks/{id}/images/{service}/policy", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiSetImagePolicyHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/images/{service}/apply", a.apiAuth(apiRequireScope(store.ScopeStacksDeploy, a.apiApplyImageHandler)))
	mux.HandleFunc("PUT /api/v1/stacks/{id}/certificates/policy", a.apiAuth(apiRequireScope(store.ScopeStacksWrite, a.apiSetCertPolicyHandler)))
	mux.HandleFunc("POST /api/v1/stacks/{id}/certificates/apply", a.apiAuth(apiRequireScope(store.ScopeStacksDeploy, a.apiApplyCertHandler)))
	mux.HandleFunc("GET /api/v1/backup-runs/{id}", a.apiAuth(apiRequireScope(store.ScopeBackupsRead, apiRequireAdmin(a.apiVolumeRunHandler))))
	mux.HandleFunc("POST /api/v1/containers/{id}/restart", a.apiAuth(apiRequireScope(store.ScopeContainersOperate, a.apiContainerActionHandler("restart"))))
	mux.HandleFunc("POST /api/v1/containers/{id}/stop", a.apiAuth(apiRequireScope(store.ScopeContainersOperate, a.apiContainerActionHandler("stop"))))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		apiFail(w, http.StatusNotFound, "not_found", "no such endpoint")
	})
	return apiWrap(mux)
}

// apiWrap sets the headers every response carries. Nothing the API returns
// may be cached by a proxy or the phone's URL cache: lists go stale, and
// sign-in responses hold a token.
func apiWrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func apiUnauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="wharf"`)
	apiFail(w, http.StatusUnauthorized, "unauthorized", "sign in again")
}

// apiAuth is requireAuth's counterpart for the API. It fills the context with
// the same username and role the UI does, so the checks written against them
// (isAdmin and the rest) mean the same thing on both doors.
//
// The role is read from the account on every request, never cached in the
// token: demoting, deleting or forcing a password change on an account takes
// effect on its phones at once.
func (a *app) apiAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// bearerToken is the agent channel's helper (agent_protocol.go); the
		// header is the same, what it is checked against is not.
		token := bearerToken(r)
		if token == "" {
			apiUnauthorized(w)
			return
		}
		if strings.HasPrefix(token, store.ClientTokenPrefix) {
			a.apiClientAuth(token, next, w, r)
			return
		}
		d, err := a.store.AuthenticateDevice(token)
		if errors.Is(err, store.ErrInvalidDeviceToken) {
			apiUnauthorized(w)
			return
		}
		if err != nil {
			apiFail(w, http.StatusInternalServerError, "internal", "could not check the token")
			return
		}
		user, err := a.store.GetUserByUsername(d.Username)
		if errors.Is(err, store.ErrNotFound) {
			_ = a.store.RevokeDevice(d.ID, "")
			apiUnauthorized(w)
			return
		}
		if err != nil {
			apiFail(w, http.StatusInternalServerError, "internal", "could not check the account")
			return
		}
		if user.MustChangePassword {
			apiFail(w, http.StatusForbidden, "password_change_required", "change your password in the web interface first")
			return
		}
		ctx := r.Context()
		ctx = withIdentity(ctx, d.Username, user.Role)
		ctx = contextWithDevice(ctx, d)
		next(w, r.WithContext(ctx))
	}
}

// apiRequireScope refuses a token that does not hold scope. The account's role
// still applies on top of it, by the same checks the UI uses.
// apiRequireAdmin is requireAdmin in the API's own shape: what an operator
// cannot do on the web, no token of theirs can do here.
func apiRequireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !isAdmin(r.Context()) {
			apiFail(w, http.StatusForbidden, "forbidden", "admin role required")
			return
		}
		next(w, r)
	}
}

func apiRequireScope(scope string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d, _ := deviceFromContext(r); !d.Has(scope) {
			apiInsufficientScope(w, scope)
			return
		}
		next(w, r)
	}
}

func apiInsufficientScope(w http.ResponseWriter, scope string) {
	apiFail(w, http.StatusForbidden, "insufficient_scope", "this device was not signed in with the "+scope+" scope")
}
