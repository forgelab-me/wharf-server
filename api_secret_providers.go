package main

// Secret providers over the API, for administrators as on the web. The
// operations are actions.SecretProviders'. Credentials go in and never go out.
//
// One rule is stricter than the web's: stored credentials are not carried over
// to other settings. Changing an address while keeping them would send them to
// whoever answers there, which a token must not be able to do.

import (
	"maps"
	"net/http"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

type apiSecretProviderField struct {
	Name       string   `json:"name"`
	Label      string   `json:"label"`
	Credential bool     `json:"credential"`
	Required   bool     `json:"required"`
	Default    string   `json:"default"`
	Options    []string `json:"options"`
}

type apiSecretProviderType struct {
	Type   string                   `json:"type"`
	Label  string                   `json:"label"`
	Fields []apiSecretProviderField `json:"fields"`
}

type apiSecretProvider struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Type           string            `json:"type"`
	Settings       map[string]string `json:"settings"`
	HasCredentials bool              `json:"has_credentials"`
	UsedBy         []string          `json:"used_by"` // stack names
}

// apiValues reads a JSON object as a form: the value of a field, or nothing.
func apiValues(m map[string]string) func(string) string {
	return func(name string) string { return m[name] }
}

func (a *app) toAPISecretProvider(c store.SecretConnection) apiSecretProvider {
	set, _ := a.keys.SecretCredentialFields(c.ID)
	shared, own, _ := a.store.SecretConnectionUsers(c.ID)
	settings := c.Config
	if settings == nil {
		settings = map[string]string{}
	}
	return apiSecretProvider{ID: c.ID, Name: c.Name, Type: c.Type, Settings: settings,
		HasCredentials: len(set) > 0, UsedBy: emptyNotNull(append(shared, own...))}
}

func (a *app) apiSecretProvidersHandler(w http.ResponseWriter, r *http.Request) {
	conns, err := a.store.ListGlobalSecretConnections()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	providers := []apiSecretProvider{}
	for _, c := range conns {
		providers = append(providers, a.toAPISecretProvider(c))
	}
	types := []apiSecretProviderType{}
	for _, c := range a.resolver.Connectors() {
		t := apiSecretProviderType{Type: c.Scheme(), Label: c.Label(), Fields: []apiSecretProviderField{}}
		for _, f := range c.Fields() {
			t.Fields = append(t.Fields, apiSecretProviderField{Name: f.Name, Label: f.Label,
				Credential: f.Credential, Required: f.Required, Default: f.Default, Options: emptyNotNull(f.Options)})
		}
		types = append(types, t)
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"providers": providers, "types": types})
}

type apiSecretProviderRequest struct {
	Type             string            `json:"type"` // creation only
	Name             string            `json:"name"`
	Settings         map[string]string `json:"settings"`
	Credentials      map[string]string `json:"credentials"`
	ClearCredentials bool              `json:"clear_credentials"`
}

func (a *app) apiCreateSecretProviderHandler(w http.ResponseWriter, r *http.Request) {
	var req apiSecretProviderRequest
	if !apiDecode(w, r, &req) {
		return
	}
	connector, ok := a.resolver.Connector(req.Type)
	if !ok {
		apiFail(w, http.StatusBadRequest, "invalid_request", "unknown provider type")
		return
	}
	conn, err := a.secretProviders().Create(req.Type, req.Name,
		actions.ConfigValues(connector, apiValues(req.Settings)), actions.CredentialValues(connector, apiValues(req.Credentials)))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "secrets.connection_create", conn.Name, conn.Type)
	apiWriteJSON(w, http.StatusCreated, a.toAPISecretProvider(conn))
}

func (a *app) apiUpdateSecretProviderHandler(w http.ResponseWriter, r *http.Request) {
	var req apiSecretProviderRequest
	if !apiDecode(w, r, &req) {
		return
	}
	conn, connector, err := a.secretProviders().Connection(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	config := actions.ConfigValues(connector, apiValues(req.Settings))
	creds := actions.CredentialValues(connector, apiValues(req.Credentials))
	if !maps.Equal(config, conn.Config) {
		children, err := a.store.SecretConnectionChildren(conn.ID)
		if err != nil {
			apiFailAction(w, err)
			return
		}
		if len(children) > 0 {
			apiFail(w, http.StatusConflict, "conflict", "stacks sign in here with their own credentials: change its settings on the web")
			return
		}
		set, _ := a.keys.SecretCredentialFields(conn.ID)
		if len(set) > 0 && len(creds) == 0 && !req.ClearCredentials {
			apiFail(w, http.StatusBadRequest, "invalid_request", "give the credentials again when the settings change")
			return
		}
	}
	conn, err = a.secretProviders().Update(conn.ID, req.Name, config, creds, req.ClearCredentials)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "secrets.connection_update", conn.Name, conn.Type)
	apiWriteJSON(w, http.StatusOK, a.toAPISecretProvider(conn))
}

func (a *app) apiDeleteSecretProviderHandler(w http.ResponseWriter, r *http.Request) {
	conn, err := a.secretProviders().Delete(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "secrets.connection_delete", conn.Name, conn.Type)
	w.WriteHeader(http.StatusNoContent)
}

// apiCheckConnection answers with the outcome of a connection test.
func (a *app) apiCheckConnection(w http.ResponseWriter, r *http.Request, conn store.SecretConnection, connector secrets.Connector, prefixes []string) {
	source, checked, err := a.checkConnection(r.Context(), conn, connector, prefixes)
	if checked {
		a.auditAPI(r, "secrets.connection_test", conn.Name, checkResult(err))
	}
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, http.StatusOK, map[string]string{"source": source})
}

func (a *app) apiTestSecretProviderHandler(w http.ResponseWriter, r *http.Request) {
	conn, connector, err := a.secretProviders().Connection(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.apiCheckConnection(w, r, conn, connector, nil)
}

// --- how one Git stack connects ---

type apiSecretBinding struct {
	Type           string   `json:"type"`
	Mode           string   `json:"mode"`          // shared, own or separate
	ConnectionID   string   `json:"connection_id"` // the shared connection; empty when separate
	Prefixes       []string `json:"prefixes"`
	HasCredentials bool     `json:"has_credentials"`
}

// apiBindingTarget is the Git stack and provider the path names.
func (a *app) apiBindingTarget(w http.ResponseWriter, r *http.Request) (store.Stack, secrets.Connector, bool) {
	st, err := a.stacks().Stack(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return st, nil, false
	}
	connector, ok := a.resolver.Connector(r.PathValue("type"))
	if !ok || st.SourceType != "git" {
		apiFail(w, http.StatusNotFound, "not_found", "no such provider for this stack: only a Git stack reads secrets from one")
		return st, nil, false
	}
	return st, connector, true
}

func (a *app) apiSecretBindingsHandler(w http.ResponseWriter, r *http.Request) {
	st, err := a.stacks().Stack(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	bindings, err := a.store.ListSecretBindings(st.ID)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiSecretBinding{}
	for _, b := range bindings {
		row := apiSecretBinding{Type: b.Type, Mode: "broken", Prefixes: emptyNotNull(b.Prefixes)}
		if conn, err := a.store.GetSecretConnection(b.ConnectionID); err == nil {
			set, _ := a.keys.SecretCredentialFields(conn.ID)
			row.HasCredentials = len(set) > 0
			switch {
			case conn.StackID == "":
				row.Mode, row.ConnectionID = actions.BindingShared, conn.ID
			case conn.ParentID != "":
				row.Mode, row.ConnectionID = actions.BindingOwn, conn.ParentID
			default:
				row.Mode = actions.BindingSeparate
			}
		}
		out = append(out, row)
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"bindings": out})
}

func (a *app) apiSetSecretBindingHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode         string            `json:"mode"`
		ConnectionID string            `json:"connection_id"`
		Prefixes     []string          `json:"prefixes"`
		Settings     map[string]string `json:"settings"`
		Credentials  map[string]string `json:"credentials"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	st, connector, ok := a.apiBindingTarget(w, r)
	if !ok {
		return
	}
	b := actions.Binding{
		Mode: req.Mode, ConnectionID: req.ConnectionID, Prefixes: strings.Join(req.Prefixes, "\n"),
		Config:      actions.ConfigValues(connector, apiValues(req.Settings)),
		Credentials: actions.CredentialValues(connector, apiValues(req.Credentials)),
	}
	// A stack's separate connection keeps its credentials only with its settings.
	if b.Mode == actions.BindingSeparate && len(b.Credentials) == 0 {
		if current, err := a.store.GetSecretBinding(st.ID, connector.Scheme()); err == nil {
			if conn, err := a.store.GetSecretConnection(current.ConnectionID); err == nil &&
				conn.StackID == st.ID && conn.ParentID == "" && !maps.Equal(conn.Config, b.Config) {
				apiFail(w, http.StatusBadRequest, "invalid_request", "give the credentials again when the settings change")
				return
			}
		}
	}
	prefixes, err := a.secretProviders().Bind(st, connector, b)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "secrets.binding_set", st.Name, bindingDetail(connector.Scheme(), b.Mode, prefixes))
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiDeleteSecretBindingHandler(w http.ResponseWriter, r *http.Request) {
	st, connector, ok := a.apiBindingTarget(w, r)
	if !ok {
		return
	}
	if err := a.secretProviders().Unbind(st, connector.Scheme()); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "secrets.binding_remove", st.Name, connector.Scheme())
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiTestSecretBindingHandler(w http.ResponseWriter, r *http.Request) {
	st, connector, ok := a.apiBindingTarget(w, r)
	if !ok {
		return
	}
	b, err := a.store.GetSecretBinding(st.ID, connector.Scheme())
	if err != nil {
		apiFail(w, http.StatusNotFound, "not_found", "this stack has no such connection")
		return
	}
	conn, err := a.store.GetSecretConnection(b.ConnectionID)
	if err != nil {
		apiFail(w, http.StatusConflict, "conflict", "this stack's connection no longer exists")
		return
	}
	a.apiCheckConnection(w, r, conn, connector, b.Prefixes)
}
