// A Git stack's secret connections (the "Secret references" panel of its
// page): which providers its secrets.refs.yaml may use, with which
// credentials, and which paths it may read.
package main

import (
	"net/http"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// minAgentForSecretRefs is the first agent that understands secrets.refs.yaml.
const minAgentForSecretRefs = "0.5.0"

// agentTooOldForSecretRefs: an agent that never reported a version predates
// version reporting altogether; a non-release build ("dev") is let through.
func agentTooOldForSecretRefs(agentVersion string) bool {
	return agentVersion == "" || semverLess(agentVersion, minAgentForSecretRefs)
}

// minAgentForBinarySecrets is the first agent that writes a secret file from
// the bytes of a base64-encoded value (a PKCS#12 file). An older one would
// write the base64 text, which no program can read as the file.
const minAgentForBinarySecrets = "0.12.0"

func agentTooOldForBinarySecrets(agentVersion string) bool {
	return agentVersion == "" || semverLess(agentVersion, minAgentForBinarySecrets)
}

func agentTooOldMessage(agentVersion string) string {
	if agentVersion == "" {
		agentVersion = "an unknown version"
	}
	return "this stack uses secret providers, which need agent " + minAgentForSecretRefs +
		" or later (this host runs " + agentVersion + "): update the agent, then deploy again"
}

const (
	modeShared   = actions.BindingShared
	modeOwn      = actions.BindingOwn
	modeSeparate = actions.BindingSeparate
)

type bindingRow struct {
	Type       string
	Label      string
	Connection string
	Mode       string
	Prefixes   string
	Rules      string // the connection's path rules for this stack, {stack} replaced
}

// stackSecretsView fills the stack page's "Secret references" panel.
func (a *app) stackSecretsView(stackID string) (rows []bindingRow, unbound []secrets.Connector) {
	bound := map[string]bool{}
	bindings, _ := a.store.ListSecretBindings(stackID)
	for _, b := range bindings {
		bound[b.Type] = true
		row := bindingRow{Type: b.Type, Label: b.Type, Prefixes: strings.Join(b.Prefixes, ", ")}
		if c, ok := a.resolver.Connector(b.Type); ok {
			row.Label = c.Label()
		}
		if conn, err := a.store.GetSecretConnection(b.ConnectionID); err == nil {
			row.Mode, row.Connection = bindingMode(a, conn)
			row.Rules = a.bindingRules(conn, stackID, a.stackHostID(stackID))
		} else {
			row.Mode, row.Connection = "broken", "connection missing"
		}
		rows = append(rows, row)
	}
	for _, c := range a.resolver.Connectors() {
		if !bound[c.Scheme()] {
			unbound = append(unbound, c)
		}
	}
	return rows, unbound
}

// bindingRules is what a connection's path rules allow a stack, for display.
func (a *app) bindingRules(conn store.SecretConnection, stackID, hostID string) string {
	config := conn.Config
	if conn.ParentID != "" {
		if parent, err := a.store.GetSecretConnection(conn.ParentID); err == nil {
			config = parent.Config
		}
	}
	rules, err := secrets.ParseRules(config[secrets.PathRulesKey])
	if err != nil {
		return ""
	}
	return strings.Join(secrets.ExpandRules(rules, stackID, hostID), ", ")
}

// bindingMode describes a binding's connection for display.
func bindingMode(a *app, conn store.SecretConnection) (mode, name string) {
	switch {
	case conn.StackID == "":
		return modeShared, conn.Name
	case conn.ParentID != "":
		parent := conn.ParentID
		if p, err := a.store.GetSecretConnection(conn.ParentID); err == nil {
			parent = p.Name
		}
		return modeOwn, parent
	}
	return modeSeparate, "its own connection"
}

// stackBindingTarget loads the stack and connector a binding route refers to.
func (a *app) stackBindingTarget(w http.ResponseWriter, r *http.Request) (store.Stack, secrets.Connector, bool) {
	st, err := a.store.GetStack(r.PathValue("id"))
	if err != nil {
		http.NotFound(w, r)
		return st, nil, false
	}
	connector, ok := a.resolver.Connector(r.PathValue("type"))
	if !ok || st.SourceType != "git" {
		http.NotFound(w, r)
		return st, nil, false
	}
	return st, connector, true
}

func (a *app) stackBindingFormHandler(w http.ResponseWriter, r *http.Request) {
	st, connector, ok := a.stackBindingTarget(w, r)
	if !ok {
		return
	}

	globals, err := a.store.ListGlobalSecretConnections()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type globalOption struct {
		ID, Name string
		Selected bool
		HasCreds bool
		Rules    []string // what this connection's path rules allow this stack, {stack} and {host} replaced
	}
	var options []globalOption
	for _, g := range globals {
		if g.Type != connector.Scheme() {
			continue
		}
		set, _ := a.keys.SecretCredentialFields(g.ID)
		rules, _ := secrets.ParseRules(g.Config[secrets.PathRulesKey])
		options = append(options, globalOption{ID: g.ID, Name: g.Name, HasCreds: len(set) > 0, Rules: secrets.ExpandRules(rules, st.ID, st.Host)})
	}

	mode := modeShared
	prefixes := ""
	var config map[string]string
	var setCreds []string
	existing := false
	if b, err := a.store.GetSecretBinding(st.ID, connector.Scheme()); err == nil {
		existing = true
		prefixes = strings.Join(b.Prefixes, "\n")
		if conn, err := a.store.GetSecretConnection(b.ConnectionID); err == nil {
			selected := conn.ID
			if conn.StackID != "" {
				config = conn.Config
				setCreds, _ = a.keys.SecretCredentialFields(conn.ID)
				selected = conn.ParentID
				mode = modeSeparate
				if conn.ParentID != "" {
					mode = modeOwn
				}
			}
			for i := range options {
				options[i].Selected = options[i].ID == selected
			}
		}
	}

	configFields, credFields := fieldViews(connector, config, setCreds)
	render(w, r, "layout", "secret_binding_form.html", map[string]any{
		"Title":         connector.Label() + " — " + st.Name,
		"Nav":           "stacks",
		"Stack":         st,
		"Connector":     connector,
		"Existing":      existing,
		"Mode":          mode,
		"Globals":       options,
		"Prefixes":      prefixes,
		"PathRulesDocs": secrets.PathRulesDocsURL,
		"ConfigFields":  configFields,
		"CredFields":    credFields,
	})
}

func (a *app) saveStackBindingHandler(w http.ResponseWriter, r *http.Request) {
	st, connector, ok := a.stackBindingTarget(w, r)
	if !ok {
		return
	}
	typ := connector.Scheme()
	mode := r.FormValue("mode")
	prefixes, err := a.secretProviders().Bind(st, connector, actions.Binding{
		Mode: mode, ConnectionID: r.FormValue("connection_id"), Prefixes: r.FormValue("prefixes"),
		Config: configFromForm(r, connector), Credentials: credentialsFromForm(r, connector),
	})
	if err != nil {
		webFail(w, r, "/stacks/"+st.ID+"/secrets/bindings/"+typ, err)
		return
	}
	a.audit(r, "secrets.binding_set", st.Name, bindingDetail(typ, mode, prefixes))
	redirectWithSavedMessage(w, r, "/stacks/"+st.ID, connector.Label()+" connection saved")
}

// bindingDetail is what the audit log says a stack was connected to.
func bindingDetail(typ, mode string, prefixes []string) string {
	return typ + " (" + mode + "): " + strings.Join(prefixes, ", ")
}

func (a *app) deleteStackBindingHandler(w http.ResponseWriter, r *http.Request) {
	st, connector, ok := a.stackBindingTarget(w, r)
	if !ok {
		return
	}
	if err := a.secretProviders().Unbind(st, connector.Scheme()); err != nil {
		webFail(w, r, "/stacks/"+st.ID, err)
		return
	}
	a.audit(r, "secrets.binding_remove", st.Name, connector.Scheme())
	redirectWithSavedMessage(w, r, "/stacks/"+st.ID, connector.Label()+" connection removed")
}

func (a *app) testStackBindingHandler(w http.ResponseWriter, r *http.Request) {
	st, connector, ok := a.stackBindingTarget(w, r)
	if !ok {
		return
	}
	b, err := a.store.GetSecretBinding(st.ID, connector.Scheme())
	if err != nil {
		http.NotFound(w, r)
		return
	}
	conn, err := a.store.GetSecretConnection(b.ConnectionID)
	if err != nil {
		redirectWithError(w, r, "/stacks/"+st.ID, "this stack's connection no longer exists")
		return
	}
	a.runConnectionCheck(w, r, conn, connector, b.Prefixes, "/stacks/"+st.ID)
}
