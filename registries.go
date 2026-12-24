// Private registry credentials, at /settings/registries. Portainer-style:
// any number of named entries, each a host + username/password, with a
// "type" that's purely a display hint (which logo/label to show, and
// which placeholder host to suggest) -- resolution against an actual
// registry (cf. internal/registry's WWW-Authenticate discovery, and the
// docker-login-at-deploy-time path in main.go's commandsHandler) is
// always by host, never by type, so a "Custom" entry against a
// self-hosted Harbor works exactly like a "GitHub" entry against ghcr.io.
package main

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

// registryType is one entry in the settings page's "Registry type"
// dropdown -- purely cosmetic (an admin picking "GitHub" instead of
// "Custom" just gets a friendlier label and a filled-in host
// suggestion), never consulted by the credential-resolution or
// digest-check code paths.
type registryType struct {
	Value    string
	Label    string
	HostHint string // pre-filled into the host field when this type is picked; "" for Custom
}

var registryTypes = []registryType{
	{Value: "dockerhub", Label: "Docker Hub", HostHint: "docker.io"},
	{Value: "ghcr", Label: "GitHub Container Registry (GHCR)", HostHint: "ghcr.io"},
	{Value: "gitlab", Label: "GitLab Container Registry", HostHint: "registry.gitlab.com"},
	{Value: "acr", Label: "Azure Container Registry", HostHint: ""},
	{Value: "custom", Label: "Custom / self-hosted", HostHint: ""},
}

func registryTypeLabel(value string) string {
	for _, t := range registryTypes {
		if t.Value == value {
			return t.Label
		}
	}
	return value
}

func (a *app) settingsRegistriesHandler(w http.ResponseWriter, r *http.Request) {
	registries, err := a.keys.ListRegistries()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	type registryRow struct {
		Name, Host, Username, Type, TypeLabel string
	}
	rows := make([]registryRow, 0, len(registries))
	for _, reg := range registries {
		name := reg.Name
		if name == "" {
			name = reg.Host
		}
		rows = append(rows, registryRow{Name: name, Host: reg.Host, Username: reg.Username, Type: reg.Type, TypeLabel: registryTypeLabel(reg.Type)})
	}
	data := map[string]any{
		"Title":         "Registries",
		"Nav":           "registries",
		"Registries":    rows,
		"RegistryTypes": registryTypes,
	}
	render(w, r, "layout", "settings_registries.html", data)
}

// setRegistryCredentialHandler serves POST /settings/registries. Always an
// import, as for a Git connection's password: only the registry can mint one.
// The form never carries the stored password back, so a blank one keeps it.
func (a *app) setRegistryCredentialHandler(w http.ResponseWriter, r *http.Request) {
	reg, err := a.registries().Set(actions.Registry{
		Name: r.FormValue("name"), Host: r.FormValue("host"), Type: r.FormValue("type"),
		Username: r.FormValue("username"), Password: r.FormValue("password"),
	})
	if err != nil {
		webError(w, r, err)
		return
	}
	// Never the password/token -- host/username are already how the
	// registry itself identifies this credential.
	a.audit(r, "registry.set", reg.Host, "username "+reg.Username)
	redirectWithSaved(w, r, "/settings/registries")
}

// deleteRegistryCredentialHandler serves POST
// /settings/registries/{host}/delete. The host is then reached anonymously,
// and the credential stops being sent to agents on later deploys.
func (a *app) deleteRegistryCredentialHandler(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("host")
	if err := a.registries().Delete(host); err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "registry.delete", host, "")
	redirectWithSavedMessage(w, r, "/settings/registries", "Registry credential removed")
}

// registries is the registry credential operations over this controller.
func (a *app) registries() actions.Registries { return actions.Registries{Keys: a.keys} }
