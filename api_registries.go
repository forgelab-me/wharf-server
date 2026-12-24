package main

// Registry credentials over the API, for administrators as on the web. The
// operations are actions.Registries'. A password comes in and never goes out.

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

type apiRegistry struct {
	Host     string `json:"host"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Username string `json:"username"`
}

func (a *app) apiRegistriesHandler(w http.ResponseWriter, r *http.Request) {
	registries, err := a.keys.ListRegistries()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiRegistry{}
	for _, reg := range registries {
		out = append(out, apiRegistry{Host: reg.Host, Name: reg.Name, Type: reg.Type, Username: reg.Username})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"registries": out})
}

func (a *app) apiSetRegistryHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Username string `json:"username"`
		Password string `json:"password"` // left out: the stored one stays
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Type == "" {
		req.Type = "custom" // a label for the web page, never used to reach the registry
	}
	reg, err := a.registries().Set(actions.Registry{
		Name: req.Name, Host: r.PathValue("host"), Type: req.Type, Username: req.Username, Password: req.Password,
	})
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "registry.set", reg.Host, "username "+reg.Username)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiDeleteRegistryHandler(w http.ResponseWriter, r *http.Request) {
	host := r.PathValue("host")
	if err := a.registries().Delete(host); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "registry.delete", host, "")
	w.WriteHeader(http.StatusNoContent)
}
