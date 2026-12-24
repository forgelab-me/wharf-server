package main

// Images, volumes and networks over the API, and the removal of what is left
// over, containers included. The operations are actions', as for the web. The
// lists are what each host's agent last reported.

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

type apiImage struct {
	ID         string   `json:"id"`
	HostID     string   `json:"host_id"`
	HostName   string   `json:"host_name,omitempty"`
	Repository string   `json:"repository"`
	Tag        string   `json:"tag"`
	Size       string   `json:"size"`
	UsedBy     []string `json:"used_by"`
}

type apiVolume struct {
	Name     string   `json:"name"`
	HostID   string   `json:"host_id"`
	HostName string   `json:"host_name,omitempty"`
	Driver   string   `json:"driver"`
	FSType   string   `json:"fs_type,omitempty"`
	UsedBy   []string `json:"used_by"`
}

type apiNetwork struct {
	Name       string   `json:"name"`
	HostID     string   `json:"host_id"`
	HostName   string   `json:"host_name,omitempty"`
	Driver     string   `json:"driver"`
	Scope      string   `json:"scope"`
	Containers []string `json:"containers"`
}

// emptyNotNull keeps a list with nothing in it a list in JSON.
func emptyNotNull(names []string) []string {
	if names == nil {
		return []string{}
	}
	return names
}

func (a *app) apiImagesHandler(w http.ResponseWriter, r *http.Request) {
	images, err := a.store.ListHostImages()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	containers, err := a.store.ListHostContainers()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	host := r.URL.Query().Get("host")
	out := []apiImage{}
	for _, i := range images {
		if host != "" && i.HostID != host {
			continue
		}
		out = append(out, apiImage{ID: i.ImageID, HostID: i.HostID, HostName: i.HostName, Repository: i.Repository,
			Tag: i.Tag, Size: i.Size, UsedBy: emptyNotNull(imageUsers(i, containers))})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"images": out})
}

func (a *app) apiVolumesHandler(w http.ResponseWriter, r *http.Request) {
	volumes, err := a.store.ListHostVolumes()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	containers, err := a.store.ListHostContainers()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	host := r.URL.Query().Get("host")
	out := []apiVolume{}
	for _, v := range volumes {
		if host != "" && v.HostID != host {
			continue
		}
		out = append(out, apiVolume{Name: v.Name, HostID: v.HostID, HostName: v.HostName, Driver: v.Driver,
			FSType: v.FSType, UsedBy: emptyNotNull(volumeUsers(v.HostID, v.Name, containers))})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"volumes": out})
}

func (a *app) apiNetworksHandler(w http.ResponseWriter, r *http.Request) {
	networks, err := a.store.ListHostNetworks()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	containers, err := a.store.ListHostContainers()
	if err != nil {
		apiFailAction(w, err)
		return
	}
	host := r.URL.Query().Get("host")
	out := []apiNetwork{}
	for _, n := range networks {
		if host != "" && n.HostID != host {
			continue
		}
		out = append(out, apiNetwork{Name: n.Name, HostID: n.HostID, HostName: n.HostName, Driver: n.Driver,
			Scope: n.Scope, Containers: emptyNotNull(networkUsers(n.HostID, n.Name, containers))})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"networks": out})
}

// apiRemoveFromHostHandler serves DELETE /api/v1/{images,volumes,networks}/{host}/{name}.
func (a *app) apiRemoveFromHostHandler(kind string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host, name := r.PathValue("host"), r.PathValue("name")
		if err := actions.RemoveFromHost(r.Context(), a.store, a.tunnels, kind, host, name); err != nil {
			apiFailAction(w, err)
			return
		}
		a.auditAPI(r, kind+".delete", name, "host "+host)
		w.WriteHeader(http.StatusNoContent)
	}
}

// apiRemoveContainerHandler serves DELETE /api/v1/containers/{id}. What may be
// removed is actions.RemoveContainer's to say.
func (a *app) apiRemoveContainerHandler(w http.ResponseWriter, r *http.Request) {
	c, err := actions.RemoveContainer(r.Context(), a.store, a.tunnels, r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "container.remove", c.Name, "host "+c.HostID)
	w.WriteHeader(http.StatusNoContent)
}
