package main

import (
	"errors"
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// apiListDevicesHandler serves GET /api/v1/devices: the caller's own phones,
// or everyone's with ?all=1 for an admin (the lost-phone case).
func (a *app) apiListDevicesHandler(w http.ResponseWriter, r *http.Request) {
	username := usernameFromContext(r.Context())
	all := r.URL.Query().Get("all") == "1"
	if all && !isAdmin(r.Context()) {
		apiFail(w, http.StatusForbidden, "forbidden", "only an admin can list every device")
		return
	}
	filter := username
	if all {
		filter = ""
	}
	list, err := a.store.ListDevices(filter)
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not list the devices")
		return
	}
	current, _ := deviceFromContext(r)
	out := make([]apiDevice, 0, len(list))
	for _, d := range list {
		item := toAPIDevice(d, all)
		item.Current = d.ID == current.ID
		out = append(out, item)
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"devices": out})
}

// apiRevokeDeviceHandler serves DELETE /api/v1/devices/{id}. An account
// revokes its own devices; an admin any. For somebody else's id an operator
// gets the same 404 as for an id that does not exist.
func (a *app) apiRevokeDeviceHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	owner := usernameFromContext(r.Context())
	if isAdmin(r.Context()) {
		owner = ""
	}
	d, err := a.store.GetDevice(id)
	if err == nil && owner != "" && d.Username != owner {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		apiFail(w, http.StatusNotFound, "not_found", "no such device")
		return
	}
	if err != nil {
		apiFail(w, http.StatusInternalServerError, "internal", "could not load the device")
		return
	}
	// A read-only phone may drop its own account's devices, which only takes
	// access away from oneself. Reaching into another account is an act.
	if current, _ := deviceFromContext(r); d.Username != usernameFromContext(r.Context()) && current.Scope != store.ScopeWrite {
		apiFail(w, http.StatusForbidden, "read_only_device", "this device was signed in read-only")
		return
	}
	if err := a.store.RevokeDevice(id, owner); err != nil && !errors.Is(err, store.ErrNotFound) {
		apiFail(w, http.StatusInternalServerError, "internal", "could not revoke the device")
		return
	}
	a.audit(r, "device.revoke", d.Name, "device of "+d.Username)
	w.WriteHeader(http.StatusNoContent)
}
