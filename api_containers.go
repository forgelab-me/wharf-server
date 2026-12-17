package main

import (
	"errors"
	"net/http"
)

// apiContainerActionHandler serves POST /api/v1/containers/{id}/restart and
// /stop. It runs the same runContainerCommand the UI's button does (cf.
// actions_containers.go) and only words the outcome as JSON. The route is
// wrapped in apiRequireWrite; whether the account may do it at all is the
// account's role, checked by the same rules as on the UI (both roles may
// restart and stop).
func (a *app) apiContainerActionHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := runContainerCommand(r.Context(), a.store, a.tunnels, r.PathValue("id"), action)
		var refusal agentRefusal
		switch {
		case errors.Is(err, errContainerNotFound):
			apiFail(w, http.StatusNotFound, "not_found", "no such container")
		case errors.Is(err, errAgentOffline):
			apiFail(w, http.StatusServiceUnavailable, "agent_offline", err.Error())
		case errors.As(err, &refusal):
			apiFail(w, http.StatusBadGateway, "agent_error", refusal.Error())
		case err != nil:
			apiFail(w, http.StatusGatewayTimeout, "agent_error", err.Error())
		default:
			// Same audit entry as the UI's button, so the journal reads the
			// same whichever door was used; the device is named in the detail.
			d, _ := deviceFromContext(r)
			a.audit(r, "container."+action, c.Name, "host "+c.HostID+" · via device "+d.Name)
			w.WriteHeader(http.StatusNoContent)
		}
	}
}
