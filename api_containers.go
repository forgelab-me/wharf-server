package main

import (
	"net/http"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

// apiContainerActionHandler serves POST /api/v1/containers/{id}/restart and
// /stop. It runs the same actions.RunContainer the UI's button does and only
// words the outcome as JSON. The route is wrapped in apiRequireScope; whether
// the account may do it at all is the account's role, checked by the same rules
// as on the UI (both roles may restart and stop).
func (a *app) apiContainerActionHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := actions.RunContainer(r.Context(), a.store, a.tunnels, r.PathValue("id"), action)
		if err != nil {
			apiFailAction(w, err)
			return
		}
		// Same audit entry as the UI's button, so the journal reads the
		// same whichever door was used; the device is named in the detail.
		d, _ := deviceFromContext(r)
		a.audit(r, "container."+action, c.Name, "host "+c.HostID+" · "+viaToken(d))
		w.WriteHeader(http.StatusNoContent)
	}
}
