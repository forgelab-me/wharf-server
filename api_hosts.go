package main

// Hosts as something to change, over the API: letting an agent in and naming
// it. The operations are actions.Hosts', as for the web. The list of hosts is
// with the other reads (api_read.go).

import (
	"net/http"
	"time"
)

// apiEnrollmentTokenHandler serves POST /api/v1/hosts/enrollment-token: what a
// new agent needs, the token shown here and never again.
func (a *app) apiEnrollmentTokenHandler(w http.ResponseWriter, r *http.Request) {
	token, expires, err := a.hosts().EnrollmentToken(usernameFromContext(r.Context()))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "host.enrollment_token", "", "")
	apiWriteJSON(w, http.StatusCreated, map[string]string{
		"token":                  token,
		"expires_at":             expires.UTC().Format(time.RFC3339),
		"controller_fingerprint": a.fingerprint,
	})
}

func (a *app) apiApproveHostHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.hosts().Approve(id, usernameFromContext(r.Context())); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "host.approve", id, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiRejectHostHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := a.hosts().Reject(id); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "host.reject", id, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiRenameHostHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	name, err := a.hosts().Rename(id, req.Name)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "host.rename", id, name)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiHostAddressHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Address *string `json:"address"` // a pointer: "" removes it, a misspelt field must not
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Address == nil {
		apiFail(w, http.StatusBadRequest, "invalid_request", "address is required")
		return
	}
	id := r.PathValue("id")
	address, err := a.hosts().SetAddress(id, *req.Address)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "host.set_address", id, address)
	w.WriteHeader(http.StatusNoContent)
}
