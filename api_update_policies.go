package main

// A stack's update policies over the API: what it does about a newer image or a
// renewed certificate, and applying one. As on the web an operator may. Making
// an update apply by itself is a deployment, so it asks for stacks:deploy too.

import (
	"net/http"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
)

type apiImagePolicy struct {
	Service         string   `json:"service"`
	Image           string   `json:"image"`
	Policy          string   `json:"policy"`
	Window          string   `json:"window"`  // empty: any time
	Block           string   `json:"block"`   // never or worse
	Managed         []string `json:"managed"` // settings the compose file owns
	UpdateAvailable bool     `json:"update_available"`
	BlockedReason   string   `json:"blocked_reason"`
}

type apiCertPolicy struct {
	Application     string `json:"application"`
	CommonName      string `json:"common_name"`
	Policy          string `json:"policy"`
	Managed         bool   `json:"managed"` // the compose file owns the policy
	UpdateAvailable bool   `json:"update_available"`
	ExpiresAt       string `json:"expires_at"` // of the certificate in use
}

func (a *app) apiStackUpdatesHandler(w http.ResponseWriter, r *http.Request) {
	st, err := a.stacks().Stack(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	images, err := imagePolicyViewRows(a, st.ID)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	certs, err := certPolicyViewRows(a, st.ID, time.Now())
	if err != nil {
		apiFailAction(w, err)
		return
	}
	outImages := []apiImagePolicy{}
	for _, p := range images {
		block := p.BlockMode
		if block == "" {
			block = "never"
		}
		row := apiImagePolicy{Service: p.ServiceName, Image: p.ImageRef, Policy: p.Policy, Window: p.Window, Block: block,
			Managed:         emptyNotNull(strings.FieldsFunc(p.Managed, func(c rune) bool { return c == ',' })),
			UpdateAvailable: p.UpdateAvailable}
		if p.Blocked {
			row.BlockedReason = p.BlockedReason
		}
		outImages = append(outImages, row)
	}
	outCerts := []apiCertPolicy{}
	for _, p := range certs {
		row := apiCertPolicy{Application: p.ApplicationID, CommonName: p.CommonName, Policy: p.Policy,
			Managed: p.IsManaged("policy"), UpdateAvailable: p.UpdateAvailable}
		if !p.AppliedNotAfter.IsZero() {
			row.ExpiresAt = p.AppliedNotAfter.UTC().Format(time.RFC3339)
		}
		outCerts = append(outCerts, row)
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"images": outImages, "certificates": outCerts})
}

func (a *app) apiSetImagePolicyHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Policy *string `json:"policy"`
		Window *string `json:"window"`
		Block  *string `json:"block"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Policy != nil && *req.Policy == "auto" && !apiMayDeploy(w, r) {
		return
	}
	id, service := r.PathValue("id"), r.PathValue("service")
	changes, err := a.updatePolicies().SetImage(id, service, actions.ImageChange{Policy: req.Policy, Window: req.Window, Block: req.Block})
	if len(changes) > 0 {
		a.auditAPI(r, "stack.image_policy_change", id, service+" "+strings.Join(changes, ", "))
	}
	if err != nil {
		apiFailAction(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiSetCertPolicyHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Application string `json:"application"`
		CommonName  string `json:"common_name"`
		Policy      string `json:"policy"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Policy == "auto" && !apiMayDeploy(w, r) {
		return
	}
	st, err := a.updatePolicies().SetCert(r.PathValue("id"), req.Application, req.CommonName, req.Policy)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.cert_policy_change", st.Name, req.CommonName+" -> "+req.Policy)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiApplyImageHandler(w http.ResponseWriter, r *http.Request) {
	st, dep, detail, err := a.updatePolicies().ApplyImage(r.PathValue("id"), r.PathValue("service"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.image_update_apply", st.Name, detail)
	apiWriteJSON(w, http.StatusAccepted, map[string]string{"deployment_id": dep.ID})
}

func (a *app) apiApplyCertHandler(w http.ResponseWriter, r *http.Request) {
	st, dep, detail, err := a.updatePolicies().ApplyCert(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.cert_update_apply", st.Name, detail)
	apiWriteJSON(w, http.StatusAccepted, map[string]string{"deployment_id": dep.ID})
}
