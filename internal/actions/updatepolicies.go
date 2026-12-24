package actions

import (
	"errors"
	"slices"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// Update policies: what a stack does about a newer image or a renewed
// certificate, and applying one by hand. A setting the compose file declares
// (wharf.* labels) is not changed here: the file is what gets reviewed.

// The labels a compose file sets these with.
const (
	LabelUpdatePolicy = "wharf.update.policy"
	LabelUpdateWindow = "wharf.update.window"
	LabelUpdateBlock  = "wharf.update.block"
	LabelCertPolicy   = "wharf.cert.policy"
)

// UpdatePolicyNames are what a stack can do about a newer image or certificate.
var UpdatePolicyNames = []string{"pinned", "auto", "propose"}

// PolicyStore is the part of the store the update policies use.
type PolicyStore interface {
	GetStack(id string) (store.Stack, error)
	ListImagePoliciesForStack(stackID string) ([]store.ImagePolicy, error)
	SetImagePolicy(stackID, serviceName, policy string) error
	SetImageWindow(stackID, serviceName, window string) error
	SetImageBlockMode(stackID, serviceName, mode string) error
	ClearImageBlocked(stackID, serviceName string) error
	SetCertPolicy(stackID, applicationID, commonName, policy string) error
	ListCertPoliciesForStack(stackID string) ([]store.CertPolicy, error)
	LatestDeploymentForStack(stackID string) (store.Deployment, bool, error)
	EnqueueDeployment(stackID, hostID, trigger, action string) (store.Deployment, error)
}

// UpdatePolicies is what the operations on update policies work with.
type UpdatePolicies struct {
	DB             PolicyStore
	CheckWindow    func(window string) error // is it an apply window
	DescribeWindow func(window string) string
}

func (u UpdatePolicies) stack(id string) (store.Stack, error) {
	st, err := u.DB.GetStack(id)
	if err != nil {
		return st, &Error{Kind: KindNotFound, Message: "no such stack", cause: err}
	}
	return st, nil
}

// Image is one service's policy.
func (u UpdatePolicies) Image(stackID, service string) (store.ImagePolicy, error) {
	policies, err := u.DB.ListImagePoliciesForStack(stackID)
	if err != nil {
		return store.ImagePolicy{}, err
	}
	for _, p := range policies {
		if p.ServiceName == service {
			return p, nil
		}
	}
	return store.ImagePolicy{}, refuse(KindNotFound, "no such service")
}

// ImageChange is what to change of a service's policy; nil leaves it.
type ImageChange struct {
	Policy, Window, Block *string
}

// SetImage changes a service's update policy and returns what changed. All of
// it is checked first: a refused change changes nothing.
func (u UpdatePolicies) SetImage(stackID, service string, c ImageChange) ([]string, error) {
	current, err := u.Image(stackID, service)
	if err != nil {
		return nil, err
	}
	managed := func(key, label string) error {
		if !current.IsManaged(key) {
			return nil
		}
		return refuse(KindConflict, "this setting is defined by the compose file ("+label+"): change it there")
	}

	var window, mode string
	setWindow, setMode := false, false
	if c.Policy != nil {
		if !slices.Contains(UpdatePolicyNames, *c.Policy) {
			return nil, refuse(KindInvalid, "invalid policy")
		}
		if err := managed("policy", LabelUpdatePolicy); err != nil {
			return nil, err
		}
	}
	if c.Window != nil {
		window = strings.Join(strings.Fields(*c.Window), " ")
		if window != "" {
			if err := u.CheckWindow(window); err != nil {
				return nil, refuse(KindInvalid, "invalid window: "+err.Error())
			}
		}
		if setWindow = window != current.Window; setWindow {
			if err := managed("window", LabelUpdateWindow); err != nil {
				return nil, err
			}
		}
	}
	if c.Block != nil {
		mode = *c.Block
		if mode != "never" && mode != "worse" {
			return nil, refuse(KindInvalid, "invalid gate")
		}
		if setMode = mode != current.BlockMode && !(mode == "never" && current.BlockMode == ""); setMode {
			if err := managed("block", LabelUpdateBlock); err != nil {
				return nil, err
			}
		}
	}

	var changes []string
	if c.Policy != nil {
		if err := u.DB.SetImagePolicy(stackID, service, *c.Policy); err != nil {
			return nil, err
		}
		changes = append(changes, "policy -> "+*c.Policy)
	}
	if setWindow {
		if err := u.DB.SetImageWindow(stackID, service, window); err != nil {
			return changes, err
		}
		changes = append(changes, "window -> "+u.DescribeWindow(window))
	}
	if setMode {
		if err := u.DB.SetImageBlockMode(stackID, service, mode); err != nil {
			return changes, err
		}
		if mode != "worse" {
			_ = u.DB.ClearImageBlocked(stackID, service)
		}
		changes = append(changes, "gate -> "+mode)
	}
	return changes, nil
}

// SetCert changes what a stack does about a renewed certificate.
func (u UpdatePolicies) SetCert(stackID, application, commonName, policy string) (store.Stack, error) {
	st, err := u.stack(stackID)
	if err != nil {
		return st, err
	}
	if !slices.Contains(UpdatePolicyNames, policy) {
		return st, refuse(KindInvalid, "invalid policy")
	}
	rows, err := u.DB.ListCertPoliciesForStack(st.ID)
	if err != nil {
		return st, err
	}
	for _, p := range rows {
		if p.IsManaged("policy") {
			return st, refuse(KindConflict, "this setting is defined by the compose file ("+LabelCertPolicy+"): change it there")
		}
	}
	err = u.DB.SetCertPolicy(st.ID, application, commonName, policy)
	if errors.Is(err, store.ErrNotFound) {
		err = &Error{Kind: KindNotFound, Message: "no such certificate", cause: err}
	}
	return st, err
}

// ErrDeployBusy refuses an apply while the stack is already being deployed.
var ErrDeployBusy = &Error{Kind: KindConflict, Message: "a deployment of this stack is already in progress"}

// redeploy queues a deployment of a stack that has a host and nothing running.
func (u UpdatePolicies) redeploy(st store.Stack, trigger string) (store.Deployment, error) {
	if st.Host == "" {
		return store.Deployment{}, refuse(KindInvalid, "this stack has no target host assigned")
	}
	if dep, ok, err := u.DB.LatestDeploymentForStack(st.ID); err == nil && ok {
		if dep.Status == "queued" || dep.Status == "running" {
			return dep, ErrDeployBusy
		}
	}
	return u.DB.EnqueueDeployment(st.ID, st.Host, trigger, "up")
}

// ApplyImage deploys the newer image of a service, whatever its policy. detail
// is what the audit log says of it.
func (u UpdatePolicies) ApplyImage(stackID, service string) (st store.Stack, dep store.Deployment, detail string, err error) {
	if st, err = u.stack(stackID); err != nil {
		return
	}
	if dep, err = u.redeploy(st, "image-update"); err != nil {
		return
	}
	detail = service
	if p, err := u.Image(st.ID, service); err == nil && p.BlockedDigest != "" {
		// the gate holds this update back and a person chose to apply it anyway:
		// the audit log says so, with what the gate had found
		detail += " (applied anyway: " + p.BlockedReason + ")"
	}
	return
}

// ApplyCert deploys a stack again, which reads every certificate again. detail
// names those that were renewed.
func (u UpdatePolicies) ApplyCert(stackID string) (st store.Stack, dep store.Deployment, detail string, err error) {
	if st, err = u.stack(stackID); err != nil {
		return
	}
	var names []string
	if policies, err := u.DB.ListCertPoliciesForStack(st.ID); err == nil {
		for _, p := range policies {
			if p.NewerAvailable() {
				names = append(names, p.Name())
			}
		}
	}
	detail = strings.Join(names, ", ")
	dep, err = u.redeploy(st, "cert-update")
	return
}
