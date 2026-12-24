// UI-facing stack management (/stacks) -- create/edit/deploy/undeploy/
// delete, trigger mode (manual/webhook/polling), revision history for a
// local stack's compose file, and the webhook receiver a Git host calls
// into. The admin-facing counterpart to agent_protocol.go's :8443
// commandsHandler, which is what actually hands a queued deployment to
// an agent.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

func (a *app) stacksHandler(w http.ResponseWriter, r *http.Request) {
	rows, err := a.stackRows()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Title":  "Stacks",
		"Nav":    "stacks",
		"Stacks": rows,
	}
	render(w, r, "layout", "stacks.html", data)
}

func (a *app) newStackFormHandler(w http.ResponseWriter, r *http.Request) {
	all, err := a.store.ListHosts()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var connected []store.Host
	for _, h := range all {
		if h.Status == "connected" {
			connected = append(connected, h)
		}
	}
	connections, err := a.store.ListGitConnections()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Title":       "New stack",
		"Nav":         "stacks",
		"Hosts":       connected,
		"Connections": connections,
	}
	render(w, r, "layout", "stack_form.html", data)
}

// editStackFormHandler serves GET /stacks/{id}/edit — local stacks only.
// A Git stack's compose file lives in its repo; editing it through the
// UI would undermine the whole point of GitOps for that stack, so this
// form doesn't offer that path at all.
func (a *app) editStackFormHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.store.GetStack(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if st.SourceType != "local" {
		http.Error(w, "only local stacks can be edited here — a Git stack's compose file lives in its repo", http.StatusBadRequest)
		return
	}
	data := map[string]any{
		"Title": "Edit " + st.Name,
		"Nav":   "stacks",
		"Stack": st,
	}
	render(w, r, "layout", "stack_edit.html", data)
}

// updateStackHandler serves POST /stacks/{id}/edit. Only ever changes
// compose_content — not secrets, not trigger, not host — keeping this
// chunk to exactly what was asked for. The prior content is always
// recorded as a revision first, even if the new content turns out to be
// identical, so "how many times has this been edited" stays honest.
func (a *app) updateStackHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.stacks().SetCompose(id, r.FormValue("compose_content"))
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "stack.compose_update", st.Name, "")
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Compose file saved")
}

// updateStackSecretHandler serves POST /stacks/{id}/secrets — local
// stacks only, same scoping reason as compose editing. Two distinct
// actions on purpose, not one form that treats blank-and-submit as
// "clear everything": the textarea is never pre-filled with existing
// values (cf. "aucun endpoint ne renvoie jamais la valeur d'un secret
// après stockage", ARCHITECTURE.md), so a blank submit is far more
// likely an accidental click than a deliberate wipe. action=clear is
// the only way to actually remove all secrets; action=save with an
// empty textarea is rejected instead of silently doing that.
func (a *app) updateStackSecretHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := "stack.secrets_update"
	var st store.Stack
	var err error
	if r.FormValue("action") == "clear" {
		action = "stack.secrets_clear"
		st, err = a.stacks().ClearSecrets(id)
	} else {
		st, err = a.stacks().SetSecrets(id, r.FormValue("secrets"))
	}
	if err != nil {
		webError(w, r, err)
		return
	}
	// Never the values themselves -- only that a save happened, same
	// boundary the rest of this app already holds (cf. ARCHITECTURE.md,
	// "aucun endpoint ne renvoie jamais la valeur d'un secret").
	a.audit(r, action, st.Name, "")
	redirectWithSaved(w, r, "/stacks/"+id)
}

// restoreStackRevisionHandler serves POST
// /stacks/{id}/revisions/{revisionID}/restore. Restoring is itself
// undoable: the current content is recorded as a new revision before
// being overwritten, so restoring never destroys anything, it just adds
// to the history.
func (a *app) restoreStackRevisionHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	revID, err := strconv.ParseInt(r.PathValue("revisionID"), 10, 64)
	if err != nil {
		http.Error(w, "invalid revision id", http.StatusBadRequest)
		return
	}
	st, err := a.stacks().Restore(id, revID)
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "stack.revision_restore", st.Name, fmt.Sprintf("revision %d", revID))
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Revision restored")
}

// createStackHandler serves POST /stacks. A form is forgiving where the API is
// not: a source or a trigger it does not know is taken as the default.
func (a *app) createStackHandler(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form: "+err.Error(), http.StatusBadRequest)
		return
	}
	source := r.FormValue("source")
	if source != "local" {
		source = "git"
	}
	trigger := r.FormValue("trigger")
	// A local stack has no repository to watch, whatever a hidden field says.
	if (trigger != "webhook" && trigger != "polling") || source == "local" {
		trigger = "manual"
	}
	st, err := a.stacks().Create(actions.NewStack{
		Name: r.FormValue("name"), Host: r.FormValue("host"), Source: source, Trigger: trigger,
		PollSchedule: r.FormValue("poll_schedule"),
		Repo:         r.FormValue("repo"), Branch: r.FormValue("branch"), ComposePath: r.FormValue("compose_path"),
		GitConnectionID: r.FormValue("git_connection_id"),
		ComposeContent:  r.FormValue("compose_content"), Secrets: r.FormValue("secrets"),
	})
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "stack.create", st.Name, st.SourceType+" stack, trigger "+st.Trigger)
	http.Redirect(w, r, "/stacks/"+st.ID, http.StatusSeeOther)
}

func (a *app) stackViewHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.store.GetStack(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	data := map[string]any{
		"Title":     st.Name,
		"Nav":       "stacks",
		"Stack":     st,
		"HostLabel": a.hostLabel(st.Host),
	}
	if dep, ok, err := a.store.LatestDeploymentForStack(id); err == nil && ok {
		data["Deployment"] = dep
	}
	var policies []imagePolicyViewRow
	if rows, err := imagePolicyViewRows(a, id); err == nil {
		data["ImagePolicies"] = rows
		policies = rows
	}
	if rows, err := certPolicyViewRows(a, id, time.Now()); err == nil && len(rows) > 0 {
		data["CertPolicies"] = rows
	}
	if rows, err := stackContainerRows(a, id); err == nil {
		data["Containers"] = rows
	}
	if st.SourceType == "git" && st.GitConnectionID != "" {
		// A stack on a shared connection never has its own SSHPublicKey
		// (cf. createStackHandler) -- the template shows the connection's
		// own key instead of an always-empty stack-specific one.
		if conn, err := a.store.GetGitConnection(st.GitConnectionID); err == nil {
			data["GitConnection"] = conn
			if conn.AuthKind == "ssh_key" {
				if pub, err := a.keys.ConnectionSSHPublicKey(conn.ID); err == nil {
					data["ConnectionPublicKey"] = pub
				}
			}
		}
	}
	var bindings []bindingRow
	if st.SourceType == "git" {
		bindings, data["UnboundConnectors"] = a.stackSecretsView(id)
		data["SecretBindings"] = bindings
	}
	var secretKeys []string
	if st.SourceType == "local" {
		if revs, err := a.store.ListStackRevisions(id); err == nil {
			data["Revisions"] = revs
		}
		// Key names only, never values -- same stackSecrets used to mask
		// env vars by value on the container detail page
		// (server/containers.go). maskAll is meaningless for a local
		// stack (only ever true for git stacks), so it's discarded here.
		if secrets, _ := stackSecrets(a, id); len(secrets) > 0 {
			names := make([]string, 0, len(secrets))
			for k := range secrets {
				names = append(names, k)
			}
			sort.Strings(names)
			data["SecretKeys"] = names
			secretKeys = names
		}
	}
	if st.Trigger == "webhook" {
		// Same derivation heuristic as hostsHandler's agent-channel
		// address: best-effort from the request's own Host, pointed at
		// :9443 since a real internet-facing webhook needs HTTPS.
		host, _, splitErr := net.SplitHostPort(r.Host)
		if splitErr != nil {
			host = r.Host
		}
		data["WebhookURL"] = fmt.Sprintf("https://%s:9443/hooks/%s", host, st.ID)
	}
	if g := a.stackGraph(st, policies, bindings, secretKeys); g != nil {
		data["Graph"] = g
	}
	render(w, r, "layout", "stack_view.html", data)
}

// deploymentStatusHandler serves GET /stacks/{id}/deployment-status --
// a tiny JSON poll target for the stack page's own script, so it can
// notice a deploy/undeploy finishing (queued/running -> succeeded/
// failed) without the user having to reload the page themselves to
// find out. Not meant for anything but that one script; no auth
// concerns beyond the same session check every other UI route already
// gets from requireAuth.
func (a *app) deploymentStatusHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	dep, ok, err := a.store.LatestDeploymentForStack(id)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if !ok {
		json.NewEncoder(w).Encode(struct {
			Status string `json:"status"`
		}{Status: ""})
		return
	}
	json.NewEncoder(w).Encode(struct {
		Status string `json:"status"`
		Action string `json:"action"`
	}{Status: dep.Status, Action: dep.Action})
}

// setPollScheduleHandler serves POST /stacks/{id}/poll-schedule -- there
// was no way to change a polling-mode stack's cron expression after
// creation until now. Validated with the same parser createStackHandler
// already uses, then re-registered on the live scheduler immediately
// (registerPolling replaces the stack's existing cron entry rather than
// adding a second one, cf. poller.go) -- no controller restart needed,
// same as a brand new polling stack.
func (a *app) setPollScheduleHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.stacks().SetPollSchedule(id, r.FormValue("poll_schedule"))
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "stack.poll_schedule_change", st.Name, st.PollSchedule)
	redirectWithSaved(w, r, "/stacks/"+id)
}

// setStackTriggerHandler serves POST /stacks/{id}/trigger -- there was no
// way to change a stack's trigger mode after creation until now, only
// its schedule/secret once already in that mode (cf. setPollScheduleHandler
// above, hooksHandler below). Git stacks only: manual/webhook/polling all
// key off having a repository to check or receive a hook for, which a
// local stack doesn't have (cf. createStackHandler's own webhook-secret
// generation, git-only for the same reason).
func (a *app) setStackTriggerHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.stacks().SetTrigger(id, r.FormValue("trigger"), "")
	if err != nil {
		webFail(w, r, "/stacks/"+id, err)
		return
	}
	a.audit(r, "stack.trigger_change", st.Name, st.Trigger)
	redirectWithSaved(w, r, "/stacks/"+id)
}

// renameStackHandler serves POST /stacks/{id}/rename.
func (a *app) renameStackHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	name := strings.TrimSpace(r.FormValue("name"))
	if err := a.stacks().Rename(id, name); err != nil {
		webFail(w, r, "/stacks/"+id, err)
		return
	}
	a.audit(r, "stack.rename", id, name)
	redirectWithSaved(w, r, "/stacks/"+id)
}

// setStackSourceHandler serves POST /stacks/{id}/source -- admin-only (cf.
// main.go). Changes where a Git stack's compose file comes from: its branch
// and the path of the file in the repository, so a stack can follow another
// branch without being undeployed, deleted and recreated (which cost its
// deployment history, image policies, secret bindings and age key).
//
// The repository URL is not editable here, on purpose: with the credential
// that goes with it (a deploy key registered for one repository, or a shared
// connection to one Git host), it is what makes this stack this stack. Moving
// it to another repository sends that credential to a different place and
// pairs the stack's age key and secret bindings with files they were never
// made for -- a new stack is the honest way to do that.
//
// Nothing is deployed from here. The stack keeps running what it runs, and the
// stack's page says the source changed until the next deployment is queued
// (Deploy now, the webhook, an image update, or -- for a polling stack -- the
// next check, cf. pollShouldDeploy).
func (a *app) setStackSourceHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	before, after, changed, err := a.stacks().SetSource(id, r.FormValue("branch"), r.FormValue("compose_path"))
	if err != nil {
		webFail(w, r, "/stacks/"+id, err)
		return
	}
	if !changed {
		// Not a change: keep a save that did nothing out of the audit log.
		redirectWithSavedMessage(w, r, "/stacks/"+id, "Source unchanged")
		return
	}
	a.auditSource(r, before, after, "")
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Source saved — deploy to apply it")
}

// auditSource records an edited source: branch and path only, never the
// repository URL, which can carry a token.
func (a *app) auditSource(r *http.Request, before, after store.Stack, suffix string) {
	a.audit(r, "stack.source_update", after.Name,
		sourceFieldChange("branch", before.Branch, after.Branch)+", "+sourceFieldChange("path", before.ComposePath, after.ComposePath)+suffix)
}

// sourceFieldChange describes one field of an edited source for the audit log:
// "branch main → release", or "path docker-compose.yml (unchanged)".
func sourceFieldChange(field, before, after string) string {
	if before == after {
		return field + " " + before + " (unchanged)"
	}
	return field + " " + before + " → " + after
}

// forcePollHandler serves POST /stacks/{id}/poll-now -- runs the exact
// same check the cron schedule would (pollStack), synchronously, so an
// admin doesn't have to wait for or fiddle with the schedule just to see
// "did it move?" right now. Enqueues a deploy exactly like a real
// scheduled tick would if the remote HEAD moved since the last check --
// this is not a preview/dry-run, it's the real poll running early.
func (a *app) forcePollHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.store.GetStack(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if st.Trigger != "polling" {
		http.Error(w, "this stack is not in polling mode", http.StatusBadRequest)
		return
	}
	pollStack(a, id)
	a.audit(r, "stack.poll_now", st.Name, "")
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Poll triggered")
}

// hooksHandler serves POST /hooks/{id} — the webhook receiver, on the UI
// ports rather than the agent mTLS channel: the caller is GitHub/GitLab's
// own servers, not an enrolled agent, so authentication is a shared
// secret rather than a pinned client certificate. Accepts whichever of
// three schemes the caller sends: GitHub's HMAC-SHA256 signature,
// GitLab's plain token header, or a generic shared-secret header for
// anything else. Cf. ARCHITECTURE.md, "Déclenchement du déploiement".
func (a *app) hooksHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.store.GetStack(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if st.Trigger != "webhook" || st.WebhookSecret == "" {
		http.Error(w, "webhook not enabled for this stack", http.StatusNotFound)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, "could not read body: "+err.Error(), http.StatusBadRequest)
		return
	}

	if !verifyWebhookAuth(r, body, st.WebhookSecret) {
		http.Error(w, "invalid or missing signature", http.StatusUnauthorized)
		return
	}

	if st.Host == "" {
		http.Error(w, "this stack has no target host assigned", http.StatusBadRequest)
		return
	}
	if _, err := a.store.EnqueueDeployment(st.ID, st.Host, "webhook", "up"); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// Not a.audit(r, ...): this request never went through requireAuth, so
	// there's no session username in context to attribute it to -- logged
	// under a fixed "webhook" actor instead of a blank one.
	if err := a.store.RecordAudit("webhook", "stack.deploy_webhook", st.Name, ""); err != nil {
		log.Println("audit:", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// verifyWebhookAuth checks whichever of the three provider schemes is
// present against secret, blind to which provider actually sent the
// request. Blind trigger: the payload itself is never parsed — a stack
// has exactly one configured branch, so any authenticated call just
// re-enqueues that stack's deploy (cf. the plan for this chunk).
func verifyWebhookAuth(r *http.Request, body []byte, secret string) bool {
	if sig := r.Header.Get("X-Hub-Signature-256"); sig != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		return subtle.ConstantTimeCompare([]byte(sig), []byte(want)) == 1
	}
	if tok := r.Header.Get("X-Gitlab-Token"); tok != "" {
		return subtle.ConstantTimeCompare([]byte(tok), []byte(secret)) == 1
	}
	if tok := r.Header.Get("X-Webhook-Secret"); tok != "" {
		return subtle.ConstantTimeCompare([]byte(tok), []byte(secret)) == 1
	}
	return false
}

// deployStackHandler serves POST /stacks/{id}/deploy — the "Deploy now"
// button.
func (a *app) deployStackHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, _, err := a.stacks().Deploy(id)
	if err != nil {
		webError(w, r, err)
		return
	}
	a.audit(r, "stack.deploy", st.Name, "")
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Deployment queued")
}

// undeployStackHandler serves POST /stacks/{id}/undeploy — the "Undeploy"
// button. Reuses the same command channel as deploy (action="down"
// instead of "up"); the agent tears down whatever is already on disk
// from the last deploy rather than re-cloning, so a revoked Git
// credential never blocks tearing a stack down. Cf. the plan for this
// chunk in ARCHITECTURE.md's history.
func (a *app) undeployStackHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, _, err := a.stacks().Undeploy(id)
	if err != nil {
		webFail(w, r, "/stacks/"+id, err)
		return
	}
	a.audit(r, "stack.undeploy", st.Name, "")
	redirectWithSavedMessage(w, r, "/stacks/"+id, "Undeploy queued")
}

// deleteStackHandler serves POST /stacks/{id}/delete. When a stack may be
// deleted is actions.Stacks.Delete's to say.
func (a *app) deleteStackHandler(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	st, err := a.stacks().Delete(id)
	if err != nil {
		webFail(w, r, "/stacks/"+id, err)
		return
	}
	a.audit(r, "stack.delete", st.Name, "")
	redirectWithSavedMessage(w, r, "/stacks", "Stack deleted")
}
