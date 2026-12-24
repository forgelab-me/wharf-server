package main

// Stacks as something to change, over the API. What each operation does is
// actions.Stacks' to say, the same as for the web's forms; here is only who
// may ask and what goes on the wire.
//
// Two scopes, because either alone is harmless: stacks:write describes what
// would run, stacks:deploy makes it run. Together they are root on the hosts.
// So anything that would make a stack deploy on its own (a webhook or polling
// trigger) asks for stacks:deploy too.

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/actions"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// apiMaxStackBody bounds the bodies that carry a compose file or secrets.
const apiMaxStackBody = 1 << 20

// apiStackDetail is a stack's definition. Secrets come in and never go out:
// only the names of the keys, as on the web page.
type apiStackDetail struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Source          string   `json:"source"`
	Host            string   `json:"host"` // the host's id, "" when unassigned
	Trigger         string   `json:"trigger"`
	PollSchedule    string   `json:"poll_schedule,omitempty"`
	Repo            string   `json:"repo,omitempty"`
	Branch          string   `json:"branch,omitempty"`
	ComposePath     string   `json:"compose_path,omitempty"`
	GitConnectionID string   `json:"git_connection_id,omitempty"`
	ComposeContent  string   `json:"compose_content,omitempty"`
	SecretKeys      []string `json:"secret_keys,omitempty"`
	PublicKey       string   `json:"public_key"`           // what secrets.enc.yaml is encrypted for
	DeployKey       string   `json:"deploy_key,omitempty"` // to add to the repository
	WebhookPath     string   `json:"webhook_path,omitempty"`
	WebhookSecret   string   `json:"webhook_secret,omitempty"` // only in the answer that turns the webhook on
}

func (a *app) toAPIStackDetail(st store.Stack) apiStackDetail {
	out := apiStackDetail{
		ID: st.ID, Name: st.Name, Source: st.SourceType, Host: st.Host, Trigger: st.Trigger, PublicKey: st.PublicKey,
	}
	if st.Trigger == "polling" {
		out.PollSchedule = st.PollSchedule
	}
	if st.Trigger == "webhook" {
		out.WebhookPath = "/hooks/" + st.ID
	}
	if st.SourceType == "git" {
		out.Repo, out.Branch, out.ComposePath = withoutCredentials(st.Repo), st.Branch, st.ComposePath
		out.GitConnectionID, out.DeployKey = st.GitConnectionID, st.SSHPublicKey
		return out
	}
	out.ComposeContent = st.ComposeContent
	secrets, _ := stackSecrets(a, st.ID)
	for k := range secrets {
		out.SecretKeys = append(out.SecretKeys, k)
	}
	sort.Strings(out.SecretKeys)
	return out
}

// withoutCredentials drops what a repository address may carry to sign in: a
// token is a secret whether it was typed as the user name or the password.
func withoutCredentials(repo string) string {
	u, err := url.Parse(repo)
	if err != nil || u.User == nil {
		return repo
	}
	if strings.HasPrefix(u.Scheme, "http") {
		u.User = nil
	} else {
		u.User = url.User(u.User.Username()) // ssh://git@host: the user is not a secret
	}
	return u.String()
}

func apiDecodeStack(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, apiMaxStackBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		apiFail(w, http.StatusBadRequest, "invalid_request", "the request body is not valid JSON, or is too large")
		return false
	}
	return true
}

// apiMayDeploy answers 403 and false when the token cannot deploy.
func apiMayDeploy(w http.ResponseWriter, r *http.Request) bool {
	d, _ := deviceFromContext(r)
	if !d.Has(store.ScopeStacksDeploy) {
		apiInsufficientScope(w, store.ScopeStacksDeploy)
		return false
	}
	return true
}

// auditAPI writes the same entry as the web does, with what asked in the detail.
func (a *app) auditAPI(r *http.Request, action, target, detail string) {
	d, _ := deviceFromContext(r)
	if detail != "" {
		detail += " · "
	}
	a.audit(r, action, target, detail+viaToken(d))
}

func (a *app) apiStackHandler(w http.ResponseWriter, r *http.Request) {
	st, err := a.stacks().Stack(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	apiWriteJSON(w, http.StatusOK, a.toAPIStackDetail(st))
}

func (a *app) apiCreateStackHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name            string `json:"name"`
		Source          string `json:"source"`
		Host            string `json:"host"`
		Trigger         string `json:"trigger"`
		PollSchedule    string `json:"poll_schedule"`
		Repo            string `json:"repo"`
		Branch          string `json:"branch"`
		ComposePath     string `json:"compose_path"`
		GitConnectionID string `json:"git_connection_id"`
		ComposeContent  string `json:"compose_content"`
		Secrets         string `json:"secrets"`
	}
	if !apiDecodeStack(w, r, &req) {
		return
	}
	if req.Trigger == "" {
		req.Trigger = "manual"
	}
	if req.Trigger != "manual" && !apiMayDeploy(w, r) {
		return
	}
	// The web form posts the fields of both kinds, so only here: a script
	// must not believe it stored secrets that were dropped.
	if req.Source == "git" && (req.ComposeContent != "" || req.Secrets != "") {
		apiFail(w, http.StatusBadRequest, "invalid_request", "compose_content and secrets are for a local stack: a Git stack's are in its repository")
		return
	}
	st, err := a.stacks().Create(actions.NewStack{
		Name: req.Name, Source: req.Source, Host: req.Host, Trigger: req.Trigger, PollSchedule: req.PollSchedule,
		Repo: req.Repo, Branch: req.Branch, ComposePath: req.ComposePath, GitConnectionID: req.GitConnectionID,
		ComposeContent: req.ComposeContent, Secrets: req.Secrets,
	})
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.create", st.Name, st.SourceType+" stack, trigger "+st.Trigger)
	out := a.toAPIStackDetail(st)
	if st.Trigger == "webhook" {
		out.WebhookSecret = st.WebhookSecret
	}
	apiWriteJSON(w, http.StatusCreated, out)
}

func (a *app) apiDeleteStackHandler(w http.ResponseWriter, r *http.Request) {
	st, err := a.stacks().Delete(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.delete", st.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiStackComposeHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ComposeContent *string `json:"compose_content"` // a pointer: a misspelt field must not empty the file
	}
	if !apiDecodeStack(w, r, &req) {
		return
	}
	if req.ComposeContent == nil {
		apiFail(w, http.StatusBadRequest, "invalid_request", "compose_content is required")
		return
	}
	st, err := a.stacks().SetCompose(r.PathValue("id"), *req.ComposeContent)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.compose_update", st.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiStackSecretsHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Secrets string `json:"secrets"`
	}
	if !apiDecodeStack(w, r, &req) {
		return
	}
	st, err := a.stacks().SetSecrets(r.PathValue("id"), req.Secrets)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.secrets_update", st.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiClearStackSecretsHandler(w http.ResponseWriter, r *http.Request) {
	st, err := a.stacks().ClearSecrets(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.secrets_clear", st.Name, "")
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiRenameStackHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	id, name := r.PathValue("id"), strings.TrimSpace(req.Name)
	if err := a.stacks().Rename(id, name); err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.rename", id, name)
	w.WriteHeader(http.StatusNoContent)
}

func (a *app) apiStackTriggerHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Trigger      string `json:"trigger"`
		PollSchedule string `json:"poll_schedule"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	if req.Trigger != "manual" && !apiMayDeploy(w, r) {
		return
	}
	id := r.PathValue("id")
	before, err := a.stacks().Stack(id)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	st, err := a.stacks().SetTrigger(id, req.Trigger, req.PollSchedule)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.trigger_change", st.Name, st.Trigger)
	out := a.toAPIStackDetail(st)
	if st.Trigger == "webhook" && before.Trigger != "webhook" {
		out.WebhookSecret = st.WebhookSecret
	}
	apiWriteJSON(w, http.StatusOK, out)
}

// apiStackSourceHandler is for administrators, as on the web: it changes what
// a stack that may hold private credentials reads from its repository.
func (a *app) apiStackSourceHandler(w http.ResponseWriter, r *http.Request) {
	if !isAdmin(r.Context()) {
		apiFail(w, http.StatusForbidden, "forbidden", "admin role required")
		return
	}
	var req struct {
		Branch      string `json:"branch"`
		ComposePath string `json:"compose_path"`
	}
	if !apiDecode(w, r, &req) {
		return
	}
	id := r.PathValue("id")
	st, err := a.stacks().Stack(id)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	// The next push or poll would deploy from the new source.
	if st.Trigger != "manual" && !apiMayDeploy(w, r) {
		return
	}
	before, after, changed, err := a.stacks().SetSource(id, req.Branch, req.ComposePath)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	if changed {
		d, _ := deviceFromContext(r)
		a.auditSource(r, before, after, " · "+viaToken(d))
	}
	apiWriteJSON(w, http.StatusOK, a.toAPIStackDetail(after))
}

type apiStackRevision struct {
	ID             int64  `json:"id"`
	CreatedAt      string `json:"created_at"`
	ComposeContent string `json:"compose_content"`
}

func (a *app) apiStackRevisionsHandler(w http.ResponseWriter, r *http.Request) {
	revs, err := a.stacks().Revisions(r.PathValue("id"))
	if err != nil {
		apiFailAction(w, err)
		return
	}
	out := []apiStackRevision{}
	for _, rev := range revs {
		out = append(out, apiStackRevision{ID: rev.ID, CreatedAt: apiTime(rev.CreatedAt), ComposeContent: rev.ComposeContent})
	}
	apiWriteJSON(w, http.StatusOK, map[string]any{"revisions": out})
}

func (a *app) apiRestoreStackRevisionHandler(w http.ResponseWriter, r *http.Request) {
	revision, err := strconv.ParseInt(r.PathValue("revision"), 10, 64)
	if err != nil {
		apiFail(w, http.StatusBadRequest, "invalid_request", "invalid revision id")
		return
	}
	st, err := a.stacks().Restore(r.PathValue("id"), revision)
	if err != nil {
		apiFailAction(w, err)
		return
	}
	a.auditAPI(r, "stack.revision_restore", st.Name, "revision "+strconv.FormatInt(revision, 10))
	w.WriteHeader(http.StatusNoContent)
}

// apiStackActionHandler serves deploy and undeploy. Either only queues: the
// answer says which deployment to follow.
func (a *app) apiStackActionHandler(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		run := a.stacks().Deploy
		if action == "undeploy" {
			run = a.stacks().Undeploy
		}
		st, dep, err := run(r.PathValue("id"))
		if err != nil {
			apiFailAction(w, err)
			return
		}
		a.auditAPI(r, "stack."+action, st.Name, "")
		apiWriteJSON(w, http.StatusAccepted, map[string]string{"deployment_id": dep.ID})
	}
}

// apiSignInScopes is what a sign-in may ask for: everything but the right to
// change and deploy stacks. Nothing shows the user what an app asks before the
// password or the identity provider's answer turns it into a token, and those
// two together are root on the hosts. They are given on the web only, to a
// personal access token or an API client, by someone who ticked them.
func apiSignInScopes(asked []string) (string, bool) {
	if len(asked) == 0 {
		return store.GrantScopes(nil)
	}
	kept := slices.DeleteFunc(slices.Clone(asked), func(s string) bool {
		return s == store.ScopeStacksWrite || s == store.ScopeStacksDeploy
	})
	if len(kept) == 0 {
		return "", false
	}
	return store.GrantScopes(kept)
}
