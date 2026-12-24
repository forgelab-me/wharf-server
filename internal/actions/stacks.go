package actions

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// StackStore is the part of the store the stack operations use.
type StackStore interface {
	GetStack(id string) (store.Stack, error)
	GetHost(id string) (store.Host, error)
	GetGitConnection(id string) (store.GitConnection, error)
	CreateStack(st store.Stack) error
	RenameStack(id, name string) error
	DeleteStack(id string) error
	RecordStackRevision(stackID, composeContent string) error
	ListStackRevisions(stackID string) ([]store.StackRevision, error)
	GetStackRevision(stackID string, id int64) (store.StackRevision, error)
	UpdateStackCompose(id, composeContent string) error
	UpdateStackSecret(id string, ciphertext []byte) error
	UpdateStackTrigger(stackID, trigger, pollSchedule, webhookSecret string) error
	UpdateStackSource(id, branch, composePath string) error
	SetPollSchedule(stackID, schedule string) error
	EnqueueDeployment(stackID, hostID, trigger, action string) (store.Deployment, error)
	LatestDeploymentForStack(stackID string) (store.Deployment, bool, error)
	SecretConnectionsForStack(stackID string) ([]store.SecretConnection, error)
}

// StackKeys is the part of the key custodian they use. Nothing here reads a
// private key or a secret back.
type StackKeys interface {
	GenerateKeypair(stackID string) (string, error)
	GenerateSSHKeypair(stackID string) (string, error)
	Encrypt(stackID string, plaintext []byte) ([]byte, error)
	DeleteStackKeys(stackID string) error
	DeleteSecretCredentials(connectionID string) error
}

// Polls is the controller's schedule of repository checks.
type Polls interface {
	Check(schedule string) error // is it a cron expression the scheduler accepts
	Start(st store.Stack) error  // replaces the stack's schedule, if it had one
	Stop(stackID string)
}

// Stacks is what the stack operations work with.
type Stacks struct {
	DB    StackStore
	Keys  StackKeys
	Polls Polls
}

// defaultPollSchedule is the cadence of a stack switched to polling without one.
const defaultPollSchedule = "*/15 * * * *"

var slugRe = regexp.MustCompile(`[^a-z0-9-]+`)

// Slugify turns a display name into an id.
func Slugify(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.ReplaceAll(s, " ", "-")
	s = slugRe.ReplaceAllString(s, "")
	return strings.Trim(s, "-")
}

// Stack is the stack of that id.
func (s Stacks) Stack(id string) (store.Stack, error) {
	st, err := s.DB.GetStack(id)
	if err != nil {
		return store.Stack{}, &Error{Kind: KindNotFound, Message: "no such stack", cause: err}
	}
	return st, nil
}

// kindOfStack is Stack, refused when it does not come from the wanted source.
func (s Stacks) kindOfStack(id, source, refusal string) (store.Stack, error) {
	st, err := s.Stack(id)
	if err == nil && st.SourceType != source {
		err = refuse(KindInvalid, refusal)
	}
	return st, err
}

// NewStack is what a stack is created from.
type NewStack struct {
	Name, Host string
	Source     string // "git" or "local"
	Trigger    string // "manual", "webhook" or "polling"; a local stack is manual

	PollSchedule                               string // polling
	Repo, Branch, ComposePath, GitConnectionID string // git
	ComposeContent, Secrets                    string // local; the secrets are sealed and never read back
}

// Create stores a new stack with its keys. Nothing is deployed.
func (s Stacks) Create(n NewStack) (st store.Stack, err error) {
	st = store.Stack{Name: strings.TrimSpace(n.Name), SourceType: n.Source, Host: n.Host, Trigger: n.Trigger}
	st.ID = Slugify(st.Name)
	switch {
	case st.ID == "":
		return st, refuse(KindInvalid, "missing or invalid stack name")
	case n.Source != "git" && n.Source != "local":
		return st, refuse(KindInvalid, `the source is "git" or "local"`)
	case n.Trigger != "manual" && n.Trigger != "webhook" && n.Trigger != "polling":
		return st, refuse(KindInvalid, "invalid trigger")
	case n.Source == "local" && n.Trigger != "manual":
		return st, refuse(KindInvalid, "only Git stacks can use a webhook or polling trigger")
	}
	if n.Trigger == "polling" {
		if st.PollSchedule, err = s.schedule(n.PollSchedule); err != nil {
			return st, err
		}
	}
	if n.Source == "git" {
		// The same rules as for editing the source of an existing stack: these
		// values end up as arguments of git and docker compose commands.
		st.Repo = strings.TrimSpace(n.Repo)
		st.Branch, st.ComposePath = strings.TrimSpace(n.Branch), NormalizeComposePaths(n.ComposePath)
		if err := ValidateRepo(st.Repo); err != nil {
			return st, refuse(KindInvalid, err.Error())
		}
		if err := ValidateGitSource(st.Branch, st.ComposePath); err != nil {
			return st, refuse(KindInvalid, err.Error())
		}
	}
	if n.Host != "" {
		h, err := s.DB.GetHost(n.Host)
		if errors.Is(err, store.ErrNotFound) || (err == nil && h.Status != "connected") {
			return st, refuse(KindInvalid, "no approved host of that id")
		}
		if err != nil {
			return st, err
		}
	}
	// Checked before any key is made: a taken name must not fail on the key.
	if _, err := s.DB.GetStack(st.ID); err == nil {
		return st, refuse(KindConflict, fmt.Sprintf("a stack called %q already exists", st.ID))
	}
	if n.Source == "git" && n.GitConnectionID != "" {
		if _, err := s.DB.GetGitConnection(n.GitConnectionID); err != nil {
			return st, &Error{Kind: KindInvalid, Message: "unknown git connection", cause: err}
		}
		st.GitConnectionID = n.GitConnectionID
	}

	if st.PublicKey, err = s.Keys.GenerateKeypair(st.ID); err != nil {
		return st, fmt.Errorf("generate key: %w", err)
	}
	// From here the keys are this call's own: a failure must not leave them
	// behind, where they would block the name for good.
	defer func() {
		if err != nil {
			if cleanup := s.Keys.DeleteStackKeys(st.ID); cleanup != nil {
				log.Println("create stack", st.ID, "- could not remove its keys:", cleanup)
			}
		}
	}()

	switch {
	case n.Source == "local":
		st.ComposeContent = n.ComposeContent
		if n.Secrets != "" {
			if st.EncryptedSecret, err = s.Keys.Encrypt(st.ID, []byte(n.Secrets)); err != nil {
				return st, fmt.Errorf("encrypt secrets: %w", err)
			}
		}
	default:
		if st.WebhookSecret, err = newWebhookSecret(); err != nil {
			return st, err
		}
		if st.GitConnectionID == "" {
			if st.SSHPublicKey, err = s.Keys.GenerateSSHKeypair(st.ID); err != nil {
				return st, fmt.Errorf("generate deploy key: %w", err)
			}
		}
	}
	if err = s.DB.CreateStack(st); err != nil {
		return st, fmt.Errorf("create stack: %w", err)
	}
	if st.Trigger == "polling" {
		// Live at once. The stack exists by now: a failure here is only logged.
		if err := s.Polls.Start(st); err != nil {
			log.Println("register polling for new stack", st.ID, "failed:", err)
		}
	}
	return st, nil
}

func (s Stacks) schedule(spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if err := s.Polls.Check(spec); err != nil {
		return "", refuse(KindInvalid, "invalid cron schedule: "+err.Error())
	}
	return spec, nil
}

func newWebhookSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate webhook secret: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// SetCompose replaces a local stack's compose file. The one it replaces is kept
// as a revision, even when both are the same.
func (s Stacks) SetCompose(id, content string) (store.Stack, error) {
	st, err := s.kindOfStack(id, "local", "only local stacks can be edited here — a Git stack's compose file lives in its repo")
	if err != nil {
		return st, err
	}
	return st, s.replaceCompose(st, content)
}

func (s Stacks) replaceCompose(st store.Stack, content string) error {
	if err := s.DB.RecordStackRevision(st.ID, st.ComposeContent); err != nil {
		return err
	}
	return s.DB.UpdateStackCompose(st.ID, content)
}

// Revisions lists a local stack's earlier compose files, newest first.
func (s Stacks) Revisions(id string) ([]store.StackRevision, error) {
	if _, err := s.kindOfStack(id, "local", "only local stacks have revision history"); err != nil {
		return nil, err
	}
	return s.DB.ListStackRevisions(id)
}

// Restore puts an earlier compose file back. It is a new revision like any
// other edit, so restoring can itself be undone.
func (s Stacks) Restore(id string, revision int64) (store.Stack, error) {
	st, err := s.kindOfStack(id, "local", "only local stacks have revision history")
	if err != nil {
		return st, err
	}
	rev, err := s.DB.GetStackRevision(id, revision)
	if err != nil {
		return st, &Error{Kind: KindNotFound, Message: "no such revision", cause: err}
	}
	return st, s.replaceCompose(st, rev.ComposeContent)
}

const onlyLocalSecrets = "only local stacks can have secrets managed here"

// SetSecrets seals a local stack's secrets, replacing all of them. An empty
// value is refused rather than taken as "remove them all".
func (s Stacks) SetSecrets(id, secrets string) (store.Stack, error) {
	st, err := s.kindOfStack(id, "local", onlyLocalSecrets)
	if err != nil {
		return st, err
	}
	if strings.TrimSpace(secrets) == "" {
		return st, refuse(KindInvalid, `no secrets entered — use "Remove all secrets" if that's what you meant`)
	}
	sealed, err := s.Keys.Encrypt(id, []byte(secrets))
	if err != nil {
		return st, fmt.Errorf("encrypt secrets: %w", err)
	}
	return st, s.DB.UpdateStackSecret(id, sealed)
}

// ClearSecrets removes all of a local stack's secrets.
func (s Stacks) ClearSecrets(id string) (store.Stack, error) {
	st, err := s.kindOfStack(id, "local", onlyLocalSecrets)
	if err != nil {
		return st, err
	}
	return st, s.DB.UpdateStackSecret(id, nil)
}

// Rename changes the display name; the id, which everything hangs from, stays.
func (s Stacks) Rename(id, name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return refuse(KindInvalid, "name can't be empty")
	}
	if _, err := s.Stack(id); err != nil {
		return err
	}
	return s.DB.RenameStack(id, name)
}

// SetTrigger changes what deploys a Git stack. schedule is for polling; left
// empty the stack keeps the one it had. What a mode had before (the schedule,
// the webhook secret) is kept when the stack comes back to it, so nothing has
// to be set up again at the Git host.
func (s Stacks) SetTrigger(id, trigger, schedule string) (store.Stack, error) {
	st, err := s.kindOfStack(id, "git", "only Git stacks can use a webhook or polling trigger")
	if err != nil {
		return st, err
	}
	switch {
	case trigger != "manual" && trigger != "webhook" && trigger != "polling":
		return st, refuse(KindInvalid, "invalid trigger")
	case schedule != "" && trigger != "polling":
		return st, refuse(KindInvalid, "a schedule only goes with the polling trigger")
	}
	switch trigger {
	case "polling":
		if schedule != "" {
			if st.PollSchedule, err = s.schedule(schedule); err != nil {
				return st, err
			}
		} else if st.PollSchedule == "" {
			st.PollSchedule = defaultPollSchedule
		}
	case "webhook":
		if st.WebhookSecret == "" {
			if st.WebhookSecret, err = newWebhookSecret(); err != nil {
				return st, err
			}
		}
	}
	st.Trigger = trigger
	if err := s.DB.UpdateStackTrigger(id, st.Trigger, st.PollSchedule, st.WebhookSecret); err != nil {
		return st, err
	}
	if trigger != "polling" {
		s.Polls.Stop(id)
		return st, nil
	}
	if err := s.Polls.Start(st); err != nil {
		return st, fmt.Errorf("trigger saved but could not be scheduled: %w", err)
	}
	return st, nil
}

// SetPollSchedule changes how often a polling stack is checked.
func (s Stacks) SetPollSchedule(id, spec string) (store.Stack, error) {
	st, err := s.Stack(id)
	if err != nil {
		return st, err
	}
	if st.Trigger != "polling" {
		return st, refuse(KindInvalid, "this stack is not in polling mode")
	}
	if st.PollSchedule, err = s.schedule(spec); err != nil {
		return st, err
	}
	if err := s.DB.SetPollSchedule(id, st.PollSchedule); err != nil {
		return st, err
	}
	if err := s.Polls.Start(st); err != nil {
		return st, fmt.Errorf("schedule saved but could not be applied: %w", err)
	}
	return st, nil
}

// SetSource changes the branch and the compose file paths a Git stack reads.
// The repository stays: with the credential that goes with it, it is what
// makes this stack this stack. Nothing is deployed from here. changed is false
// when both values were already those.
func (s Stacks) SetSource(id, branch, composePath string) (before, after store.Stack, changed bool, err error) {
	before, err = s.kindOfStack(id, "git", "only a Git stack has a branch and a compose file path to change — a local stack's compose file is edited on its page")
	if err != nil {
		return before, before, false, err
	}
	after = before
	after.Branch, after.ComposePath = strings.TrimSpace(branch), NormalizeComposePaths(composePath)
	if err := ValidateGitSource(after.Branch, after.ComposePath); err != nil {
		return before, after, false, refuse(KindInvalid, err.Error())
	}
	if after.Branch == before.Branch && after.ComposePath == before.ComposePath {
		return before, after, false, nil
	}
	return before, after, true, s.DB.UpdateStackSource(id, after.Branch, after.ComposePath)
}

// Deploy queues a deployment of the stack; its host's agent picks it up.
func (s Stacks) Deploy(id string) (store.Stack, store.Deployment, error) {
	return s.queue(id, "up")
}

// Undeploy queues the teardown of what the last deployment started.
func (s Stacks) Undeploy(id string) (store.Stack, store.Deployment, error) {
	return s.queue(id, "down")
}

func (s Stacks) queue(id, action string) (store.Stack, store.Deployment, error) {
	st, err := s.Stack(id)
	if err != nil {
		return st, store.Deployment{}, err
	}
	if st.Host == "" {
		return st, store.Deployment{}, refuse(KindInvalid, "this stack has no target host assigned")
	}
	dep, err := s.DB.EnqueueDeployment(st.ID, st.Host, "manual", action)
	return st, dep, err
}

// Delete removes a stack and its keys. It is refused while something may be
// running: undeploying is the required path, rather than an implicit teardown
// here. Also while a deployment is queued or running whatever it does, since
// deleting would drop the only record of a teardown the agent has not claimed.
func (s Stacks) Delete(id string) (store.Stack, error) {
	st, err := s.Stack(id)
	if err != nil {
		return st, err
	}
	dep, ok, err := s.DB.LatestDeploymentForStack(id)
	switch {
	case err != nil:
		return st, err
	case ok && (dep.Status == "queued" || dep.Status == "running"):
		return st, refuse(KindConflict, "a deployment is in progress for this stack — wait for it to finish before deleting")
	case ok && dep.Action == "up" && dep.Status == "succeeded":
		return st, refuse(KindConflict, "undeploy this stack before deleting it")
	}
	if err := s.Keys.DeleteStackKeys(id); err != nil {
		return st, err
	}
	// The stack's private connections go with it (DeleteStack removes their
	// rows); their credentials live in the custodian.
	local, err := s.DB.SecretConnectionsForStack(id)
	if err != nil {
		return st, err
	}
	for _, c := range local {
		if err := s.Keys.DeleteSecretCredentials(c.ID); err != nil {
			return st, err
		}
	}
	if err := s.DB.DeleteStack(id); err != nil {
		return st, err
	}
	// Or its schedule would go on, and act on a later stack of the same name.
	s.Polls.Stop(id)
	return st, nil
}
