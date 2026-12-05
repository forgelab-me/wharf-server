package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Waiting for a certificate that is being issued (cf.
// docs/specs/certificate-issuer.md).
//
// When a Git stack references a certificate that does not exist and its
// connection has an issuer, the issuer is asked and POST /agent/resolve answers
// 202 instead of an environment: the agent asks again after retry_after, until
// the certificate is there or give_up_at has passed. The deployment stays
// "running" meanwhile and nothing starts, as a pod waits for its Secret.

// minAgentForCertWait is the first agent that asks again after a 202. An older
// one would take it for a refusal, so it is never made to wait: the controller
// does not even ask the issuer, and says so.
const minAgentForCertWait = "0.13.0"

func agentTooOldForCertWait(agentVersion string) bool {
	return agentVersion == "" || semverLess(agentVersion, minAgentForCertWait)
}

// certWaitMax is how long a deployment may wait for certificates, counted from
// its first 202. A variable so that a test can shorten it.
var certWaitMax = 10 * time.Minute

// defaultCertRetry is what an agent is told when the issuer gave no delay.
const defaultCertRetry = 5 * time.Second

// certWaitTracker remembers, in memory, since when each deployment waits. A
// restart of the controller starts the count again, which only lengthens a wait.
// The zero value is ready to use.
type certWaitTracker struct {
	mu    sync.Mutex
	first map[string]time.Time
	info  map[string]certWaitInfo
}

// certWaitInfo is what a waiting deployment awaits, for the pages that show it.
type certWaitInfo struct {
	Since    time.Time
	GiveUpAt time.Time
	Messages []string
}

// Message is what is awaited, on one line.
func (i certWaitInfo) Message() string { return strings.Join(i.Messages, "; ") }

// note records what a deployment awaits and until when.
func (t *certWaitTracker) note(id string, since, giveUp time.Time, messages []string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.info == nil {
		t.info = map[string]certWaitInfo{}
	}
	t.info[id] = certWaitInfo{Since: since, GiveUpAt: giveUp, Messages: messages}
}

// waiting returns what a deployment awaits, if it waits.
func (t *certWaitTracker) waiting(id string) (certWaitInfo, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	i, ok := t.info[id]
	return i, ok
}

// begin returns when the deployment first waited, noting now if it never did,
// and whether this is that first time. Entries left behind by a deployment that
// never came back are dropped.
func (t *certWaitTracker) begin(id string, now time.Time) (first time.Time, isNew bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.first == nil {
		t.first = map[string]time.Time{}
	}
	for k, v := range t.first {
		if now.Sub(v) > 2*certWaitMax {
			delete(t.first, k)
			delete(t.info, k)
		}
	}
	if f, ok := t.first[id]; ok {
		return f, false
	}
	t.first[id] = now
	return now, true
}

func (t *certWaitTracker) end(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.first, id)
	delete(t.info, id)
}

// certWaiting answers an agent whose deployment waits for certificates: 202
// with what is awaited and when to ask again, or, once the wait is over, the
// failure that ends the deployment.
func (a *app) certWaiting(w http.ResponseWriter, dep store.Deployment, pending *secrets.PendingError) {
	now := time.Now()
	first, isNew := a.certWaits.begin(dep.ID, now)
	giveUp := first.Add(certWaitMax)
	messages := make([]string, len(pending.Items))
	for i, it := range pending.Items {
		messages[i] = it.Message
	}

	if !now.Before(giveUp) {
		a.certWaits.end(dep.ID)
		a.auditCert(dep, "secrets.cert_wait_timeout", "gave up after "+certWaitMax.String()+": "+strings.Join(messages, "; "))
		http.Error(w, fmt.Sprintf("timed out after %s waiting for certificate(s): %s", certWaitMax, strings.Join(messages, "; ")),
			http.StatusUnprocessableEntity)
		return
	}
	if isNew {
		a.auditCert(dep, "secrets.cert_requested", strings.Join(messages, "; "))
	}
	a.certWaits.note(dep.ID, first, giveUp, messages)

	retry := pending.RetryAfter()
	if retry <= 0 {
		retry = defaultCertRetry
	}
	seconds := int((retry + time.Second - 1) / time.Second)
	type item struct {
		Keys    []string `json:"keys"`
		Message string   `json:"message"`
	}
	body := struct {
		Pending    []item `json:"pending"`
		RetryAfter int    `json:"retry_after"`
		GiveUpAt   string `json:"give_up_at"`
	}{RetryAfter: seconds, GiveUpAt: giveUp.UTC().Format(time.RFC3339)}
	for _, it := range pending.Items {
		body.Pending = append(body.Pending, item{Keys: it.Keys, Message: it.Message})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
	w.WriteHeader(http.StatusAccepted)
	json.NewEncoder(w).Encode(body)
}

// deploymentWaiting says what a stack's latest deployment waits for, if it is a
// running one that waits for a certificate: what the stack page and the stacks
// list show instead of a bare "running".
func (a *app) deploymentWaiting(dep store.Deployment) (certWaitInfo, bool) {
	if dep.Status != "running" {
		return certWaitInfo{}, false
	}
	return a.certWaits.waiting(dep.ID)
}

// auditCert records a certificate request or give-up for a deployment: the
// names and what became of them, never a value.
func (a *app) auditCert(dep store.Deployment, action, detail string) {
	if err := a.store.RecordAudit("agent", action, dep.StackID, fmt.Sprintf("deployment %s: %s", dep.ID, detail)); err != nil {
		log.Println("audit:", err)
	}
}

// issuableNames lists the certificates a failed resolution lacks that the
// connection could have issued, for the message to an agent too old to wait.
func issuableNames(err error) []string {
	var rerr *secrets.ResolveError
	if !errors.As(err, &rerr) {
		return nil
	}
	var names []string
	seen := map[string]bool{}
	for _, f := range rerr.Failures {
		var miss *secrets.MissingCertError
		if errors.As(f.Err, &miss) && miss.CanIssue && !seen[miss.CommonName] {
			seen[miss.CommonName] = true
			names = append(names, miss.CommonName)
		}
	}
	return names
}
