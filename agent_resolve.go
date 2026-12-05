package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

const (
	maxResolveRequestSize = 4 << 20
	maxEncFileSize        = 1 << 20
	// resolveDeadline stays under the agent's 30s HTTP client timeout.
	resolveDeadline = 25 * time.Second
)

// resolveHandler serves POST /agent/resolve: a Git-stack agent relays the
// secrets.refs.yaml (and secrets.enc.yaml, when present) it found in the
// clone, and gets back exactly the environment those references resolve to.
// Like decryptHandler it is scoped by deployment_id, and only while that
// deployment is running.
func (a *app) resolveHandler(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxResolveRequestSize)
	var req struct {
		DeploymentID string `json:"deployment_id"`
		RefsBase64   string `json:"refs_base64"`
		EncBase64    string `json:"enc_base64"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body: "+err.Error(), http.StatusBadRequest)
		return
	}

	dep, err := a.store.GetDeployment(req.DeploymentID)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "unknown deployment id", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := verifyCaller(r, a.store, dep.HostID); err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	if dep.Status != "running" {
		http.Error(w, "deployment is not running", http.StatusConflict)
		return
	}

	refsFile, err := base64.StdEncoding.DecodeString(req.RefsBase64)
	if err != nil {
		http.Error(w, "invalid base64 refs file: "+err.Error(), http.StatusBadRequest)
		return
	}
	encFile, err := base64.StdEncoding.DecodeString(req.EncBase64)
	if err != nil || len(encFile) > maxEncFileSize {
		http.Error(w, "invalid or oversized secrets.enc.yaml", http.StatusBadRequest)
		return
	}

	entries, err := secrets.ParseFile(refsFile)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// An agent that does not know the 202 answer is never made to wait: for it
	// a missing certificate is a failure, and the issuer is not even asked.
	host, hostErr := a.store.GetHost(dep.HostID)
	agentVersion := ""
	if hostErr == nil {
		agentVersion = host.AgentVersion
	}
	cannotWait := hostErr != nil || agentTooOldForCertWait(agentVersion)

	ctx, cancel := context.WithTimeout(r.Context(), resolveDeadline)
	defer cancel()
	job := &secrets.Job{
		StackID:    dep.StackID,
		EncFile:    encFile,
		DecryptEnc: a.decryptEnvFile,
		Binding:    a.stackBinding(dep.StackID),
		NoIssue:    cannotWait,
	}
	res, err := a.resolver.Resolve(ctx, job, entries)
	var pending *secrets.PendingError
	if errors.As(err, &pending) {
		a.certWaiting(w, dep, pending)
		return
	}
	if err != nil {
		a.certWaits.end(dep.ID)
		a.auditResolve(dep, "secrets.resolve_failed", failedKeys(err), nil)
		msg := err.Error()
		if names := issuableNames(err); cannotWait && len(names) > 0 {
			msg += fmt.Sprintf("\n%s could be issued by the connection's issuer, but this host's agent (%s) cannot wait for it: update the agent to %s or later, then deploy again",
				strings.Join(names, ", "), agentVersionLabel(agentVersion), minAgentForCertWait)
		}
		http.Error(w, msg, http.StatusUnprocessableEntity)
		return
	}
	a.certWaits.end(dep.ID)
	if len(res.Binary) > 0 {
		if host, err := a.store.GetHost(dep.HostID); err == nil && agentTooOldForBinarySecrets(host.AgentVersion) {
			a.auditResolve(dep, "secrets.resolve_failed", res.Binary, nil)
			http.Error(w, fmt.Sprintf("%s hold a file (a PKCS#12 certificate), which needs agent %s or later (this host runs %s): update the agent, then deploy again",
				strings.Join(res.Binary, ", "), minAgentForBinarySecrets, agentVersionLabel(host.AgentVersion)), http.StatusUnprocessableEntity)
			return
		}
	}
	a.auditResolve(dep, "secrets.resolve", entryKeys(entries), res.Sources)
	a.recordResolvedCerts(ctx, dep, job, entries)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(struct {
		Env    map[string]string `json:"env"`
		Binary []string          `json:"binary,omitempty"`
		Notes  []string          `json:"notes,omitempty"`
	}{Env: res.Env, Binary: res.Binary, Notes: res.Notes})
}

func agentVersionLabel(v string) string {
	if v == "" {
		return "an unknown version"
	}
	return v
}

// decryptEnvFile decrypts a stack's secrets.enc.yaml into KEY -> value.
func (a *app) decryptEnvFile(stackID string, ciphertext []byte) (map[string]string, error) {
	plaintext, err := a.keys.Decrypt(stackID, ciphertext)
	if err != nil {
		return nil, err
	}
	return parseEnvLines(string(plaintext)), nil
}

// auditResolve records which keys were resolved for a deployment, and
// through which connections, never their values. Agent calls carry no
// signed-in user.
func (a *app) auditResolve(dep store.Deployment, action string, keys, sources []string) {
	detail := fmt.Sprintf("deployment %s: %s", dep.ID, strings.Join(keys, ", "))
	if len(sources) > 0 {
		detail += " (" + strings.Join(sources, "; ") + ")"
	}
	if err := a.store.RecordAudit("agent", action, dep.StackID, detail); err != nil {
		log.Println("audit:", err)
	}
}

func entryKeys(entries []secrets.Entry) []string {
	keys := make([]string, len(entries))
	for i, e := range entries {
		keys[i] = e.Key
	}
	sort.Strings(keys)
	return keys
}

func failedKeys(err error) []string {
	var rerr *secrets.ResolveError
	if !errors.As(err, &rerr) {
		return nil
	}
	keys := make([]string, len(rerr.Failures))
	for i, f := range rerr.Failures {
		keys[i] = f.Key
	}
	sort.Strings(keys)
	return keys
}
