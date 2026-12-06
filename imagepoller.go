// Registry digest polling — the second half of image auto-update, cf.
// imagepolicies.go for discovery/resync. Kept in its own file, same
// convention as poller.go for Git polling.
package main

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/forgelab-me/wharf-server/internal/registry"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// imagePollInterval is global and fixed rather than configurable per
// stack (unlike Git polling): the whole point of the shared digest cache
// is that N stacks on the same image collapse into one registry check, so
// per-stack schedules would work against that. Revisit if that ever
// becomes a real limitation. Standard 5-field form ("every 15 minutes",
// on the clock) rather than robfig/cron's "@every 15m" descriptor syntax
// — a.cron's parser (cronParser in poller.go) is deliberately built
// without the descriptor option, since it also validates user-supplied
// Git poll schedules and a stray "@" there shouldn't silently parse.
const imagePollInterval = "*/15 * * * *"

func registerImagePolling(a *app) error {
	_, err := a.cron.AddFunc(imagePollInterval, func() { pollImages(a) })
	return err
}

// pollImages checks every non-"pinned" tracked image once, deduplicated
// by canonical reference, and acts on whatever policy governs each row
// that turns out to be behind the registry.
func pollImages(a *app) {
	policies, err := a.store.ListImagePolicies()
	if err != nil {
		log.Println("image poll: list policies failed:", err)
		return
	}

	ctx := context.Background()
	digests := map[string]string{} // canonical ref -> digest, one registry call per unique ref this tick
	checked := 0
	for _, p := range policies {
		if p.Policy == "pinned" {
			continue
		}
		ref, supported := registry.ParseRef(p.ImageRef)
		if !supported {
			continue
		}
		canon := ref.Canonical()
		if _, ok := digests[canon]; ok {
			continue
		}
		username, password, _, credErr := a.keys.RegistryCredential(ref.Host)
		if credErr != nil {
			log.Println("image poll:", canon, "registry credential lookup:", credErr)
		}
		d, err := registry.Digest(ctx, ref, username, password)
		if err != nil {
			log.Println("image poll:", canon, "digest check failed:", err)
			_ = a.store.SetImageDigestCacheError(canon, err.Error())
			continue
		}
		digests[canon] = d
		checked++
		_ = a.store.SetImageDigestCache(canon, d)
	}
	if checked > 0 {
		log.Println("image poll: checked", checked, "unique image ref(s) for", len(policies), "tracked service(s)")
	}

	for _, p := range policies {
		if p.Policy == "pinned" {
			continue
		}
		ref, supported := registry.ParseRef(p.ImageRef)
		if !supported {
			continue
		}
		digest, ok := digests[ref.Canonical()]
		if !ok || digest == "" || digest == p.AppliedDigest {
			continue
		}
		if p.Policy != "auto" || !shouldApplyNow(p.Policy) {
			continue // propose: leave it for the UI/Apply button
		}
		// The gate comes before the window on purpose: a held-back update is
		// worth knowing about at once, and a scan of the new image can run
		// while the window is still closed.
		if !updateGateAllows(a, p, digest) {
			continue
		}
		open, err := updateWindowOpen(p.Window, time.Now())
		if err != nil {
			log.Println("image poll:", p.StackID, p.ServiceName, "apply window unreadable, update not applied:", err)
			continue
		}
		if !open {
			continue // stays available; the first pass inside the window applies it
		}
		enqueueImageUpdate(a, p, digest)
	}
}

// gateNoted remembers which "the gate could not judge this" messages were
// already sent, so a scanner left off does not notify at every 15-minute pass.
// In memory: after a restart it may say it once more, which is acceptable.
var gateNoted = struct {
	sync.Mutex
	seen map[string]bool
}{seen: map[string]bool{}}

func noteOnce(key string) bool {
	gateNoted.Lock()
	defer gateNoted.Unlock()
	if gateNoted.seen[key] {
		return false
	}
	gateNoted.seen[key] = true
	return true
}

// startGateScan runs the scan the gate is waiting for. A variable so a test
// does not download a scanner.
var startGateScan = func(a *app) {
	a.vuln.start("scanning an update", a.vuln.job(false))
}

// updateGateAllows reports whether an "auto" update may go ahead as far as
// the gate is concerned, and does what the verdict calls for: starts the scan
// that is missing, or records and announces a block. Cf. updategate.go.
func updateGateAllows(a *app, p store.ImagePolicy, digest string) bool {
	if p.BlockMode != "worse" {
		if p.BlockedDigest != "" {
			_ = a.store.ClearImageBlocked(p.StackID, p.ServiceName)
		}
		return true
	}

	st, err := a.store.GetStack(p.StackID)
	if err != nil {
		log.Println("update gate:", p.StackID, "load stack:", err)
		return false
	}
	short := strings.TrimPrefix(digest, "sha256:")
	if len(short) > 12 {
		short = short[:12]
	}
	uncheckedNote := func(why string) {
		if noteOnce(p.StackID + "|" + p.ServiceName + "|" + digest + "|unchecked") {
			a.auditSystem("auto-update", "stack.image_update_ungated", st.Name, p.ServiceName+": "+why)
			a.notify(fmt.Sprintf("Wharf: %s/%s is updating without the vulnerability check — %s", st.Name, p.ServiceName, why))
		}
	}

	if a.vuln == nil {
		uncheckedNote("vulnerability scanning is not available")
		return true
	}
	sc, on := a.vuln.activeScanner()
	if !on {
		uncheckedNote("vulnerability scanning is off")
		return true
	}

	arch, _ := a.store.HostArch(st.Host)
	platform := platformFor(arch)
	var applied, latest *store.ImageScan
	if p.AppliedDigest != "" {
		if s, ok, _ := a.store.GetImageScan(sc.Name(), p.AppliedDigest, platform); ok {
			applied = &s
		}
	}
	if s, ok, _ := a.store.GetImageScan(sc.Name(), digest, platform); ok {
		latest = &s
	}

	res := decideUpdateGate(applied, latest, a.kevIDs(applied), a.kevIDs(latest))
	switch res.Verdict {
	case gateWait:
		// The next pass of the scan engine takes every target without a result,
		// and the digest to judge is already in the cache the targets read.
		// "Already running" is fine: whoever is running will, or the next tick will.
		startGateScan(a)
		return false
	case gateBlock:
		fresh, err := a.store.SetImageBlocked(p.StackID, p.ServiceName, digest, res.Reason)
		if err != nil {
			log.Println("update gate:", p.StackID, p.ServiceName, "record block:", err)
		}
		if fresh {
			a.auditSystem("auto-update", "stack.image_update_blocked", st.Name, p.ServiceName+": sha256:"+short+" — "+res.Reason)
			a.notify(fmt.Sprintf("Wharf: the update of %s/%s to sha256:%s was held back — %s", st.Name, p.ServiceName, short, res.Reason))
		}
		return false
	}

	if res.Unchecked != "" {
		uncheckedNote(res.Unchecked)
	}
	if p.BlockedDigest != "" {
		_ = a.store.ClearImageBlocked(p.StackID, p.ServiceName)
	}
	return true
}

// shouldApplyNow is the single decision point for whether an "auto"
// policy acts on a detected update immediately. v1: always yes. Kept
// separate so a future per-image apply window (e.g. "anytime" for a
// throwaway service like nginx vs. "03:00 only" for something slow to
// restart like Nextcloud or SonarQube) is a change to this one function
// plus one new column, not a rewrite of the poller or the propose/Apply
// flow. It takes the policy's name, not an image policy, because the
// certificate policies (certpoller.go) ask the same question.
func shouldApplyNow(policy string) bool {
	return policy == "auto"
}

// enqueueImageUpdate redeploys a stack whose "auto" policy saw a new digest, and
// records it in the audit log.
func enqueueImageUpdate(a *app, p store.ImagePolicy, digest string) {
	if dep, ok, err := a.store.LatestDeploymentForStack(p.StackID); err == nil && ok {
		if dep.Status == "queued" || dep.Status == "running" {
			return
		}
	}
	st, err := a.store.GetStack(p.StackID)
	if err != nil {
		log.Println("image poll: load stack", p.StackID, "failed:", err)
		return
	}
	if st.Host == "" {
		return
	}
	log.Println("image poll:", p.StackID, p.ServiceName, "new digest — enqueueing deploy")
	if _, err := a.store.EnqueueDeployment(st.ID, st.Host, "image-update", "up"); err != nil {
		log.Println("image poll: enqueue deploy for", p.StackID, "failed:", err)
		return
	}
	short := strings.TrimPrefix(digest, "sha256:")
	if len(short) > 12 {
		short = short[:12]
	}
	a.auditSystem("auto-update", "stack.image_update_auto", st.Name, p.ServiceName+": "+p.ImageRef+" → sha256:"+short)
}
