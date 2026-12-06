// The update gate: whether an "auto" image policy may apply the image that
// would come next. Cf. ARCHITECTURE.md, "Mises à jour plus sûres".
//
// The criterion is *relative*: an update is held back when the new image is
// worse than the one running, not when it has vulnerabilities (nearly every
// image has some, and an absolute barrier would be switched off within a week).
package main

import (
	"fmt"
	"sort"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

type gateVerdict int

const (
	// gateAllow: nothing to hold the update back for, or nothing to judge it by.
	gateAllow gateVerdict = iota
	// gateWait: the new image has not been scanned yet; try again at the next pass.
	gateWait
	// gateBlock: the new image is worse than the running one.
	gateBlock
)

type gateResult struct {
	Verdict gateVerdict
	// Reason is shown on the stack page for a block, and in the audit log.
	Reason string
	// Unchecked is set on an allow that was not a clean pass: why the new
	// image could not be compared. It is reported once, never silently.
	Unchecked string
}

// decideUpdateGate compares the scan of the running image with that of the
// next one. A nil scan means none exists. appliedKEV and latestKEV are the
// known-exploited CVE ids of each image, nil when KEV data is off: the rule
// that uses them is then simply not applied.
func decideUpdateGate(applied, latest *store.ImageScan, appliedKEV, latestKEV map[string]bool) gateResult {
	if latest == nil {
		return gateResult{Verdict: gateWait}
	}
	if latest.Status != "ok" {
		return gateResult{Verdict: gateAllow, Unchecked: "the scan of the new image failed: " + latest.Error}
	}
	if applied == nil || applied.Status != "ok" {
		return gateResult{Verdict: gateAllow, Unchecked: "the running image has no scan to compare with"}
	}

	var reasons []string

	// fixable critical: one more is worse, whatever happened to the others;
	// fixable critical+high together: the total must not grow
	fcA, fcL := applied.FixableCritical, latest.FixableCritical
	chA, chL := fcA+applied.FixableHigh, fcL+latest.FixableHigh
	if fcL > fcA || chL > chA {
		reasons = append(reasons, fmt.Sprintf("fixable critical %d → %d, fixable critical+high %d → %d", fcA, fcL, chA, chL))
	}

	if appliedKEV != nil && latestKEV != nil {
		var fresh []string
		for id := range latestKEV {
			if !appliedKEV[id] {
				fresh = append(fresh, id)
			}
		}
		if len(fresh) > 0 {
			sort.Strings(fresh)
			shown := fresh
			if len(shown) > 3 {
				shown = shown[:3]
			}
			s := "known exploited (KEV): " + strings.Join(shown, ", ")
			if len(fresh) > len(shown) {
				s += fmt.Sprintf(" and %d more", len(fresh)-len(shown))
			}
			reasons = append(reasons, s)
		}
	}

	if len(reasons) == 0 {
		return gateResult{Verdict: gateAllow}
	}
	return gateResult{Verdict: gateBlock, Reason: strings.Join(reasons, "; ")}
}
