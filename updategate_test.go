package main

import (
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func scanOf(fc, fh int) *store.ImageScan {
	return &store.ImageScan{Status: "ok", FixableCritical: fc, FixableHigh: fh}
}

func TestUpdateGate(t *testing.T) {
	kev := func(ids ...string) map[string]bool {
		m := map[string]bool{}
		for _, id := range ids {
			m[id] = true
		}
		return m
	}
	cases := []struct {
		name            string
		applied, latest *store.ImageScan
		aKEV, lKEV      map[string]bool
		want            gateVerdict
		contains        string
	}{
		{"not scanned yet: wait", scanOf(0, 0), nil, nil, nil, gateWait, ""},
		{"same counts pass", scanOf(1, 3), scanOf(1, 3), nil, nil, gateAllow, ""},
		{"better passes", scanOf(2, 5), scanOf(0, 1), nil, nil, gateAllow, ""},
		{"one more critical is worse", scanOf(0, 4), scanOf(1, 3), nil, nil, gateBlock, "fixable critical 0 → 1"},
		{"critical swapped for high is still worse", scanOf(1, 0), scanOf(2, 0), nil, nil, gateBlock, "1 → 2"},
		{"more high alone is worse through the total", scanOf(0, 2), scanOf(0, 3), nil, nil, gateBlock, "critical+high 2 → 3"},
		{"a high traded for a critical is blocked", scanOf(0, 3), scanOf(1, 2), nil, nil, gateBlock, "fixable critical 0 → 1"},
		{"a critical traded for highs, total up, is blocked", scanOf(1, 0), scanOf(0, 3), nil, nil, gateBlock, "critical+high 1 → 3"},
		{"a critical traded for one high, total equal, passes", scanOf(1, 0), scanOf(0, 1), nil, nil, gateAllow, ""},
		{"a new KEV blocks even with equal counts", scanOf(0, 0), scanOf(0, 0), kev(), kev("CVE-2024-0001"), gateBlock, "CVE-2024-0001"},
		{"a KEV already in the running image does not", scanOf(0, 0), scanOf(0, 0), kev("CVE-2024-0001"), kev("CVE-2024-0001"), gateAllow, ""},
		{"KEV data off: that rule is not applied", scanOf(0, 0), scanOf(0, 0), nil, nil, gateAllow, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := decideUpdateGate(c.applied, c.latest, c.aKEV, c.lKEV)
			if got.Verdict != c.want {
				t.Fatalf("verdict = %v, want %v (%+v)", got.Verdict, c.want, got)
			}
			if c.contains != "" && !strings.Contains(got.Reason, c.contains) {
				t.Errorf("reason %q should mention %q", got.Reason, c.contains)
			}
		})
	}
}

func TestUpdateGateFailsOpenAndSaysSo(t *testing.T) {
	failed := &store.ImageScan{Status: "error", Error: "registry unreachable"}
	r := decideUpdateGate(scanOf(0, 0), failed, nil, nil)
	if r.Verdict != gateAllow || !strings.Contains(r.Unchecked, "registry unreachable") {
		t.Errorf("a failed scan of the new image lets it through, with the reason: %+v", r)
	}

	r = decideUpdateGate(nil, scanOf(5, 5), nil, nil)
	if r.Verdict != gateAllow || r.Unchecked == "" {
		t.Errorf("nothing to compare with lets it through, and says so: %+v", r)
	}

	r = decideUpdateGate(&store.ImageScan{Status: "error"}, scanOf(5, 5), nil, nil)
	if r.Verdict != gateAllow || r.Unchecked == "" {
		t.Errorf("a failed scan of the running image counts as no scan: %+v", r)
	}
}

func TestUpdateGateListsAFewKEVsAndCountsTheRest(t *testing.T) {
	latest := map[string]bool{"CVE-5": true, "CVE-1": true, "CVE-3": true, "CVE-2": true, "CVE-4": true}
	r := decideUpdateGate(scanOf(0, 0), scanOf(0, 0), map[string]bool{}, latest)
	if r.Verdict != gateBlock || !strings.Contains(r.Reason, "CVE-1, CVE-2, CVE-3 and 2 more") {
		t.Errorf("reason = %q", r.Reason)
	}
}
