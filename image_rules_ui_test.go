package main

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func postPolicy(f *vulnFixture, service string, form url.Values) (code int, body string) {
	w := postPath(f.a.setImagePolicyHandler, "/stacks/shop/images/"+service+"/policy", form,
		map[string]string{"id": "shop", "service": service})
	return w.Code, w.Body.String()
}

func panelBody(f *vulnFixture) string {
	return get(f.a.stackViewHandler, "/stacks/shop", map[string]string{"id": "shop"}).Body.String()
}

// aWindowClosedNow is a window that is certainly not open at this moment.
func aWindowClosedNow() string {
	now := time.Now().UTC()
	return now.Add(2*time.Hour).Format("15:04") + "-" + now.Add(3*time.Hour).Format("15:04") + " UTC"
}

func TestAnAutoUpdateWaitingForItsWindowSaysSo(t *testing.T) {
	f := imagesPanelFixture(t)
	st := f.a.store
	st.SetImagePolicy("shop", "web", "auto")
	st.SetImageWindow("shop", "web", aWindowClosedNow())

	web := imageRow(t, panelBody(f), "web")
	if !strings.Contains(web, "Waiting for window") || strings.Contains(web, "Update available") {
		t.Errorf("an auto update outside its window is waiting, not simply available:\n%s", web)
	}
	if !strings.Contains(web, ">Apply</button>") {
		t.Errorf("a person can still apply it, the window is for the automatic path:\n%s", web)
	}

	st.SetImageWindow("shop", "web", "")
	if web := imageRow(t, panelBody(f), "web"); strings.Contains(web, "Waiting for window") || !strings.Contains(web, "Update available") {
		t.Errorf("no window: just available:\n%s", web)
	}

	// a "propose" policy never applies on its own, so it never waits for a window
	st.SetImagePolicy("shop", "web", "propose")
	st.SetImageWindow("shop", "web", aWindowClosedNow())
	if web := imageRow(t, panelBody(f), "web"); strings.Contains(web, "Waiting for window") {
		t.Errorf("propose does not wait for a window:\n%s", web)
	}
}

func TestAHeldBackUpdateShowsWhyAndCanBeAppliedAnyway(t *testing.T) {
	f := imagesPanelFixture(t)
	st := f.a.store
	st.SetImagePolicy("shop", "web", "auto")
	st.SetImageBlockMode("shop", "web", "worse")
	st.SetImageBlocked("shop", "web", digestOf("b"), "fixable critical 0 → 2, fixable critical+high 1 → 3")

	web := imageRow(t, panelBody(f), "web")
	for _, want := range []string{"Held back", "fixable critical 0 → 2", "Apply anyway"} {
		if !strings.Contains(web, want) {
			t.Errorf("the row should show %q:\n%s", want, web)
		}
	}
	if strings.Contains(web, "Update available") {
		t.Errorf("held back is not just available:\n%s", web)
	}

	// a block for an older digest does not describe the update that is there now
	st.SetImageBlocked("shop", "web", digestOf("z"), "something older")
	if web := imageRow(t, panelBody(f), "web"); strings.Contains(web, "Held back") {
		t.Errorf("a stale block is not shown:\n%s", web)
	}
}

func TestApplyingAnywayIsInTheAuditLogWithWhatTheGateFound(t *testing.T) {
	f := imagesPanelFixture(t)
	st := f.a.store
	st.SetImageBlocked("shop", "web", digestOf("b"), "fixable critical 0 → 2")

	w := postPath(f.a.applyImageUpdateHandler, "/stacks/shop/images/web/apply", url.Values{}, map[string]string{"id": "shop", "service": "web"})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	entries, _ := st.ListAudit(10)
	found := false
	for _, e := range entries {
		if e.Action == "stack.image_update_apply" {
			found = true
			if !strings.Contains(e.Detail, "applied anyway") || !strings.Contains(e.Detail, "fixable critical 0 → 2") {
				t.Errorf("the audit line says what was overridden: %q", e.Detail)
			}
		}
	}
	if !found {
		t.Errorf("no audit line: %+v", entries)
	}
}

func TestTheUIChangesWindowAndGateAndRefusesWhatTheComposeOwns(t *testing.T) {
	f := imagesPanelFixture(t)
	st := f.a.store

	if code, _ := postPolicy(f, "web", url.Values{"window": {"sat,sun 02:00-05:00"}, "block": {"worse"}}); code != http.StatusSeeOther {
		t.Fatalf("a valid window and gate are accepted: %d", code)
	}
	p, _ := f.a.imagePolicyOf("shop", "web")
	if p.Window != "sat,sun 02:00-05:00" || p.BlockMode != "worse" {
		t.Errorf("stored: %+v", p)
	}

	if code, body := postPolicy(f, "web", url.Values{"window": {"banana"}}); code != http.StatusBadRequest || !strings.Contains(body, "invalid window") {
		t.Errorf("an unreadable window is refused with the reason: %d %s", code, body)
	}
	if code, _ := postPolicy(f, "web", url.Values{"block": {"sometimes"}}); code != http.StatusBadRequest {
		t.Errorf("an unknown gate mode is refused: %d", code)
	}
	if code, _ := postPolicy(f, "nope", url.Values{"window": {"02:00-05:00"}}); code != http.StatusNotFound {
		t.Errorf("an unknown service: %d", code)
	}

	// the compose file takes the policy and the window
	st.ApplyImageLabels("shop", "web", store.ImageLabels{Policy: "auto", Window: "02:00-05:00"})
	if code, body := postPolicy(f, "web", url.Values{"policy": {"pinned"}}); code != http.StatusConflict || !strings.Contains(body, "wharf.update.policy") {
		t.Errorf("a label-managed policy cannot be changed in the UI: %d %s", code, body)
	}
	if code, _ := postPolicy(f, "web", url.Values{"window": {"06:00-07:00"}}); code != http.StatusConflict {
		t.Errorf("nor its window: %d", code)
	}
	if p, _ := f.a.imagePolicyOf("shop", "web"); p.Policy != "auto" || p.Window != "02:00-05:00" {
		t.Errorf("nothing changed: %+v", p)
	}
	// the gate is not declared, so it stays the UI's; and sending the value it already has is not a change
	if code, _ := postPolicy(f, "web", url.Values{"window": {"02:00-05:00"}, "block": {"never"}}); code != http.StatusSeeOther {
		t.Errorf("the unchanged window plus a free setting: %d", code)
	}

	body := imageRow(t, panelBody(f), "web")
	if !strings.Contains(body, "set by the compose file") || !strings.Contains(body, "wharf.update.window") {
		t.Errorf("the row shows what is locked:\n%s", body)
	}
}

func TestSwitchingTheGateOffForgetsAHeldBackUpdate(t *testing.T) {
	f := imagesPanelFixture(t)
	st := f.a.store
	st.SetImageBlockMode("shop", "web", "worse")
	st.SetImageBlocked("shop", "web", digestOf("b"), "worse")

	if code, _ := postPolicy(f, "web", url.Values{"block": {"never"}}); code != http.StatusSeeOther {
		t.Fatalf("status %d", code)
	}
	if p, _ := f.a.imagePolicyOf("shop", "web"); p.BlockedDigest != "" {
		t.Errorf("no gate, nothing held back: %+v", p)
	}
}

func TestARefusedPolicyChangeChangesNothing(t *testing.T) {
	f := imagesPanelFixture(t)

	code, _ := postPolicy(f, "web", url.Values{"policy": {"propose"}, "window": {"banana"}})
	if code != http.StatusBadRequest {
		t.Fatalf("an unreadable window is refused: %d", code)
	}
	if p, _ := f.a.imagePolicyOf("shop", "web"); p.Policy == "propose" {
		t.Errorf("the policy was saved by a refused form: %+v", p)
	}
}
