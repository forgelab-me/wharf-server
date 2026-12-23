package main

import (
	"net/url"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

func (f *webFixture) host(t *testing.T, name, fingerprint string) store.Host {
	t.Helper()
	h, _, err := f.a.store.UpsertHostByFingerprint(name, fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (f *webFixture) storedHost(t *testing.T, id string) store.Host {
	t.Helper()
	h, err := f.a.store.GetHost(id)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestApproveAndRejectAnAgent(t *testing.T) {
	f := newWebFixture(t)
	f.host(t, "nas", "fp-nas")
	f.host(t, "intruder", "fp-intruder")

	if page := f.get(f.alice, "/hosts").Body.String(); !strings.Contains(page, "nas") || !strings.Contains(page, "intruder") {
		t.Error("both pending agents must be listed")
	}

	f.done(t, f.post(f.alice, "/hosts/nas/approve", nil))
	if h := f.storedHost(t, "nas"); h.Status != "connected" || h.ApprovedBy != "alice" {
		t.Errorf("approved host = %+v", h)
	}
	if got := f.audited(t); got != "alice host.approve nas" {
		t.Errorf("audit = %q", got)
	}

	f.done(t, f.post(f.alice, "/hosts/intruder/reject", nil))
	if _, err := f.a.store.GetHost("intruder"); err == nil {
		t.Error("the rejected agent is still stored")
	}
	// An approved host holds stacks and containers: rejecting is not removing.
	f.refused(t, f.post(f.alice, "/hosts/nas/reject", nil), "could not reject")
	f.storedHost(t, "nas")

	if rec := f.post(f.alice, "/hosts/ghost/approve", nil); rec.Code != 500 {
		t.Errorf("approving a host nobody knows = %d", rec.Code)
	}
}

func TestNameAndAddressAHost(t *testing.T) {
	f := newWebFixture(t)
	f.host(t, "nas", "fp-nas")

	f.done(t, f.post(f.alice, "/hosts/nas/name", url.Values{"name": {" The NAS "}}))
	f.done(t, f.post(f.alice, "/hosts/nas/address", url.Values{"address": {" 192.0.2.10 "}}))
	if h := f.storedHost(t, "nas"); h.Name != "The NAS" || h.Address != "192.0.2.10" || h.ID != "nas" {
		t.Errorf("host = %+v", h)
	}
	if got := f.audited(t); got != "alice host.set_address nas 192.0.2.10" {
		t.Errorf("audit = %q", got)
	}
	f.refused(t, f.post(f.alice, "/hosts/nas/name", url.Values{"name": {" "}}), "can't be empty")

	if rec := f.get(f.alice, "/hosts/nas"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "The NAS") {
		t.Errorf("host page = %d", rec.Code)
	}
	if rec := f.get(f.alice, "/hosts/ghost"); rec.Code != 404 {
		t.Errorf("unknown host page = %d", rec.Code)
	}
}

func TestOnlyAnAdminMintsAnEnrollmentToken(t *testing.T) {
	f := newWebFixture(t)

	if rec := f.post(f.alice, "/hosts/enrollment-token", nil); rec.Code != 403 {
		t.Errorf("an operator = %d", rec.Code)
	}
	rec := f.post(f.root, "/hosts/enrollment-token", nil)
	if rec.Code != 200 {
		t.Fatalf("an admin = %d", rec.Code)
	}
	if got := f.audited(t); got != "root host.enrollment_token" {
		t.Errorf("audit = %q", got)
	}
}
