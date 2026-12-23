package main

// The four minor findings of the API's security review.

import (
	"testing"
)

func TestAPIReadOnlyAdminCannotRevokeAnothersDevice(t *testing.T) {
	f := newAPIFixture(t)
	alice := f.login(t, "alice", "read")
	reader := f.login(t, "root", "read")
	spare := f.login(t, "root", "read")

	if st, code := errCode(t, f, "DELETE", "/api/v1/devices/"+alice.Device.ID, reader.Token, nil); st != 403 || code != "read_only_device" {
		t.Errorf("a read-only admin revoking another's device = %d %s", st, code)
	}
	if st, _ := errCode(t, f, "GET", "/api/v1/me", alice.Token, nil); st != 200 {
		t.Errorf("the other account's phone was signed out: %d", st)
	}
	// Dropping one's own only takes access away from oneself.
	if resp := f.do(t, "DELETE", "/api/v1/devices/"+spare.Device.ID, reader.Token, nil, nil); resp.StatusCode != 204 {
		t.Errorf("revoking one's own device = %d", resp.StatusCode)
	}
	writer := f.login(t, "root", "write")
	if resp := f.do(t, "DELETE", "/api/v1/devices/"+alice.Device.ID, writer.Token, nil, nil); resp.StatusCode != 204 {
		t.Errorf("an admin who can act, revoking = %d", resp.StatusCode)
	}
}
