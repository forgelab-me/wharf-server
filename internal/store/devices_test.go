package store

import (
	"errors"
	"strings"
	"testing"
)

func TestDeviceTokenLifecycle(t *testing.T) {
	s := openEnrollTest(t)
	d, tok, err := s.CreateDevice("alice", "  Alice's iPhone\n", ScopeRead)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "wdt_") {
		t.Fatalf("token %q has no wdt_ prefix", tok)
	}
	if d.Name != "Alice's iPhone" || d.Scope != ScopeRead || d.Username != "alice" {
		t.Fatalf("unexpected device %+v", d)
	}

	// Only the hash is stored.
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE token_hash = ?`, tok).Scan(&n); err != nil || n != 0 {
		t.Fatalf("clear token found in the table (n=%d, err=%v)", n, err)
	}

	got, err := s.AuthenticateDevice(tok)
	if err != nil || got.ID != d.ID {
		t.Fatalf("AuthenticateDevice = %+v, %v", got, err)
	}
	for _, bad := range []string{"", "wdt_nope", "nopefix", tok + "x"} {
		if _, err := s.AuthenticateDevice(bad); !errors.Is(err, ErrInvalidDeviceToken) {
			t.Errorf("AuthenticateDevice(%q) = %v, want ErrInvalidDeviceToken", bad, err)
		}
	}

	if err := s.RevokeDevice(d.ID, "bob"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("revoking another account's device = %v, want ErrNotFound", err)
	}
	if err := s.RevokeDevice(d.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateDevice(tok); !errors.Is(err, ErrInvalidDeviceToken) {
		t.Fatalf("a revoked token still works: %v", err)
	}
}

func TestDeviceExpiresAndSlides(t *testing.T) {
	s := openEnrollTest(t)
	d, tok, _ := s.CreateDevice("alice", "phone", ScopeWrite)

	// Expired: refused, and swept at the next creation.
	if _, err := s.db.Exec(`UPDATE devices SET expires_at = datetime('now', '-1 minute') WHERE id = ?`, d.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateDevice(tok); !errors.Is(err, ErrInvalidDeviceToken) {
		t.Fatalf("expired token = %v, want ErrInvalidDeviceToken", err)
	}

	// Sliding: a use well after the last one pushes the expiry out again.
	d2, tok2, _ := s.CreateDevice("alice", "phone 2", ScopeRead)
	if _, err := s.db.Exec(
		`UPDATE devices SET last_used_at = datetime('now', '-1 hour'), expires_at = datetime('now', '+1 day') WHERE id = ?`, d2.ID,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AuthenticateDevice(tok2); err != nil {
		t.Fatal(err)
	}
	var days float64
	if err := s.db.QueryRow(`SELECT julianday(expires_at) - julianday('now') FROM devices WHERE id = ?`, d2.ID).Scan(&days); err != nil {
		t.Fatal(err)
	}
	if days < 80 {
		t.Fatalf("expiry only %.1f days away after a use, want about 90", days)
	}
}

func TestSSODeviceEndsAfterItsSignIn(t *testing.T) {
	s := openEnrollTest(t)
	if err := s.CreateOIDCUser("sam", "https://idp.example", "sub-sam", "operator"); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser("lou", "a-long-enough-password", "operator"); err != nil {
		t.Fatal(err)
	}
	daysLeft := func(id string) (days float64) {
		t.Helper()
		if err := s.db.QueryRow(`SELECT julianday(expires_at) - julianday('now') FROM devices WHERE id = ?`, id).Scan(&days); err != nil {
			t.Fatal(err)
		}
		return days
	}
	// Moves every date of a device back, as if that much time had gone by.
	elapse := func(id, by string) {
		t.Helper()
		if _, err := s.db.Exec(`UPDATE devices SET created_at = datetime(created_at, ?1),
			last_used_at = datetime(last_used_at, ?1), expires_at = datetime(expires_at, ?1) WHERE id = ?2`, by, id); err != nil {
			t.Fatal(err)
		}
	}

	sso, ssoToken, _ := s.CreateDevice("sam", "phone", ScopeWrite)
	local, localToken, _ := s.CreateDevice("lou", "phone", ScopeWrite)
	if d := daysLeft(sso.ID); d < 29 || d > 30.1 {
		t.Fatalf("SSO device starts with %.1f days, want 30", d)
	}

	// Used on day 29: the SSO token is not pushed further, the local one is.
	elapse(sso.ID, "-29 days")
	elapse(local.ID, "-29 days")
	for _, tok := range []string{ssoToken, localToken} {
		if _, err := s.AuthenticateDevice(tok); err != nil {
			t.Fatal(err)
		}
	}
	if d := daysLeft(sso.ID); d > 1.1 {
		t.Errorf("SSO device has %.1f days left after a use on day 29, want 1", d)
	}
	if d := daysLeft(local.ID); d < 80 {
		t.Errorf("local device has %.1f days left after a use, want about 90", d)
	}

	elapse(sso.ID, "-2 days")
	if _, err := s.AuthenticateDevice(ssoToken); !errors.Is(err, ErrInvalidDeviceToken) {
		t.Errorf("SSO token on day 31 = %v, want ErrInvalidDeviceToken", err)
	}
}

func TestDeviceCapAndUserDeletion(t *testing.T) {
	s := openEnrollTest(t)
	if err := s.CreateUser("alice", "a-long-enough-password", "operator"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxDevicesPerUser; i++ {
		if _, _, err := s.CreateDevice("alice", "p", ScopeRead); err != nil {
			t.Fatalf("device %d: %v", i, err)
		}
	}
	if _, _, err := s.CreateDevice("alice", "one too many", ScopeRead); !errors.Is(err, ErrTooManyDevices) {
		t.Fatalf("over the cap = %v, want ErrTooManyDevices", err)
	}
	// The cap is per account.
	if _, _, err := s.CreateDevice("bob", "p", ScopeRead); err != nil {
		t.Fatal(err)
	}

	if err := s.DeleteUser("alice"); err != nil && !errors.Is(err, ErrLastAdmin) {
		t.Fatal(err)
	}
	if list, _ := s.ListDevices("alice"); len(list) != 0 {
		t.Fatalf("%d devices survived the deletion of their account", len(list))
	}
}

func TestInvalidScopeAndName(t *testing.T) {
	s := openEnrollTest(t)
	if _, _, err := s.CreateDevice("alice", "p", "admin"); err == nil {
		t.Fatal("scope admin accepted")
	}
	if got := CleanDeviceName("\x00\x07  "); got != "Mobile device" {
		t.Errorf("empty name = %q", got)
	}
	if got := CleanDeviceName(strings.Repeat("é", 200)); len([]rune(got)) != 64 {
		t.Errorf("long name kept %d runes", len([]rune(got)))
	}
}
