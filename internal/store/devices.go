package store

// Mobile devices: the credentials the API (cf. server/api.go) hands to a
// phone app after a sign-in. Nothing is registered ahead of time -- a row is
// simply the record of one sign-in made from the app, created by it.
//
//   - A device token is a long random secret ("wdt_…"). Only its SHA-256 is
//     stored: the clear value is returned once, at creation, and never again
//     -- the same rule as an enrollment token (cf. enrollment.go).
//   - A token is bound to a user and to a list of scopes ("hosts:read", …).
//     Its rights are never wider than the account's: the role is looked up on
//     every request, so demoting or deleting the user takes effect at once.
//   - It expires DeviceTTL after its last use (sliding), so a phone nobody
//     uses any more stops working by itself.
//   - An SSO account's token also ends SSODeviceTTL after the sign-in, used or
//     not: the identity provider is only asked at a sign-in, so that is how long
//     somebody removed from it can keep a phone working.
//   - Changing or resetting an account's password removes its devices.
//
// The one-time code that ends an in-app SSO sign-in is not stored here: it
// lives two minutes, in memory (cf. server/api_auth.go).

import (
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// DeviceTTL is how long a device token stays valid after its last use.
const DeviceTTL = 90 * 24 * time.Hour

// SSODeviceTTL is how long after its sign-in an SSO account's token ends.
const SSODeviceTTL = 30 * 24 * time.Hour

// MaxDevicesPerUser bounds the rows one account can hold, so a script that
// signs in over and over cannot grow the table without limit.
const MaxDevicesPerUser = 20

// deviceTouchEvery is how often a token's last-use time (and with it its
// sliding expiry) is written: not on every request, the API is polled.
const deviceTouchEvery = 5 * time.Minute

// Device scopes: what a token may do. The account's role applies on top, so a
// scope never gives more than the account has.
const (
	ScopeHostsRead            = "hosts:read"
	ScopeHostsWrite           = "hosts:write" // enroll, approve, name
	ScopeStacksRead           = "stacks:read"
	ScopeStacksWrite          = "stacks:write"  // create, change, delete
	ScopeStacksDeploy         = "stacks:deploy" // make them run; with write, root on the hosts
	ScopeContainersRead       = "containers:read"
	ScopeContainersLogs       = "containers:logs" // apart from read: logs can hold secrets
	ScopeContainersOperate    = "containers:operate"
	ScopeContainersWrite      = "containers:write" // remove a stopped one
	ScopeImagesRead           = "images:read"
	ScopeImagesWrite          = "images:write" // remove
	ScopeVolumesRead          = "volumes:read"
	ScopeVolumesWrite         = "volumes:write" // remove, data included
	ScopeNetworksRead         = "networks:read"
	ScopeNetworksWrite        = "networks:write" // remove
	ScopeEventsRead           = "events:read"
	ScopeBackupsRead          = "backups:read"
	ScopeBackupsWrite         = "backups:write" // destinations, jobs, run, restore
	ScopeGitRead              = "git:read"      // the shared connections, never their secrets
	ScopeGitWrite             = "git:write"
	ScopeRegistriesRead       = "registries:read"
	ScopeRegistriesWrite      = "registries:write"
	ScopeNotificationsRead    = "notifications:read"
	ScopeNotificationsWrite   = "notifications:write"
	ScopeScansRead            = "scans:read" // vulnerability scanning's settings
	ScopeScansWrite           = "scans:write"
	ScopeSecretProvidersRead  = "secret-providers:read" // never their credentials
	ScopeSecretProvidersWrite = "secret-providers:write"
)

// NeverExpires is the expiry of a token that only ends when it is revoked.
const NeverExpires = "9999-12-31 00:00:00"

// chosenScopes is GrantScopes for a choice made on a page, where ticking
// nothing means nothing, not every read.
func chosenScopes(asked []string) (string, bool) {
	if len(asked) == 0 {
		return "", false
	}
	return GrantScopes(asked)
}

// allScopes is every scope, in the order a token lists them.
var allScopes = []string{
	ScopeHostsRead, ScopeHostsWrite, ScopeStacksRead, ScopeStacksWrite, ScopeStacksDeploy,
	ScopeContainersRead, ScopeContainersLogs, ScopeContainersOperate, ScopeEventsRead, ScopeBackupsRead,
	ScopeGitRead, ScopeGitWrite, ScopeRegistriesRead, ScopeRegistriesWrite,
	ScopeContainersWrite, ScopeImagesRead, ScopeImagesWrite, ScopeVolumesRead, ScopeVolumesWrite,
	ScopeNetworksRead, ScopeNetworksWrite, ScopeBackupsWrite,
	ScopeNotificationsRead, ScopeNotificationsWrite, ScopeScansRead, ScopeScansWrite,
	ScopeSecretProvidersRead, ScopeSecretProvidersWrite,
}

// AdminScope reports a scope that opens nothing to an operator's account.
func AdminScope(scope string) bool {
	switch scope {
	case ScopeBackupsRead, ScopeGitWrite, ScopeRegistriesRead, ScopeRegistriesWrite,
		ScopeImagesWrite, ScopeVolumesWrite, ScopeNetworksWrite, ScopeBackupsWrite,
		ScopeNotificationsRead, ScopeNotificationsWrite, ScopeScansRead, ScopeScansWrite,
		ScopeSecretProvidersRead, ScopeSecretProvidersWrite:
		return true
	}
	return false
}

// Configures reports a scope that changes what the controller holds or runs,
// beyond restarting and stopping a container.
func Configures(scope string) bool {
	return strings.HasSuffix(scope, ":write") || strings.HasSuffix(scope, ":deploy")
}

// Configures reports a token holding any such scope.
func (d Device) Configures() bool { return slices.ContainsFunc(d.Scopes(), Configures) }

// AllScopes returns every scope this version knows.
func AllScopes() []string { return slices.Clone(allScopes) }

// GrantScopes turns what was asked at a sign-in into what the token holds:
// the scopes this version knows, once each. Unknown ones are left out, so a
// newer app can still sign in to an older controller. Asking for nothing gives
// every read. ok is false when something was asked and none of it is known.
func GrantScopes(asked []string) (scope string, ok bool) {
	if len(asked) == 0 {
		asked = []string{
			ScopeHostsRead, ScopeStacksRead, ScopeContainersRead, ScopeContainersLogs,
			ScopeEventsRead, ScopeBackupsRead, ScopeGitRead, ScopeRegistriesRead,
			ScopeImagesRead, ScopeVolumesRead, ScopeNetworksRead,
			ScopeNotificationsRead, ScopeScansRead, ScopeSecretProvidersRead,
		}
	}
	var granted []string
	for _, s := range allScopes {
		if slices.Contains(asked, s) {
			granted = append(granted, s)
		}
	}
	return strings.Join(granted, " "), len(granted) > 0
}

var (
	// ErrInvalidDeviceToken is returned for an unknown or expired token --
	// not told apart, so a caller cannot probe which tokens exist.
	ErrInvalidDeviceToken = errors.New("invalid or expired device token")
	// ErrTooManyDevices is returned when an account is at MaxDevicesPerUser.
	ErrTooManyDevices = errors.New("too many devices for this account")
	// ErrNoScope is returned when a token is asked for with no known scope.
	ErrNoScope = errors.New("choose at least one scope")
)

// The kinds of rows in the devices table. A phone is signed in by the app and
// slides its expiry with use; a personal access token is made on the web page
// and ends on the date chosen there.
const (
	KindPhone = ""
	KindPAT   = "pat"
	// KindClient is never stored: it marks the stand-in the API builds for an
	// API client's token.
	KindClient = "client"
)

// patPrefix tells a personal access token from a phone's ("wdt_").
const patPrefix = "wpat_"

// MaxTokensPerUser bounds the personal access tokens one account can hold.
const MaxTokensPerUser = 20

// Device is one signed-in phone or personal access token. TokenHash is never
// part of it.
type Device struct {
	Kind       string
	ID         string
	Username   string
	Name       string
	Scope      string
	CreatedAt  string
	LastUsedAt string
	ExpiresAt  string
}

// Scopes lists the token's scopes (Scope holds them space-separated).
func (d Device) Scopes() []string { return strings.Fields(d.Scope) }

// Has reports whether the token holds scope.
func (d Device) Has(scope string) bool { return slices.Contains(d.Scopes(), scope) }

// CleanDeviceName trims a device name and bounds it, so a hostile app cannot
// store a megabyte (or control characters) in the audit trail and the pages.
func CleanDeviceName(name string) string {
	name = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if r := []rune(name); len(r) > 64 {
		name = string(r[:64])
	}
	if name == "" {
		name = "Mobile device"
	}
	return name
}

func newSecret(prefix string) (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return prefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// CreateDevice registers a device for username and returns it with the clear
// token, which is shown to the caller once.
func (s *Store) CreateDevice(username, name, scope string) (Device, string, error) {
	granted, ok := GrantScopes(strings.Fields(scope))
	if !ok {
		return Device{}, "", fmt.Errorf("invalid scope %q", scope)
	}
	scope = granted
	name = CleanDeviceName(name)
	// Expired rows first, so a long-forgotten phone does not count against
	// the cap.
	if _, err := s.db.Exec(`DELETE FROM devices WHERE expires_at < datetime('now')`); err != nil {
		return Device{}, "", fmt.Errorf("sweep expired devices: %w", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE username = ? AND kind = ''`, username).Scan(&n); err != nil {
		return Device{}, "", fmt.Errorf("count devices: %w", err)
	}
	if n >= MaxDevicesPerUser {
		return Device{}, "", ErrTooManyDevices
	}
	token, err := newSecret("wdt_")
	if err != nil {
		return Device{}, "", err
	}
	sso, err := s.isSSOAccount(username)
	if err != nil {
		return Device{}, "", err
	}
	ttl := DeviceTTL
	if sso {
		ttl = SSODeviceTTL
	}
	id := randSuffix() + randSuffix()
	_, err = s.db.Exec(
		`INSERT INTO devices (id, username, name, scope, token_hash, last_used_at, expires_at)
		 VALUES (?, ?, ?, ?, ?, datetime('now'), datetime('now', ?))`,
		id, username, name, scope, hashToken(token), seconds(ttl),
	)
	if err != nil {
		return Device{}, "", fmt.Errorf("create device: %w", err)
	}
	d, err := s.GetDevice(id)
	if err != nil {
		return Device{}, "", err
	}
	return d, token, nil
}

const deviceColumns = `kind, id, username, name, scope, created_at, COALESCE(last_used_at, ''), expires_at`

func scanDevice(row interface{ Scan(...any) error }) (Device, error) {
	var d Device
	err := row.Scan(&d.Kind, &d.ID, &d.Username, &d.Name, &d.Scope, &d.CreatedAt, &d.LastUsedAt, &d.ExpiresAt)
	return d, err
}

// GetDevice returns one device by id, ErrNotFound if there is none.
func (s *Store) GetDevice(id string) (Device, error) {
	d, err := scanDevice(s.db.QueryRow(`SELECT `+deviceColumns+` FROM devices WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	if err != nil {
		return Device{}, fmt.Errorf("get device: %w", err)
	}
	return d, nil
}

// CreateAccessToken makes a personal access token for username, valid for ttl
// (0: until revoked). The clear token is shown to the caller once. An SSO
// account's ends after SSODeviceTTL at the latest, as its phones do: that is how
// long Wharf can go without hearing from the identity provider.
func (s *Store) CreateAccessToken(username, name string, scopes []string, ttl time.Duration) (Device, string, error) {
	scope, ok := chosenScopes(scopes)
	if !ok {
		return Device{}, "", ErrNoScope
	}
	name = CleanDeviceName(name)
	if _, err := s.db.Exec(`DELETE FROM devices WHERE expires_at < datetime('now')`); err != nil {
		return Device{}, "", fmt.Errorf("sweep expired devices: %w", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM devices WHERE username = ? AND kind = ?`, username, KindPAT).Scan(&n); err != nil {
		return Device{}, "", fmt.Errorf("count tokens: %w", err)
	}
	if n >= MaxTokensPerUser {
		return Device{}, "", ErrTooManyDevices
	}
	sso, err := s.isSSOAccount(username)
	if err != nil {
		return Device{}, "", err
	}
	if sso && (ttl == 0 || ttl > SSODeviceTTL) {
		ttl = SSODeviceTTL
	}
	token, err := newSecret(patPrefix)
	if err != nil {
		return Device{}, "", err
	}
	id := randSuffix() + randSuffix()
	_, err = s.db.Exec(
		`INSERT INTO devices (kind, id, username, name, scope, token_hash, expires_at)
		 VALUES (?, ?, ?, ?, ?, ?, CASE WHEN ? THEN ? ELSE datetime('now', ?) END)`,
		KindPAT, id, username, name, scope, hashToken(token), ttl == 0, NeverExpires, seconds(ttl),
	)
	if err != nil {
		return Device{}, "", fmt.Errorf("create token: %w", err)
	}
	d, err := s.GetDevice(id)
	if err != nil {
		return Device{}, "", err
	}
	return d, token, nil
}

// AuthenticateDevice looks a token up and, when it is valid, records its use
// (and slides a phone's expiry). The caller still has to check that the account
// exists and what its role is.
func (s *Store) AuthenticateDevice(token string) (Device, error) {
	if !strings.HasPrefix(token, "wdt_") && !strings.HasPrefix(token, patPrefix) {
		return Device{}, ErrInvalidDeviceToken
	}
	d, err := scanDevice(s.db.QueryRow(
		`SELECT `+deviceColumns+` FROM devices WHERE token_hash = ? AND expires_at > datetime('now')`, hashToken(token),
	))
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrInvalidDeviceToken
	}
	if err != nil {
		return Device{}, fmt.Errorf("authenticate device: %w", err)
	}
	if d.Kind == KindPAT {
		// Its expiry was chosen when it was made: a use never moves it.
		_, _ = s.db.Exec(
			`UPDATE devices SET last_used_at = datetime('now')
			 WHERE id = ? AND (last_used_at IS NULL OR last_used_at < datetime('now', ?))`,
			d.ID, seconds(-deviceTouchEvery),
		)
		return d, nil
	}
	sso, err := s.isSSOAccount(d.Username)
	if err != nil {
		return Device{}, err
	}
	// An SSO account's expiry counts from the sign-in, so a use never moves it.
	ttl := DeviceTTL
	if sso {
		ttl = SSODeviceTTL
	}
	// Best effort: a failed touch must not fail the request it rides on.
	_, _ = s.db.Exec(
		`UPDATE devices SET last_used_at = datetime('now'),
		        expires_at = datetime(CASE WHEN ? THEN created_at ELSE 'now' END, ?)
		 WHERE id = ? AND (last_used_at IS NULL OR last_used_at < datetime('now', ?))`,
		sso, seconds(ttl), d.ID, seconds(-deviceTouchEvery),
	)
	return d, nil
}

// isSSOAccount reports whether username signs in through an identity provider.
func (s *Store) isSSOAccount(username string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE username = ? AND COALESCE(oidc_issuer, '') <> ''`, username).Scan(&n)
	if err != nil {
		return false, fmt.Errorf("account of %q: %w", username, err)
	}
	return n > 0, nil
}

// ListDevices returns username's phones, newest first. An empty username
// lists everyone's (the admin view).
func (s *Store) ListDevices(username string) ([]Device, error) {
	return s.listDevices(KindPhone, username)
}

// ListAccessTokens is ListDevices for personal access tokens.
func (s *Store) ListAccessTokens(username string) ([]Device, error) {
	return s.listDevices(KindPAT, username)
}

func (s *Store) listDevices(kind, username string) ([]Device, error) {
	q := `SELECT ` + deviceColumns + ` FROM devices WHERE expires_at > datetime('now') AND kind = ?`
	args := []any{kind}
	if username != "" {
		q += ` AND username = ?`
		args = append(args, username)
	}
	q += ` ORDER BY created_at DESC, id`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("list devices: %w", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeDevices deletes every phone of username and says how many there were.
// Their access tokens stay: scripts are not phones.
func (s *Store) RevokeDevices(username string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM devices WHERE username = ? AND kind = ''`, username)
	if err != nil {
		return 0, fmt.Errorf("revoke the devices of %q: %w", username, err)
	}
	return res.RowsAffected()
}

// RevokeDevice deletes a device. A non-empty username restricts it to that
// account's own devices (an operator revoking their phone); an empty one is
// the admin path. ErrNotFound when nothing matched -- which is also what an
// operator gets for somebody else's id.
func (s *Store) RevokeDevice(id, username string) error {
	q := `DELETE FROM devices WHERE id = ?`
	args := []any{id}
	if username != "" {
		q += ` AND username = ?`
		args = append(args, username)
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return fmt.Errorf("revoke device: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}
