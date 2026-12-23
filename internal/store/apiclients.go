package store

// API clients are what a script or another tool signs in as. A client belongs
// to the controller, not to a person: every admin sees it, and it outlives the
// account that created it. It holds a secret, shown once, that buys short-lived
// tokens (OAuth 2.0 client credentials). Only hashes are stored.

import (
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const (
	clientSecretPrefix = "wcs_"
	// ClientTokenPrefix tells a client's token from a device's.
	ClientTokenPrefix = "wct_"
	// ClientTokenTTL is how long one of its tokens is good for.
	ClientTokenTTL = time.Hour
)

var (
	// ErrInvalidClient does not say whether the id or the secret was wrong.
	ErrInvalidClient = errors.New("invalid client credentials")
	// ErrClientName is returned for a missing name or one already taken.
	ErrClientName = errors.New("choose a name no other API client has")
)

// APIClient is one registered client. SecretHash is never part of it.
type APIClient struct {
	ID         string
	Name       string
	Scope      string
	CreatedBy  string
	CreatedAt  string
	LastUsedAt string // the last time it asked for a token
}

// Scopes lists what the client may ask for.
func (c APIClient) Scopes() []string { return strings.Fields(c.Scope) }

const clientColumns = `id, name, scope, created_by, created_at, COALESCE(last_used_at, '')`

func scanClient(row interface{ Scan(...any) error }) (APIClient, error) {
	var c APIClient
	err := row.Scan(&c.ID, &c.Name, &c.Scope, &c.CreatedBy, &c.CreatedAt, &c.LastUsedAt)
	return c, err
}

// CreateAPIClient registers a client and returns it with its clear secret,
// which is shown to the caller once.
func (s *Store) CreateAPIClient(name string, scopes []string, createdBy string) (APIClient, string, error) {
	if strings.TrimSpace(name) == "" {
		return APIClient{}, "", ErrClientName
	}
	name = CleanDeviceName(name)
	scope, ok := chosenScopes(scopes)
	if !ok {
		return APIClient{}, "", ErrNoScope
	}
	secret, err := newSecret(clientSecretPrefix)
	if err != nil {
		return APIClient{}, "", err
	}
	id := "wcl_" + randSuffix() + randSuffix() + randSuffix()
	_, err = s.db.Exec(`INSERT INTO api_clients (id, name, secret_hash, scope, created_by) VALUES (?, ?, ?, ?, ?)`,
		id, name, hashToken(secret), scope, createdBy)
	if err != nil {
		if strings.Contains(err.Error(), "UNIQUE") {
			return APIClient{}, "", ErrClientName
		}
		return APIClient{}, "", fmt.Errorf("create api client: %w", err)
	}
	c, err := s.GetAPIClient(id)
	if err != nil {
		return APIClient{}, "", err
	}
	return c, secret, nil
}

// GetAPIClient returns one client by id, ErrNotFound if there is none.
func (s *Store) GetAPIClient(id string) (APIClient, error) {
	c, err := scanClient(s.db.QueryRow(`SELECT `+clientColumns+` FROM api_clients WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return APIClient{}, ErrNotFound
	}
	if err != nil {
		return APIClient{}, fmt.Errorf("get api client: %w", err)
	}
	return c, nil
}

// ListAPIClients returns every client, by name.
func (s *Store) ListAPIClients() ([]APIClient, error) {
	rows, err := s.db.Query(`SELECT ` + clientColumns + ` FROM api_clients ORDER BY name`)
	if err != nil {
		return nil, fmt.Errorf("list api clients: %w", err)
	}
	defer rows.Close()
	var out []APIClient
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, fmt.Errorf("scan api client: %w", err)
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RotateAPIClientSecret gives a client a new secret, returned once, and keeps
// its id, name and scopes. The old secret and every token it bought stop at
// once: a rotation is for a secret somebody should no longer have.
func (s *Store) RotateAPIClientSecret(id string) (APIClient, string, error) {
	c, err := s.GetAPIClient(id)
	if err != nil {
		return APIClient{}, "", err
	}
	secret, err := newSecret(clientSecretPrefix)
	if err != nil {
		return APIClient{}, "", err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return APIClient{}, "", err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE api_clients SET secret_hash = ? WHERE id = ?`, hashToken(secret), id); err != nil {
		return APIClient{}, "", fmt.Errorf("rotate api client secret: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM api_client_tokens WHERE client_id = ?`, id); err != nil {
		return APIClient{}, "", fmt.Errorf("end api client tokens: %w", err)
	}
	return c, secret, tx.Commit()
}

// DeleteAPIClient removes a client and every token it was given.
func (s *Store) DeleteAPIClient(id string) (APIClient, error) {
	c, err := s.GetAPIClient(id)
	if err != nil {
		return APIClient{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return APIClient{}, err
	}
	defer tx.Rollback()
	for _, q := range []string{`DELETE FROM api_client_tokens WHERE client_id = ?`, `DELETE FROM api_clients WHERE id = ?`} {
		if _, err := tx.Exec(q, id); err != nil {
			return APIClient{}, fmt.Errorf("delete api client: %w", err)
		}
	}
	return c, tx.Commit()
}

// IssueClientToken checks the secret and gives a token holding the scopes asked
// for, or all of the client's when none is asked. Asking for one the client does
// not have is ErrNoScope. The client is returned whenever the id exists, so that
// a wrong secret can be audited.
func (s *Store) IssueClientToken(id, secret string, asked []string) (token, scope string, c APIClient, err error) {
	var hash string
	err = s.db.QueryRow(`SELECT secret_hash FROM api_clients WHERE id = ?`, id).Scan(&hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", APIClient{}, ErrInvalidClient
	}
	if err != nil {
		return "", "", APIClient{}, fmt.Errorf("read api client: %w", err)
	}
	if c, err = s.GetAPIClient(id); err != nil {
		return "", "", APIClient{}, err
	}
	if subtle.ConstantTimeCompare([]byte(hash), []byte(hashToken(secret))) != 1 {
		return "", "", c, ErrInvalidClient
	}
	scope = c.Scope
	if len(asked) > 0 {
		for _, one := range asked {
			if !slices.Contains(c.Scopes(), one) {
				return "", "", c, ErrNoScope
			}
		}
		scope, _ = GrantScopes(asked)
	}
	if token, err = newSecret(ClientTokenPrefix); err != nil {
		return "", "", c, err
	}
	if _, err = s.db.Exec(`DELETE FROM api_client_tokens WHERE expires_at < datetime('now')`); err != nil {
		return "", "", c, fmt.Errorf("sweep expired client tokens: %w", err)
	}
	if _, err = s.db.Exec(`INSERT INTO api_client_tokens (token_hash, client_id, scope, expires_at) VALUES (?, ?, ?, datetime('now', ?))`,
		hashToken(token), id, scope, seconds(ClientTokenTTL)); err != nil {
		return "", "", c, fmt.Errorf("create client token: %w", err)
	}
	_, _ = s.db.Exec(`UPDATE api_clients SET last_used_at = datetime('now') WHERE id = ?`, id)
	return token, scope, c, nil
}

// AuthenticateClientToken returns the client a live token was given to, with
// the scopes of that token and when it ends.
func (s *Store) AuthenticateClientToken(token string) (c APIClient, scope, expiresAt string, err error) {
	err = s.db.QueryRow(
		`SELECT c.id, c.name, c.scope, c.created_by, c.created_at, t.scope, t.expires_at
		 FROM api_client_tokens t JOIN api_clients c ON c.id = t.client_id
		 WHERE t.token_hash = ? AND t.expires_at > datetime('now')`, hashToken(token),
	).Scan(&c.ID, &c.Name, &c.Scope, &c.CreatedBy, &c.CreatedAt, &scope, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return APIClient{}, "", "", ErrInvalidDeviceToken
	}
	if err != nil {
		return APIClient{}, "", "", fmt.Errorf("authenticate client token: %w", err)
	}
	return c, scope, expiresAt, nil
}

// RevokeClientToken ends one token before its time.
func (s *Store) RevokeClientToken(token string) error {
	_, err := s.db.Exec(`DELETE FROM api_client_tokens WHERE token_hash = ?`, hashToken(token))
	return err
}
