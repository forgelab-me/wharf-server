package store

// Signed-in browsers, as listed on the "Sessions & devices" page (cf.
// server/web_sessions.go). Creating and checking a session is in store.go.
//
// A session's token is the credential itself and never leaves the store: a page
// or a URL names a session by a digest of it.

import "fmt"

// Session is one signed-in browser.
type Session struct {
	ID        string
	Username  string
	CreatedAt string
	ExpiresAt string
	Current   bool // the session the list was asked from
}

type liveSession struct {
	Session
	token string
}

func sessionID(token string) string { return hashToken(token)[:16] }

// liveSessions returns the unexpired sessions of username, everyone's when it is
// empty, newest first.
func (s *Store) liveSessions(username string) ([]liveSession, error) {
	q := `SELECT token, username, created_at, expires_at FROM sessions WHERE expires_at > datetime('now')`
	var args []any
	if username != "" {
		q += ` AND username = ?`
		args = append(args, username)
	}
	rows, err := s.db.Query(q+` ORDER BY created_at DESC, token`, args...)
	if err != nil {
		return nil, fmt.Errorf("list sessions: %w", err)
	}
	defer rows.Close()
	var out []liveSession
	for rows.Next() {
		var l liveSession
		if err := rows.Scan(&l.token, &l.Username, &l.CreatedAt, &l.ExpiresAt); err != nil {
			return nil, fmt.Errorf("list sessions: %w", err)
		}
		l.ID = sessionID(l.token)
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListSessions returns username's browsers (everyone's when empty) and marks the
// one holding current.
func (s *Store) ListSessions(username, current string) ([]Session, error) {
	live, err := s.liveSessions(username)
	if err != nil {
		return nil, err
	}
	out := make([]Session, 0, len(live))
	for _, l := range live {
		l.Current = l.token == current
		out = append(out, l.Session)
	}
	return out, nil
}

// RevokeSession signs one browser out. A non-empty username restricts it to that
// account's own; ErrNotFound when nothing matched.
func (s *Store) RevokeSession(id, username string) (Session, error) {
	live, err := s.liveSessions(username)
	if err != nil {
		return Session{}, err
	}
	for _, l := range live {
		if l.ID == id {
			return l.Session, s.DeleteSession(l.token)
		}
	}
	return Session{}, ErrNotFound
}

// RevokeOtherSessions signs out every browser of username but the one holding
// keep, and says how many there were.
func (s *Store) RevokeOtherSessions(username, keep string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM sessions WHERE username = ? AND token <> ?`, username, keep)
	if err != nil {
		return 0, fmt.Errorf("revoke the sessions of %q: %w", username, err)
	}
	return res.RowsAffected()
}
