package actions

import (
	"errors"
	"fmt"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// GitStore is the part of the store the shared Git connection operations use.
type GitStore interface {
	GetGitConnection(id string) (store.GitConnection, error)
	CreateGitConnection(id, name, authKind string) error
	RenameGitConnection(id, name string) error
	DeleteGitConnection(id string) error
	GitConnectionInUse(id string) (bool, error)
}

// GitKeys is the part of the key custodian they use.
type GitKeys interface {
	GenerateConnectionSSHKeypair(connectionID string) (string, error)
	ImportConnectionSSHKey(connectionID, privateKeyPEM string) (string, error)
	ImportConnectionHTTPCredential(connectionID, username, password string) error
	ConnectionHTTPCredential(connectionID string) (string, string, error)
	DeleteConnectionKeys(connectionID string) error
}

// GitConnections is what the operations on shared Git credentials work with.
type GitConnections struct {
	DB   GitStore
	Keys GitKeys
}

func (g GitConnections) connection(id string) (store.GitConnection, error) {
	c, err := g.DB.GetGitConnection(id)
	if errors.Is(err, store.ErrNotFound) {
		return c, &Error{Kind: KindNotFound, Message: "no such git connection", cause: err}
	}
	return c, err
}

// NewGitConnection is what a connection is created from.
type NewGitConnection struct {
	Name     string
	AuthKind string // "ssh_key" or "http_password"

	Import             bool   // ssh_key: use PrivateKey rather than generate one
	PrivateKey         string // never read back
	Username, Password string // http_password; the password is never read back
}

// Create stores a new connection, then its credential.
func (g GitConnections) Create(n NewGitConnection) (store.GitConnection, error) {
	c := store.GitConnection{Name: strings.TrimSpace(n.Name), AuthKind: n.AuthKind}
	c.ID = Slugify(c.Name)
	switch {
	case c.ID == "":
		return c, refuse(KindInvalid, "missing or invalid connection name")
	case c.AuthKind != "ssh_key" && c.AuthKind != "http_password":
		return c, refuse(KindInvalid, `the kind is "ssh_key" or "http_password"`)
	}
	if err := g.DB.CreateGitConnection(c.ID, c.Name, c.AuthKind); err != nil {
		return c, &Error{Kind: KindConflict, Message: "could not create connection (name already taken?): " + err.Error(), cause: err}
	}
	switch {
	case c.AuthKind == "http_password":
		if n.Username == "" || n.Password == "" {
			return c, refuse(KindInvalid, "username and password are required")
		}
		if err := g.Keys.ImportConnectionHTTPCredential(c.ID, n.Username, n.Password); err != nil {
			return c, fmt.Errorf("store credential: %w", err)
		}
	case n.Import:
		if _, err := g.Keys.ImportConnectionSSHKey(c.ID, n.PrivateKey); err != nil {
			return c, &Error{Kind: KindInvalid, Message: "could not import key: " + err.Error(), cause: err}
		}
	default:
		if _, err := g.Keys.GenerateConnectionSSHKeypair(c.ID); err != nil {
			return c, fmt.Errorf("generate key: %w", err)
		}
	}
	return c, nil
}

func (g GitConnections) remove(id string) error {
	if err := g.Keys.DeleteConnectionKeys(id); err != nil {
		return err
	}
	return g.DB.DeleteGitConnection(id)
}

// Rename changes the display name; the id, which stacks refer to, stays.
func (g GitConnections) Rename(id, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return name, refuse(KindInvalid, "name can't be empty")
	}
	if _, err := g.connection(id); err != nil {
		return name, err
	}
	return name, g.DB.RenameGitConnection(id, name)
}

// SetCredential replaces a password connection's credential. A blank password
// keeps the stored one, so that a new user name does not ask for it again.
func (g GitConnections) SetCredential(id, username, password string) (store.GitConnection, string, error) {
	username = strings.TrimSpace(username)
	c, err := g.connection(id)
	switch {
	case err != nil:
		return c, username, err
	case c.AuthKind != "http_password":
		return c, username, refuse(KindInvalid, "this connection does not use a username/password credential")
	case username == "":
		return c, username, refuse(KindInvalid, "username can't be empty")
	}
	if password == "" {
		if _, password, err = g.Keys.ConnectionHTTPCredential(id); err != nil {
			return c, username, fmt.Errorf("load the existing credential: %w", err)
		}
	}
	return c, username, g.Keys.ImportConnectionHTTPCredential(id, username, password)
}

// RegenerateKey gives an SSH connection a new key. The old public key stops
// working at once: every repository that had it needs the new one.
func (g GitConnections) RegenerateKey(id string) (store.GitConnection, error) {
	c, err := g.connection(id)
	if err != nil {
		return c, err
	}
	if c.AuthKind != "ssh_key" {
		return c, refuse(KindInvalid, "this connection does not use an SSH key")
	}
	if _, err := g.Keys.GenerateConnectionSSHKeypair(id); err != nil {
		return c, fmt.Errorf("regenerate key: %w", err)
	}
	return c, nil
}

// Delete removes a connection no stack uses, with its credential.
func (g GitConnections) Delete(id string) (store.GitConnection, error) {
	c, err := g.connection(id)
	if err != nil {
		return c, err
	}
	inUse, err := g.DB.GitConnectionInUse(id)
	if err != nil {
		return c, err
	}
	if inUse {
		return c, refuse(KindConflict, "one or more stacks still use this connection — repoint them first")
	}
	return c, g.remove(id)
}
