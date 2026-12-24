package actions

import (
	"errors"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/secrets"
	"github.com/forgelab-me/wharf-server/internal/store"
)

// Secret providers: the shared connections a stack's secrets.refs.yaml reads
// through, and how each stack binds to one. Cf. ARCHITECTURE.md, "Secrets
// externes". Credentials go in and are never read back.

// How a stack connects to a provider.
const (
	BindingShared   = "shared"   // the global connection, as is
	BindingOwn      = "own"      // the global connection's address, this stack's credentials
	BindingSeparate = "separate" // a connection of its own
)

// SecretStore is the part of the store the secret provider operations use.
type SecretStore interface {
	GetSecretConnection(id string) (store.SecretConnection, error)
	CreateSecretConnection(c store.SecretConnection) error
	UpdateSecretConnection(id, name string, config map[string]string) error
	DeleteSecretConnection(id string) error
	SecretConnectionUsers(globalID string) (shared, own []string, err error)
	GetSecretBinding(stackID, typ string) (store.SecretBinding, error)
	SetSecretBinding(b store.SecretBinding) error
	DeleteSecretBinding(stackID, typ string) error
}

// SecretKeys is the part of the key custodian they use.
type SecretKeys interface {
	SetSecretCredentials(connectionID string, creds map[string]string) error
	DeleteSecretCredentials(connectionID string) error
	SecretCredentialFields(connectionID string) ([]string, error)
}

// SecretProviders is what the operations on secret providers work with.
type SecretProviders struct {
	DB        SecretStore
	Keys      SecretKeys
	Connector func(typ string) (secrets.Connector, bool)
}

// ConfigValues reads the settings of a connector by their names, applying the
// defaults.
func ConfigValues(c secrets.Connector, value func(name string) string) map[string]string {
	config := map[string]string{}
	for _, f := range c.Fields() {
		if f.Credential {
			continue
		}
		v := strings.TrimSpace(value(f.Name))
		if v == "" {
			v = f.Default
		}
		if v != "" {
			config[f.Name] = v
		}
	}
	return config
}

// CredentialValues is ConfigValues for the credentials; empty ones are left out.
func CredentialValues(c secrets.Connector, value func(name string) string) map[string]string {
	creds := map[string]string{}
	for _, f := range c.Fields() {
		if !f.Credential {
			continue
		}
		if v := strings.TrimSpace(value(f.Name)); v != "" {
			creds[f.Name] = v
		}
	}
	return creds
}

// Connection is a shared connection; a stack's own one is not found here.
func (p SecretProviders) Connection(id string) (store.SecretConnection, secrets.Connector, error) {
	conn, err := p.DB.GetSecretConnection(id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && conn.StackID != "") {
		return conn, nil, refuse(KindNotFound, "no such connection")
	}
	if err != nil {
		return conn, nil, err
	}
	connector, ok := p.Connector(conn.Type)
	if !ok {
		return conn, nil, refuse(KindConflict, "this connection's provider is not available")
	}
	return conn, connector, nil
}

func connectionName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return "", refuse(KindInvalid, "give the connection a name (80 characters at most)")
	}
	return name, nil
}

// Create adds a shared connection. Its default credentials are optional.
func (p SecretProviders) Create(typ, name string, config, creds map[string]string) (store.SecretConnection, error) {
	var none store.SecretConnection
	connector, ok := p.Connector(typ)
	if !ok {
		return none, refuse(KindInvalid, "unknown provider type")
	}
	name, err := connectionName(name)
	if err != nil {
		return none, err
	}
	if err := connector.ValidateConfig(config); err != nil {
		return none, refuse(KindInvalid, err.Error())
	}
	if len(creds) > 0 {
		if err := connector.ValidateCredentials(creds); err != nil {
			return none, refuse(KindInvalid, err.Error())
		}
	}
	id, err := randomHex(8)
	if err != nil {
		return none, err
	}
	if err := p.Keys.SetSecretCredentials(id, creds); err != nil {
		return none, err
	}
	conn := store.SecretConnection{ID: id, Name: name, Type: connector.Scheme(), Config: config}
	if err := p.DB.CreateSecretConnection(conn); err != nil {
		_ = p.Keys.DeleteSecretCredentials(id)
		return none, &Error{Kind: KindConflict, Message: "could not create the connection (name already taken?)", cause: err}
	}
	return conn, nil
}

// Update changes a shared connection. The credentials are replaced as a whole:
// none given keeps what is stored, unless clear asks to forget them.
func (p SecretProviders) Update(id, name string, config, creds map[string]string, clear bool) (store.SecretConnection, error) {
	conn, connector, err := p.Connection(id)
	if err != nil {
		return conn, err
	}
	if name, err = connectionName(name); err != nil {
		return conn, err
	}
	if err := connector.ValidateConfig(config); err != nil {
		return conn, refuse(KindInvalid, err.Error())
	}
	// The credential group is replaced as a whole.
	switch {
	case clear:
		if err := p.Keys.DeleteSecretCredentials(conn.ID); err != nil {
			return conn, err
		}
	case len(creds) > 0:
		if err := connector.ValidateCredentials(creds); err != nil {
			return conn, refuse(KindInvalid, err.Error())
		}
		if err := p.Keys.SetSecretCredentials(conn.ID, creds); err != nil {
			return conn, err
		}
	}
	if err := p.DB.UpdateSecretConnection(conn.ID, name, config); err != nil {
		return conn, &Error{Kind: KindConflict, Message: "could not save (name already taken?)", cause: err}
	}
	conn.Name, conn.Config = name, config
	return conn, nil
}

// Delete removes a shared connection no stack uses.
func (p SecretProviders) Delete(id string) (store.SecretConnection, error) {
	conn, _, err := p.Connection(id)
	if err != nil {
		return conn, err
	}
	shared, own, err := p.DB.SecretConnectionUsers(conn.ID)
	if err != nil {
		return conn, err
	}
	if users := append(shared, own...); len(users) > 0 {
		return conn, refuse(KindConflict, "still used by: "+strings.Join(users, ", ")+" — remove it from those stacks first")
	}
	if err := p.Keys.DeleteSecretCredentials(conn.ID); err != nil {
		return conn, err
	}
	return conn, p.DB.DeleteSecretConnection(conn.ID)
}

// Binding is how a stack is asked to connect to a provider.
type Binding struct {
	Mode         string // BindingShared, BindingOwn or BindingSeparate
	ConnectionID string // shared and own: the global connection
	Prefixes     string // the paths this stack may read, one per line
	Config       map[string]string
	Credentials  map[string]string // own and separate
}

// prefixes reads a binding's allowed paths. They are required, unless the
// connection has path rules: then they are optional extras, and a "*" is
// refused, since rules exist to keep a stack from being given everything.
func (p SecretProviders) prefixes(b Binding) ([]string, error) {
	var rulesText string
	switch b.Mode {
	case BindingShared, BindingOwn:
		if parent, err := p.DB.GetSecretConnection(b.ConnectionID); err == nil {
			rulesText = parent.Config[secrets.PathRulesKey]
		}
	case BindingSeparate:
		rulesText = b.Config[secrets.PathRulesKey]
	}
	rules, err := secrets.ParseRules(rulesText)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return secrets.NormalizePrefixes(b.Prefixes)
	}
	extras, err := secrets.ParsePrefixes(b.Prefixes)
	if err != nil {
		return nil, err
	}
	for _, prefix := range extras {
		if prefix == "*" {
			return nil, errors.New("this connection has path rules: list the extra paths this stack may read, not *")
		}
	}
	if extras == nil {
		extras = []string{}
	}
	return extras, nil
}

// Bind sets how a stack connects to one provider, replacing what it had. It
// returns the paths the stack may now read.
func (p SecretProviders) Bind(st store.Stack, connector secrets.Connector, b Binding) ([]string, error) {
	typ := connector.Scheme()
	prefixes, err := p.prefixes(b)
	if err != nil {
		return nil, refuse(KindInvalid, err.Error())
	}

	var previous store.SecretConnection
	hasPrevious := false
	if current, err := p.DB.GetSecretBinding(st.ID, typ); err == nil {
		if c, err := p.DB.GetSecretConnection(current.ConnectionID); err == nil {
			previous, hasPrevious = c, true
		}
	}
	reusable := func(parentID string) bool {
		return hasPrevious && previous.StackID == st.ID && previous.ParentID == parentID
	}

	var target store.SecretConnection
	switch b.Mode {
	case BindingShared, BindingOwn:
		parent, err := p.DB.GetSecretConnection(b.ConnectionID)
		if err != nil || parent.StackID != "" || parent.Type != typ {
			return nil, refuse(KindInvalid, "choose one of the shared connections")
		}
		if b.Mode == BindingShared {
			if set, _ := p.Keys.SecretCredentialFields(parent.ID); len(set) == 0 {
				return nil, refuse(KindInvalid, "this connection has no default credentials: give the stack its own")
			}
			target = parent
		} else if target, err = p.local(st, connector, previous, reusable(parent.ID), parent.ID, nil, b.Credentials); err != nil {
			return nil, err
		}
	case BindingSeparate:
		if err := connector.ValidateConfig(b.Config); err != nil {
			return nil, refuse(KindInvalid, err.Error())
		}
		if target, err = p.local(st, connector, previous, reusable(""), "", b.Config, b.Credentials); err != nil {
			return nil, err
		}
	default:
		return nil, refuse(KindInvalid, "choose how this stack connects")
	}

	if err := p.DB.SetSecretBinding(store.SecretBinding{StackID: st.ID, Type: typ, ConnectionID: target.ID, Prefixes: prefixes}); err != nil {
		return nil, err
	}
	// A previous stack-private connection that is no longer the target is dropped.
	if hasPrevious && previous.StackID != "" && previous.ID != target.ID {
		return prefixes, p.dropLocal(previous.ID)
	}
	return prefixes, nil
}

// local creates or updates the stack-private connection of a binding. parentID
// is empty for a fully separate one. The credentials given replace the stored
// group; none given keeps it when the same connection is being edited.
func (p SecretProviders) local(st store.Stack, connector secrets.Connector, previous store.SecretConnection, reuse bool,
	parentID string, config, creds map[string]string) (store.SecretConnection, error) {
	keep := false
	if len(creds) == 0 && reuse {
		set, _ := p.Keys.SecretCredentialFields(previous.ID)
		keep = len(set) > 0
	}
	conn := store.SecretConnection{Name: st.ID + "/" + connector.Scheme(), Type: connector.Scheme(), StackID: st.ID, ParentID: parentID, Config: config}
	if !keep {
		if err := connector.ValidateCredentials(creds); err != nil {
			return conn, refuse(KindInvalid, err.Error())
		}
	}
	if reuse {
		conn.ID = previous.ID
		if err := p.DB.UpdateSecretConnection(conn.ID, conn.Name, config); err != nil {
			return conn, err
		}
	} else {
		id, err := randomHex(8)
		if err != nil {
			return conn, err
		}
		conn.ID = id
	}
	if !keep {
		if err := p.Keys.SetSecretCredentials(conn.ID, creds); err != nil {
			return conn, err
		}
	}
	if !reuse {
		if err := p.DB.CreateSecretConnection(conn); err != nil {
			_ = p.Keys.DeleteSecretCredentials(conn.ID)
			return conn, err
		}
	}
	return conn, nil
}

// Unbind removes a stack's connection to a provider.
func (p SecretProviders) Unbind(st store.Stack, typ string) error {
	b, err := p.DB.GetSecretBinding(st.ID, typ)
	if errors.Is(err, store.ErrNotFound) {
		return refuse(KindNotFound, "this stack has no such connection")
	}
	if err != nil {
		return err
	}
	if err := p.DB.DeleteSecretBinding(st.ID, b.Type); err != nil {
		return err
	}
	if conn, err := p.DB.GetSecretConnection(b.ConnectionID); err == nil && conn.StackID != "" {
		return p.dropLocal(conn.ID)
	}
	return nil
}

// dropLocal removes a stack-private connection and its credentials.
func (p SecretProviders) dropLocal(id string) error {
	if err := p.Keys.DeleteSecretCredentials(id); err != nil {
		return err
	}
	return p.DB.DeleteSecretConnection(id)
}
