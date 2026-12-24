package actions

import "strings"

// RegistryKeys is the part of the key custodian the registry operations use.
type RegistryKeys interface {
	RegistryCredential(host string) (username, password string, ok bool, err error)
	SetRegistryCredential(name, host, regType, username, password string) error
	DeleteRegistryCredential(host string) error
}

// Registries is what the operations on registry credentials work with. They
// are kept by host, one each, and sent to agents at deploy time.
type Registries struct {
	Keys RegistryKeys
}

// Registry is a credential as it is given. The password is never read back.
type Registry struct {
	Name, Host, Type   string
	Username, Password string
}

// Set adds or replaces a host's credential. A blank password keeps the stored
// one. It returns what was stored, without the password.
func (r Registries) Set(in Registry) (Registry, error) {
	out := Registry{
		Name: strings.TrimSpace(in.Name), Host: strings.ToLower(strings.TrimSpace(in.Host)),
		Type: in.Type, Username: strings.TrimSpace(in.Username),
	}
	if out.Host == "" || out.Username == "" {
		return out, refuse(KindInvalid, "host and username are required")
	}
	if out.Name == "" {
		out.Name = out.Host
	}
	password := in.Password
	if password == "" {
		_, existing, ok, err := r.Keys.RegistryCredential(out.Host)
		if err != nil {
			return out, err
		}
		if !ok {
			return out, refuse(KindInvalid, "password/token is required to add a new registry")
		}
		password = existing
	}
	return out, r.Keys.SetRegistryCredential(out.Name, out.Host, out.Type, out.Username, password)
}

// Delete forgets a host's credential: it is reached anonymously again.
func (r Registries) Delete(host string) error {
	_, _, ok, err := r.Keys.RegistryCredential(host)
	if err != nil {
		return err
	}
	if !ok {
		return refuse(KindNotFound, "no credential for that registry")
	}
	return r.Keys.DeleteRegistryCredential(host)
}
