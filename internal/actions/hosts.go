package actions

import (
	"errors"
	"strings"
	"time"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// HostStore is the part of the store the host operations use.
type HostStore interface {
	GetHost(id string) (store.Host, error)
	ApproveHost(id, approvedBy string) error
	RejectPendingHost(id string) error
	SetHostAddress(id, address string) error
	SetHostName(id, name string) error
	CreateEnrollmentToken(createdBy string, ttl time.Duration) (string, error)
}

// EnrollmentTokenTTL is how long an agent has to use an enrollment token.
const EnrollmentTokenTTL = time.Hour

// Hosts is what the host operations work with. Enrollment itself, the agent's
// side of it, is not here: it has its own door and trust.
type Hosts struct {
	DB HostStore
}

func (h Hosts) host(id string) (store.Host, error) {
	host, err := h.DB.GetHost(id)
	if errors.Is(err, store.ErrNotFound) {
		return host, &Error{Kind: KindNotFound, Message: "no such host", cause: err}
	}
	return host, err
}

// EnrollmentToken mints a single-use token for one new agent. It is returned
// here and never again.
func (h Hosts) EnrollmentToken(createdBy string) (token string, expires time.Time, err error) {
	expires = time.Now().Add(EnrollmentTokenTTL)
	token, err = h.DB.CreateEnrollmentToken(createdBy, EnrollmentTokenTTL)
	return token, expires, err
}

// Approve lets a pending agent in.
func (h Hosts) Approve(id, approvedBy string) error {
	if _, err := h.host(id); err != nil {
		return err
	}
	return h.DB.ApproveHost(id, approvedBy)
}

// Reject forgets a pending agent. An approved host holds stacks and
// containers: rejecting is not removing it.
func (h Hosts) Reject(id string) error {
	host, err := h.host(id)
	if err != nil {
		return err
	}
	if host.Status != "pending" {
		return refuse(KindConflict, "could not reject this host: it is already approved")
	}
	return h.DB.RejectPendingHost(id)
}

// SetAddress records where a host's published ports are reached; "" removes it.
func (h Hosts) SetAddress(id, address string) (string, error) {
	address = strings.TrimSpace(address)
	if _, err := h.host(id); err != nil {
		return address, err
	}
	return address, h.DB.SetHostAddress(id, address)
}

// Rename changes the display name; the id, which everything hangs from, stays.
func (h Hosts) Rename(id, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return name, refuse(KindInvalid, "name can't be empty")
	}
	if _, err := h.host(id); err != nil {
		return name, err
	}
	return name, h.DB.SetHostName(id, name)
}
