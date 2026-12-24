package actions

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// The kinds of object Docker keeps on a host beside its containers.
const (
	Image   = "image"
	Volume  = "volume"
	Network = "network"
)

// DockerStore is what each host's agent last said it holds.
type DockerStore interface {
	ListHostImages() ([]store.HostImage, error)
	ListHostVolumes() ([]store.HostVolume, error)
	ListHostNetworks() ([]store.HostNetwork, error)
}

// RemoveFromHost removes an image (by its id), a volume or a network (by name)
// from a host. Docker refuses what is still in use; its words come back as they
// are.
func RemoveFromHost(ctx context.Context, db DockerStore, agents Agents, kind, hostID, name string) error {
	// Only what the host said it has: nothing else reaches the agent's command.
	listed, err := hostHas(db, kind, hostID, name)
	if err != nil {
		return err
	}
	if !listed {
		return refuse(KindNotFound, "no such "+kind+" on this host")
	}
	result, err := agents.Command(ctx, hostID, kind+"_remove", name)
	switch {
	case errors.Is(err, ErrAgentOffline):
		return err
	case err != nil:
		return &Error{Kind: KindAgentFailed, Message: err.Error(), cause: err}
	case !result.OK:
		return refuse(KindAgentRefused, strings.TrimSpace(result.Output))
	}
	return nil
}

func hostHas(db DockerStore, kind, hostID, name string) (bool, error) {
	switch kind {
	case Image:
		all, err := db.ListHostImages()
		return slices.ContainsFunc(all, func(i store.HostImage) bool { return i.HostID == hostID && i.ImageID == name }), err
	case Volume:
		all, err := db.ListHostVolumes()
		return slices.ContainsFunc(all, func(v store.HostVolume) bool { return v.HostID == hostID && v.Name == name }), err
	case Network:
		all, err := db.ListHostNetworks()
		return slices.ContainsFunc(all, func(n store.HostNetwork) bool { return n.HostID == hostID && n.Name == name }), err
	}
	return false, refuse(KindInvalid, "unknown kind of object")
}
