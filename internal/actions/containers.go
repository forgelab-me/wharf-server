package actions

import (
	"context"
	"errors"

	"github.com/forgelab-me/wharf-server/internal/store"
)

// ErrAgentOffline is the host's agent not having its tunnel open: nothing was
// attempted.
var ErrAgentOffline error = &Error{Kind: KindAgentOffline, Message: "agent for this host is not currently connected"}

// ContainerStore is the part of the store the container operations read.
type ContainerStore interface {
	GetHostContainerByID(containerID string) (store.HostContainer, error)
	GetStack(id string) (store.Stack, error)
}

// Result is what an agent answers to a command: whether Docker did it, and what
// Docker said.
type Result struct {
	OK     bool
	Output string
}

// Agents sends a command to a host's agent and waits for its answer. It returns
// ErrAgentOffline when the host has no tunnel open.
type Agents interface {
	Command(ctx context.Context, hostID, action, containerID string) (Result, error)
}

// RunContainer restarts or stops a container ("restart" or "stop") on the host
// that runs it, and returns the container it acted on. It blocks until the
// agent's docker call has finished.
func RunContainer(ctx context.Context, db ContainerStore, agents Agents, id, action string) (store.HostContainer, error) {
	if action != "restart" && action != "stop" {
		return store.HostContainer{}, refuse(KindInvalid, "unknown container action")
	}
	c, err := container(db, id)
	if err != nil {
		return c, err
	}
	return c, send(ctx, agents, c, action)
}

// RemoveContainer removes a stopped container Wharf did not deploy, e.g.
// something left over from Portainer: there is otherwise no clean way to get rid
// of it. A container of a stack Wharf manages goes with that stack's undeploy,
// which tears the whole of it down together.
func RemoveContainer(ctx context.Context, db ContainerStore, agents Agents, id string) (store.HostContainer, error) {
	c, err := container(db, id)
	if err != nil {
		return c, err
	}
	if c.StackID != "" {
		if _, err := db.GetStack(c.StackID); err == nil {
			return c, refuse(KindConflict, "this container belongs to a stack Wharf manages — undeploy the stack instead of removing one of its containers directly")
		}
	}
	if c.State == "running" {
		return c, refuse(KindConflict, "stop the container before removing it")
	}
	return c, send(ctx, agents, c, "remove")
}

func container(db ContainerStore, id string) (store.HostContainer, error) {
	c, err := db.GetHostContainerByID(id)
	if err != nil {
		return store.HostContainer{}, &Error{Kind: KindNotFound, Message: "no such container", cause: err}
	}
	return c, nil
}

// send runs one command on the container's host and says which way it failed.
func send(ctx context.Context, agents Agents, c store.HostContainer, action string) error {
	result, err := agents.Command(ctx, c.HostID, action, c.ContainerID)
	switch {
	case errors.Is(err, ErrAgentOffline):
		return err
	case err != nil:
		return &Error{Kind: KindAgentFailed, Message: err.Error(), cause: err}
	case !result.OK:
		// Docker's own words, shown as they are.
		return refuse(KindAgentRefused, result.Output)
	}
	return nil
}
