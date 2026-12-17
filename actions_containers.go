// What restarting or stopping a container *is*, apart from how a page or an
// API call asks for it. Both the UI's handler (container_actions.go) and the
// API's (api_containers.go) call runContainerCommand and only translate its
// answer: a redirect with a message on one side, a status and a JSON error on
// the other. Nothing in an actions_*.go file may touch net/http or *app --
// api_architecture_test.go checks it -- so that, the day the layers become
// packages, these move as they are.
package main

import (
	"context"
	"errors"

	"github.com/forgelab-me/wharf-server/internal/store"
)

var (
	errContainerNotFound = errors.New("container not found")
	errUnknownAction     = errors.New("unknown container action")
	// errAgentOffline is the host's agent not having its tunnel open: nothing
	// was attempted.
	errAgentOffline = errors.New("agent for this host is not currently connected")
)

// agentRefusal is the agent running the command and reporting that Docker
// refused it. Its text is Docker's own, and is shown as it is.
type agentRefusal struct{ output string }

func (e agentRefusal) Error() string { return e.output }

// containerLookup is the part of the store an action needs.
type containerLookup interface {
	GetHostContainerByID(containerID string) (store.HostContainer, error)
}

// hostCommander sends a command to a host's agent and waits for its answer.
type hostCommander interface {
	command(ctx context.Context, hostID, action, containerID string) (tunnelMessage, error)
}

// command is *tunnelRegistry's implementation of hostCommander.
func (r *tunnelRegistry) command(ctx context.Context, hostID, action, containerID string) (tunnelMessage, error) {
	tc, ok := r.get(hostID)
	if !ok {
		return tunnelMessage{}, errAgentOffline
	}
	return tc.sendCommand(ctx, action, containerID)
}

// runContainerCommand restarts or stops a container ("restart" or "stop") on
// the host that runs it and returns the container it acted on. It blocks until
// the agent's `docker` call has finished.
//
// The errors are errContainerNotFound, errUnknownAction, errAgentOffline, an
// agentRefusal, or whatever the tunnel itself failed with (a timeout, a
// connection that dropped).
func runContainerCommand(ctx context.Context, lookup containerLookup, cmd hostCommander, id, action string) (store.HostContainer, error) {
	if action != "restart" && action != "stop" {
		return store.HostContainer{}, errUnknownAction
	}
	c, err := lookup.GetHostContainerByID(id)
	if err != nil {
		return store.HostContainer{}, errContainerNotFound
	}
	result, err := cmd.command(ctx, c.HostID, action, c.ContainerID)
	if err != nil {
		return c, err
	}
	if !result.OK {
		return c, agentRefusal{output: result.Output}
	}
	return c, nil
}
