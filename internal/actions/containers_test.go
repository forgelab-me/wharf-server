package actions

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/forgelab-me/wharf-server/internal/store"
)

type fakeStore struct {
	containers map[string]store.HostContainer
	stacks     map[string]bool
}

func (f fakeStore) GetHostContainerByID(id string) (store.HostContainer, error) {
	c, ok := f.containers[id]
	if !ok {
		return store.HostContainer{}, store.ErrNotFound
	}
	return c, nil
}

func (f fakeStore) GetStack(id string) (store.Stack, error) {
	if !f.stacks[id] {
		return store.Stack{}, store.ErrNotFound
	}
	return store.Stack{ID: id}, nil
}

type fakeAgent struct {
	result Result
	err    error
	sent   []string
}

func (f *fakeAgent) Command(_ context.Context, hostID, action, containerID string) (Result, error) {
	f.sent = append(f.sent, hostID+" "+action+" "+containerID)
	return f.result, f.err
}

func fixture() fakeStore {
	return fakeStore{
		stacks: map[string]bool{"blog": true},
		containers: map[string]store.HostContainer{
			"web":     {HostID: "nas", ContainerID: "web", State: "running"},
			"managed": {HostID: "nas", ContainerID: "managed", State: "exited", StackID: "blog"},
			"orphan":  {HostID: "nas", ContainerID: "orphan", State: "exited", StackID: "deleted"},
			"old":     {HostID: "nas", ContainerID: "old", State: "exited"},
		},
	}
}

func TestRunContainer(t *testing.T) {
	timeout := errors.New("timed out waiting for the agent")
	for name, c := range map[string]struct {
		id, action string
		agent      fakeAgent
		kind       Kind
		message    string
		sent       int
	}{
		"restarted":      {id: "web", action: "restart", agent: fakeAgent{result: Result{OK: true}}, sent: 1},
		"no such action": {id: "web", action: "remove", kind: KindInvalid, message: "unknown"},
		"no such one":    {id: "ghost", action: "stop", kind: KindNotFound, message: "no such container"},
		"offline":        {id: "web", action: "stop", agent: fakeAgent{err: ErrAgentOffline}, kind: KindAgentOffline, message: "not currently connected", sent: 1},
		"docker says no": {id: "web", action: "stop", agent: fakeAgent{result: Result{Output: "no such image"}}, kind: KindAgentRefused, message: "no such image", sent: 1},
		"no answer":      {id: "web", action: "stop", agent: fakeAgent{err: timeout}, kind: KindAgentFailed, message: "timed out", sent: 1},
	} {
		agent := c.agent
		_, err := RunContainer(context.Background(), fixture(), &agent, c.id, c.action)
		check(t, name, err, c.kind, c.message)
		if len(agent.sent) != c.sent {
			t.Errorf("%s: sent %v", name, agent.sent)
		}
	}
}

func TestRemoveContainer(t *testing.T) {
	for name, c := range map[string]struct {
		id      string
		kind    Kind
		message string
		sent    string
	}{
		"left over":               {id: "old", sent: "nas remove old"},
		"its stack is gone":       {id: "orphan", sent: "nas remove orphan"},
		"of a stack Wharf keeps":  {id: "managed", kind: KindConflict, message: "undeploy the stack"},
		"still running":           {id: "web", kind: KindConflict, message: "stop the container"},
		"nothing by that address": {id: "ghost", kind: KindNotFound, message: "no such container"},
	} {
		agent := &fakeAgent{result: Result{OK: true}}
		_, err := RemoveContainer(context.Background(), fixture(), agent, c.id)
		check(t, name, err, c.kind, c.message)
		if got := strings.Join(agent.sent, ", "); got != c.sent {
			t.Errorf("%s: sent %q, want %q", name, got, c.sent)
		}
	}
}

// check expects success when message is empty, else a refusal of that kind.
func check(t *testing.T, name string, err error, kind Kind, message string) {
	t.Helper()
	if message == "" {
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		return
	}
	if err == nil || KindOf(err) != kind || !strings.Contains(err.Error(), message) {
		t.Errorf("%s: %v (kind %d), want kind %d about %q", name, err, KindOf(err), kind, message)
	}
}
