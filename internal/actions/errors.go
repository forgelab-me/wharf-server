// Package actions is what Wharf's operations are, apart from how a page or an
// API call asks for them: the rules, and what can stop them. The web and the
// API call it and only word its answer (cf. webFail and apiFailAction).
// Nothing here knows about HTTP, which architecture_test.go checks.
package actions

import "errors"

// Kind says why an operation did not happen, in the terms both doors translate.
type Kind int

const (
	KindInternal     Kind = iota // anything not listed: a fault, not a refusal
	KindNotFound                 // no such thing
	KindInvalid                  // the request itself makes no sense
	KindConflict                 // not while things are as they are
	KindAgentOffline             // the host's agent is not connected: nothing was attempted
	KindAgentRefused             // the agent ran it and Docker said no
	KindAgentFailed              // the agent did not answer: a timeout, a dropped connection
)

// Error is a refusal, with a message meant for the person who asked.
type Error struct {
	Kind    Kind
	Message string
	cause   error
}

func (e *Error) Error() string { return e.Message }
func (e *Error) Unwrap() error { return e.cause }

// KindOf is KindInternal for an error this package did not make.
func KindOf(err error) Kind {
	var e *Error
	if errors.As(err, &e) {
		return e.Kind
	}
	return KindInternal
}

func refuse(kind Kind, message string) error { return &Error{Kind: kind, Message: message} }
