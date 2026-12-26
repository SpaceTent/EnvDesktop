// Package deviceauth asks the person at the Mac to prove they own it, with
// Touch ID or the account password, before EnvDesktop unlocks.
package deviceauth

import "errors"

// ErrCancelled means the person dismissed the prompt.
var ErrCancelled = errors.New("unlock cancelled")

// Authenticator proves presence of the device owner.
type Authenticator interface {
	Authenticate(reason string) error
}

// Func adapts a function to Authenticator.
type Func func(reason string) error

func (f Func) Authenticate(reason string) error { return f(reason) }

// None always succeeds. It is for previews and tests only.
var None = Func(func(string) error { return nil })
