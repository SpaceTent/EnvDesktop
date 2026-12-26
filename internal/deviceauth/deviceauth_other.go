//go:build !darwin || !cgo

package deviceauth

import "errors"

// Default refuses on platforms without an owner check, so secrets are never
// shown without one.
func Default() Authenticator {
	return Func(func(string) error {
		return errors.New("device authentication is not available on this platform")
	})
}
