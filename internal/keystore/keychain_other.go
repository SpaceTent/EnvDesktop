//go:build !darwin

package keystore

// Default returns an in-memory store on platforms without a Keychain
// integration yet. Credentials do not survive a restart there.
func Default() Store { return NewMemory() }
