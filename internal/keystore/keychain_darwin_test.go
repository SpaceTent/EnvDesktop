//go:build darwin

package keystore

import (
	"errors"
	"os"
	"testing"
)

// TestKeychain writes, reads and deletes one throwaway item in the login
// Keychain. It runs only with ENVDESKTOP_KEYCHAIN_TEST=1.
func TestKeychain(t *testing.T) {
	if os.Getenv("ENVDESKTOP_KEYCHAIN_TEST") != "1" {
		t.Skip("set ENVDESKTOP_KEYCHAIN_TEST=1 to use the login Keychain")
	}
	k := Keychain{}
	acct := "test|envdesktop-keychain-test"
	t.Cleanup(func() { _ = k.Delete(acct) })
	if err := k.Set(acct, "one"); err != nil {
		t.Fatal(err)
	}
	if err := k.Set(acct, "two"); err != nil {
		t.Fatal(err)
	}
	if v, err := k.Get(acct); err != nil || v != "two" {
		t.Fatalf("%q %v", v, err)
	}
	if err := k.Delete(acct); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get(acct); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}
