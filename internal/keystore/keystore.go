// Package keystore keeps EnvDesktop's credentials: vault tokens and per-secret
// decryption keys. On macOS they live in the login Keychain, accessible only
// while the Mac is unlocked and never synchronised to iCloud.
package keystore

import (
	"errors"
	"strings"
	"sync"
)

// Service is the Keychain service name for every EnvDesktop item.
const Service = "net.envvault.desktop"

// ErrNotFound means no credential is stored under the account.
var ErrNotFound = errors.New("keystore: not found")

// Store reads and writes secret strings by account name.
type Store interface {
	Get(account string) (string, error)
	Set(account, value string) error
	Delete(account string) error
}

// SessionAccount names the desktop session token for a server.
func SessionAccount(origin string) string {
	return "session|" + origin
}

// KeyAccount names the decryption key for a secret.
func KeyAccount(origin, vault, secret string) string {
	return "key|" + origin + "|" + vault + "|" + secret
}

// Memory is an in-process Store for tests and previews.
type Memory struct {
	mu sync.Mutex
	m  map[string]string
}

func NewMemory() *Memory { return &Memory{m: map[string]string{}} }

func (s *Memory) Get(account string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.m[account]
	if !ok {
		return "", ErrNotFound
	}
	return v, nil
}

func (s *Memory) Set(account, value string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[account] = value
	return nil
}

func (s *Memory) Delete(account string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, account)
	return nil
}

// Accounts lists stored accounts containing substr (tests only).
func (s *Memory) Accounts(substr string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for k := range s.m {
		if strings.Contains(k, substr) {
			out = append(out, k)
		}
	}
	return out
}
