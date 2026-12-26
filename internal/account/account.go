// Package account records which EnvVault account EnvDesktop is signed in
// to. The file holds the server and the person's name only; the token is in
// the keystore.
package account

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Account is the signed-in EnvVault account.
type Account struct {
	URL       string    `json:"url"`
	Email     string    `json:"email"`
	Name      string    `json:"name"`
	ExpiresAt time.Time `json:"expires_at"`
}

// Store is account.json. It is safe for concurrent use.
type Store struct {
	mu   sync.Mutex
	path string
	acct *Account
}

// DefaultPath is account.json under the user's config directory.
func DefaultPath() (string, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "EnvDesktop", "account.json"), nil
}

// Load reads path; a missing file means signed out.
func Load(path string) (*Store, error) {
	s := &Store{path: path}
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var a Account
	if err := json.Unmarshal(data, &a); err != nil || a.URL == "" {
		return s, nil
	}
	s.acct = &a
	return s, nil
}

// Get returns the account, if signed in.
func (s *Store) Get() (Account, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acct == nil {
		return Account{}, false
	}
	return *s.acct, true
}

// Set saves the account.
func (s *Store) Set(a Account) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.acct = &a
	return nil
}

// Clear forgets the account.
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.acct = nil
	err := os.Remove(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
