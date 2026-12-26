package account

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "account.json")
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get(); ok {
		t.Fatal("signed in from nothing")
	}
	a := Account{URL: "https://x", Email: "a@x", Name: "A", ExpiresAt: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}
	if err := s.Set(a); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", st.Mode())
	}
	r, _ := Load(path)
	if got, ok := r.Get(); !ok || got != a {
		t.Fatalf("%+v", got)
	}
	if err := r.Clear(); err != nil {
		t.Fatal(err)
	}
	if err := r.Clear(); err != nil {
		t.Fatal("second clear:", err)
	}
	e, _ := Load(path)
	if _, ok := e.Get(); ok {
		t.Fatal("still signed in")
	}
}
