package keystore

import (
	"errors"
	"testing"
)

func TestMemory(t *testing.T) {
	s := NewMemory()
	if _, err := s.Get("a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
	_ = s.Set("a", "1")
	_ = s.Set("a", "2")
	if v, _ := s.Get("a"); v != "2" {
		t.Fatalf("got %q", v)
	}
	_ = s.Delete("a")
	if _, err := s.Get("a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v", err)
	}
}

func TestAccountNamesDistinct(t *testing.T) {
	if SessionAccount("https://x") == KeyAccount("https://x", "", "") {
		t.Fatal("token and key accounts collide")
	}
}
