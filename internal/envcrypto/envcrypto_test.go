package envcrypto

import (
	"errors"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidKey(key) {
		t.Fatalf("generated key is not valid")
	}
	plain := []byte("A=1\nB=two\n")
	env, err := Seal(plain, key, "team-1", "production")
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(env, key, "team-1", "production")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(plain) {
		t.Fatalf("got %q", got)
	}
}

func TestOpenRejectsSubstitutionAndWrongKey(t *testing.T) {
	key, _ := GenerateKey()
	other, _ := GenerateKey()
	env, err := Seal([]byte("A=1"), key, "team-1", "production")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(env, key, "team-1", "staging"); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("secret substitution: got %v", err)
	}
	if _, err := Open(env, key, "team-2", "production"); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("team substitution: got %v", err)
	}
	if _, err := Open(env, other, "team-1", "production"); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("wrong key: got %v", err)
	}
}

func TestSealRejectsBadInput(t *testing.T) {
	if _, err := Seal([]byte("x"), "short", "t", "s"); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("got %v", err)
	}
	key, _ := GenerateKey()
	if _, err := Seal([]byte("x"), key, "", "s"); err == nil {
		t.Fatal("expected error for empty team")
	}
}

func TestZero(t *testing.T) {
	b := []byte("secret")
	Zero(b)
	for _, c := range b {
		if c != 0 {
			t.Fatal("not zeroed")
		}
	}
}
