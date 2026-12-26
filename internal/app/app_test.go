package app

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/SpaceTent/EnvDesktop/internal/account"
	"github.com/SpaceTent/EnvDesktop/internal/envcrypto"
	"github.com/SpaceTent/EnvDesktop/internal/keystore"
	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
)

const origin = "https://vault.example"

// fakeAPI serves one vault with sealed envelopes to one token.
type fakeAPI struct {
	token     string
	envelopes map[string][]byte
	signedOut bool
}

func (f *fakeAPI) auth(s vaultapi.Session) error {
	if s.Token != f.token || s.Origin != origin {
		return &vaultapi.APIError{Status: 401, Message: "This desktop sign-in has expired or was revoked. Sign in again."}
	}
	return nil
}

func (f *fakeAPI) Vaults(_ context.Context, s vaultapi.Session) ([]vaultapi.Vault, error) {
	if err := f.auth(s); err != nil {
		return nil, err
	}
	return []vaultapi.Vault{{Slug: "acme", Name: "Acme", Role: "admin", CanWrite: true}}, nil
}

func (f *fakeAPI) Secrets(_ context.Context, s vaultapi.Session, vault string) (vaultapi.Listing, error) {
	if err := f.auth(s); err != nil {
		return vaultapi.Listing{}, err
	}
	return vaultapi.Listing{TeamID: "team-1", Vault: vault, Secrets: []vaultapi.Secret{
		{Slug: "staging", Label: "Staging"},
		{Slug: "production", Label: "Production", HasEnvelope: true, CurrentVersion: 2},
	}}, nil
}

func (f *fakeAPI) Envelope(_ context.Context, s vaultapi.Session, vault, secret string) (vaultapi.Envelope, error) {
	if err := f.auth(s); err != nil {
		return vaultapi.Envelope{}, err
	}
	e, ok := f.envelopes[secret]
	if !ok {
		return vaultapi.Envelope{}, &vaultapi.APIError{Status: 404}
	}
	return vaultapi.Envelope{Raw: e, TeamID: "team-1", Version: 2}, nil
}

func (f *fakeAPI) Create(context.Context, vaultapi.Session, string, string, string, []byte) error {
	return nil
}
func (f *fakeAPI) Update(context.Context, vaultapi.Session, string, string, []byte) error { return nil }
func (f *fakeAPI) SignOut(_ context.Context, s vaultapi.Session) error {
	f.signedOut = s.Token == f.token
	return nil
}

func setup(t *testing.T) (*Controller, *fakeAPI, *keystore.Memory, string) {
	t.Helper()
	key, _ := envcrypto.GenerateKey()
	env, err := envcrypto.Seal([]byte("API_URL=https://api\nDB_PASSWORD='p@ss'\n"), key, "team-1", "production")
	if err != nil {
		t.Fatal(err)
	}
	api := &fakeAPI{token: "evd_ok", envelopes: map[string][]byte{"production": env}}
	acct, _ := account.Load(filepath.Join(t.TempDir(), "account.json"))
	keys := keystore.NewMemory()
	c := &Controller{API: api, Keys: keys, Account: acct, Device: "Test Mac",
		SignIn: func(_ context.Context, o, device string) (vaultapi.Token, error) {
			if o != origin || device != "Test Mac" {
				return vaultapi.Token{}, errors.New("unexpected sign-in")
			}
			return vaultapi.Token{Token: "evd_ok", ExpiresAt: time.Now().Add(time.Hour), User: vaultapi.User{Email: "ada@example.com", Name: "Ada"}}, nil
		}}
	return c, api, keys, key
}

func TestFlow(t *testing.T) {
	c, api, keys, key := setup(t)
	ctx := context.Background()

	if _, ok := c.Current(); ok {
		t.Fatal("signed in before login")
	}
	if _, err := c.Vaults(ctx); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("vaults signed out: %v", err)
	}
	if _, err := c.Login(ctx, "http://vault.example"); err == nil {
		t.Fatal("accepted plain http")
	}
	a, err := c.Login(ctx, origin+"/")
	if err != nil || a.Email != "ada@example.com" || a.URL != origin {
		t.Fatalf("login %+v %v", a, err)
	}
	if _, ok := c.Current(); !ok {
		t.Fatal("not signed in after login")
	}

	vs, err := c.Vaults(ctx)
	if err != nil || len(vs) != 1 || vs[0].Slug != "acme" || !vs[0].CanWrite {
		t.Fatalf("vaults %+v %v", vs, err)
	}
	secrets, err := c.Secrets(ctx, "acme")
	if err != nil || len(secrets) != 2 || secrets[0].Slug != "production" || secrets[0].HasKey || secrets[0].Version != 2 {
		t.Fatalf("%+v %v", secrets, err)
	}

	if _, err := c.Open(ctx, "acme", "production"); !errors.Is(err, ErrNeedKey) {
		t.Fatalf("open without key: %v", err)
	}
	wrong, _ := envcrypto.GenerateKey()
	if err := c.SaveKey(ctx, "acme", "production", wrong); !errors.Is(err, envcrypto.ErrWrongKey) {
		t.Fatalf("wrong key: %v", err)
	}
	if err := c.SaveKey(ctx, "acme", "production", "not-a-key"); !errors.Is(err, envcrypto.ErrInvalidKey) {
		t.Fatalf("invalid key: %v", err)
	}
	if err := c.SaveKey(ctx, "acme", "production", key); err != nil {
		t.Fatal(err)
	}
	doc, err := c.Open(ctx, "acme", "production")
	if err != nil || !doc.IsEnv || len(doc.Vars) != 2 || doc.Vars[1].Value != "'p@ss'" || doc.Version != 2 {
		t.Fatalf("%+v %v", doc, err)
	}
	if err := c.SaveKey(ctx, "acme", "staging", key); !errors.Is(err, ErrNoEnvelope) {
		t.Fatalf("empty secret: %v", err)
	}

	if err := c.Logout(ctx); err != nil {
		t.Fatal(err)
	}
	if !api.signedOut {
		t.Fatal("server session not revoked")
	}
	if _, ok := c.Current(); ok || len(keys.Accounts("session|")) != 0 {
		t.Fatal("still signed in after logout")
	}
	if len(keys.Accounts("key|")) != 1 {
		t.Fatal("logout must keep secret keys")
	}
}

func TestRevokedTokenSignsOut(t *testing.T) {
	c, api, keys, _ := setup(t)
	ctx := context.Background()
	if _, err := c.Login(ctx, origin); err != nil {
		t.Fatal(err)
	}
	api.token = "evd_rotated"
	if _, err := c.Vaults(ctx); !errors.Is(err, ErrSignedOut) {
		t.Fatalf("got %v", err)
	}
	if _, ok := c.Current(); ok || len(keys.Accounts("session|")) != 0 {
		t.Fatal("dead token kept")
	}
}

func TestExpired(t *testing.T) {
	c, _, _, _ := setup(t)
	_, _ = c.Login(context.Background(), origin)
	if c.Expired(time.Now()) || !c.Expired(time.Now().Add(2*time.Hour)) {
		t.Fatal("expiry check wrong")
	}
}
