// Package app is EnvDesktop's controller: it joins the EnvVault desktop API,
// the keystore and local decryption, and knows nothing about the window.
//
// Plaintext exists only in the Document a caller asked for. The session
// token and keys are read from the keystore when needed and not cached here.
package app

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SpaceTent/EnvDesktop/internal/account"
	"github.com/SpaceTent/EnvDesktop/internal/envcrypto"
	"github.com/SpaceTent/EnvDesktop/internal/envdoc"
	"github.com/SpaceTent/EnvDesktop/internal/keystore"
	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
)

// ErrNeedKey means the secret's decryption key is not in the keystore.
var ErrNeedKey = errors.New("this Mac does not have the key for this secret yet")

// ErrNoEnvelope means the secret exists but nothing has been encrypted into it.
var ErrNoEnvelope = errors.New("this secret has no encrypted file yet")

// ErrSignedOut means there is no usable session: sign in again.
var ErrSignedOut = errors.New("signed out of EnvVault")

// API is the subset of the EnvVault desktop API the controller uses.
type API interface {
	Vaults(ctx context.Context, s vaultapi.Session) ([]vaultapi.Vault, error)
	Secrets(ctx context.Context, s vaultapi.Session, vault string) (vaultapi.Listing, error)
	Envelope(ctx context.Context, s vaultapi.Session, vault, secret string) (vaultapi.Envelope, error)
	Create(ctx context.Context, s vaultapi.Session, vault, secret, label string, envelope []byte) error
	Update(ctx context.Context, s vaultapi.Session, vault, secret string, envelope []byte) error
	SignOut(ctx context.Context, s vaultapi.Session) error
}

// SignInFunc runs the browser sign-in and returns the issued token.
type SignInFunc func(ctx context.Context, origin, deviceName string) (vaultapi.Token, error)

// Controller is safe for concurrent use.
type Controller struct {
	API     API
	Keys    keystore.Store
	Account *account.Store
	SignIn  SignInFunc
	Device  string
}

// Vault is a row in the sidebar.
type Vault struct {
	Slug     string
	Name     string
	Role     string
	CanWrite bool
}

// Secret is a row in a vault's secret list.
type Secret struct {
	ID          string // vault slug + "/" + secret slug, unique across vaults
	Vault       string
	Slug        string
	Label       string
	HasEnvelope bool
	HasKey      bool
	Version     int
	UpdatedAt   string
}

// Document is a decrypted secret.
type Document struct {
	Vault   string
	Slug    string
	Version int
	Raw     string
	Vars    []envdoc.Var
	IsEnv   bool
}

// Current returns the signed-in account, if there is one with a token.
func (c *Controller) Current() (account.Account, bool) {
	a, ok := c.Account.Get()
	if !ok {
		return a, false
	}
	if _, err := c.Keys.Get(keystore.SessionAccount(a.URL)); err != nil {
		return a, false
	}
	return a, true
}

// Login runs the browser sign-in against origin and stores the session.
func (c *Controller) Login(ctx context.Context, origin string) (account.Account, error) {
	origin, err := vaultapi.CheckOrigin(origin)
	if err != nil {
		return account.Account{}, err
	}
	tok, err := c.SignIn(ctx, origin, c.Device)
	if err != nil {
		return account.Account{}, err
	}
	if err := c.Keys.Set(keystore.SessionAccount(origin), tok.Token); err != nil {
		return account.Account{}, fmt.Errorf("saving the sign-in to the Keychain failed: %w", err)
	}
	a := account.Account{URL: origin, Email: tok.User.Email, Name: tok.User.Name, ExpiresAt: tok.ExpiresAt}
	if err := c.Account.Set(a); err != nil {
		return account.Account{}, err
	}
	return a, nil
}

// Logout revokes the session on the server if it can, then forgets it here.
// Keys saved for secrets stay in the Keychain: a lost key cannot be recovered.
func (c *Controller) Logout(ctx context.Context) error {
	a, ok := c.Account.Get()
	if !ok {
		return nil
	}
	if token, err := c.Keys.Get(keystore.SessionAccount(a.URL)); err == nil {
		_ = c.API.SignOut(ctx, vaultapi.Session{Origin: a.URL, Token: token})
	}
	_ = c.Keys.Delete(keystore.SessionAccount(a.URL))
	return c.Account.Clear()
}

func (c *Controller) session() (account.Account, vaultapi.Session, error) {
	a, ok := c.Account.Get()
	if !ok {
		return a, vaultapi.Session{}, ErrSignedOut
	}
	token, err := c.Keys.Get(keystore.SessionAccount(a.URL))
	if err != nil {
		return a, vaultapi.Session{}, ErrSignedOut
	}
	return a, vaultapi.Session{Origin: a.URL, Token: token}, nil
}

// signedOut turns a 401 into ErrSignedOut and forgets the dead token, so the
// window returns to the sign-in screen.
func (c *Controller) signedOut(a account.Account, err error) error {
	if vaultapi.IsStatus(err, 401) {
		_ = c.Keys.Delete(keystore.SessionAccount(a.URL))
		return fmt.Errorf("%w: %v", ErrSignedOut, err)
	}
	return err
}

// Vaults lists the vaults the account belongs to.
func (c *Controller) Vaults(ctx context.Context) ([]Vault, error) {
	a, s, err := c.session()
	if err != nil {
		return nil, err
	}
	vs, err := c.API.Vaults(ctx, s)
	if err != nil {
		return nil, c.signedOut(a, err)
	}
	out := make([]Vault, 0, len(vs))
	for _, v := range vs {
		out = append(out, Vault{Slug: v.Slug, Name: v.Name, Role: v.Role, CanWrite: v.CanWrite})
	}
	return out, nil
}

// Secrets lists a vault's secrets, sorted by slug, noting which have a key
// on this Mac.
func (c *Controller) Secrets(ctx context.Context, vault string) ([]Secret, error) {
	a, s, err := c.session()
	if err != nil {
		return nil, err
	}
	listing, err := c.API.Secrets(ctx, s, vault)
	if err != nil {
		return nil, c.signedOut(a, err)
	}
	out := make([]Secret, 0, len(listing.Secrets))
	for _, x := range listing.Secrets {
		_, kerr := c.Keys.Get(keystore.KeyAccount(a.URL, vault, x.Slug))
		out = append(out, Secret{
			ID:          vault + "/" + x.Slug,
			Vault:       vault,
			Slug:        x.Slug,
			Label:       x.Label,
			HasEnvelope: x.HasEnvelope,
			HasKey:      kerr == nil,
			Version:     x.CurrentVersion,
			UpdatedAt:   x.UpdatedAt,
		})
	}
	slices.SortFunc(out, func(a, b Secret) int { return strings.Compare(a.Slug, b.Slug) })
	return out, nil
}

func (c *Controller) decrypt(ctx context.Context, a account.Account, s vaultapi.Session, vault, slug, key string) ([]byte, int, error) {
	env, err := c.API.Envelope(ctx, s, vault, slug)
	if vaultapi.IsStatus(err, 404) {
		return nil, 0, ErrNoEnvelope
	}
	if err != nil {
		return nil, 0, c.signedOut(a, err)
	}
	plain, err := envcrypto.Open(env.Raw, key, env.TeamID, slug)
	return plain, env.Version, err
}

// Open fetches and decrypts a secret with the key stored for it.
func (c *Controller) Open(ctx context.Context, vault, slug string) (Document, error) {
	a, s, err := c.session()
	if err != nil {
		return Document{}, err
	}
	key, err := c.Keys.Get(keystore.KeyAccount(a.URL, vault, slug))
	if err != nil {
		return Document{}, ErrNeedKey
	}
	plain, version, err := c.decrypt(ctx, a, s, vault, slug, key)
	if err != nil {
		return Document{}, err
	}
	defer envcrypto.Zero(plain)
	doc := Document{Vault: vault, Slug: slug, Version: version, Raw: string(plain)}
	doc.Vars, doc.IsEnv = envdoc.Parse(plain)
	return doc, nil
}

// SaveKey proves key opens the secret, then stores it in the keystore.
func (c *Controller) SaveKey(ctx context.Context, vault, slug, key string) error {
	key = strings.TrimSpace(key)
	if !envcrypto.ValidKey(key) {
		return envcrypto.ErrInvalidKey
	}
	a, s, err := c.session()
	if err != nil {
		return err
	}
	plain, _, err := c.decrypt(ctx, a, s, vault, slug, key)
	if err != nil {
		return err
	}
	envcrypto.Zero(plain)
	return c.Keys.Set(keystore.KeyAccount(a.URL, vault, slug), key)
}

// ForgetKey removes a secret's key from the keystore.
func (c *Controller) ForgetKey(vault, slug string) error {
	a, ok := c.Account.Get()
	if !ok {
		return nil
	}
	return c.Keys.Delete(keystore.KeyAccount(a.URL, vault, slug))
}

// Expired reports whether the stored session has passed its expiry.
func (c *Controller) Expired(now time.Time) bool {
	a, ok := c.Account.Get()
	return ok && !a.ExpiresAt.IsZero() && now.After(a.ExpiresAt)
}
