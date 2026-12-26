// Package demo provides an in-memory EnvVault with sample vaults, for
// screenshots and UI work (ENVDESKTOP_DEMO=1). It never contacts a server
// and never touches the Keychain. All names and values are fictitious.
package demo

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/SpaceTent/EnvDesktop/internal/account"
	"github.com/SpaceTent/EnvDesktop/internal/app"
	"github.com/SpaceTent/EnvDesktop/internal/envcrypto"
	"github.com/SpaceTent/EnvDesktop/internal/keystore"
	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
)

// Origin is the demo server's address.
const Origin = "https://demo.envvault.invalid"

const token = "evd_demo_session"

type vault struct {
	name, team, role string
	secrets          []vaultapi.Secret
	env              map[string][]byte
}

// API is an in-memory EnvVault desktop API.
type API struct {
	mu     sync.Mutex
	order  []string
	vaults map[string]*vault
	token  string
}

func (a *API) get(s vaultapi.Session, slug string) (*vault, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.Token != a.token || a.token == "" {
		return nil, &vaultapi.APIError{Status: 401, Message: "This desktop sign-in has expired or was revoked. Sign in again."}
	}
	if slug == "" {
		return nil, nil
	}
	v, ok := a.vaults[slug]
	if !ok {
		return nil, &vaultapi.APIError{Status: 404, Message: "Vault not found."}
	}
	return v, nil
}

func (a *API) Vaults(_ context.Context, s vaultapi.Session) ([]vaultapi.Vault, error) {
	if _, err := a.get(s, ""); err != nil {
		return nil, err
	}
	out := []vaultapi.Vault{}
	for _, slug := range a.order {
		v := a.vaults[slug]
		out = append(out, vaultapi.Vault{Slug: slug, Name: v.name, TeamID: v.team, Role: v.role, CanWrite: v.role != "member"})
	}
	return out, nil
}

func (a *API) Secrets(_ context.Context, s vaultapi.Session, slug string) (vaultapi.Listing, error) {
	v, err := a.get(s, slug)
	if err != nil {
		return vaultapi.Listing{}, err
	}
	return vaultapi.Listing{TeamID: v.team, Vault: slug, Name: v.name, Role: v.role, CanWrite: v.role != "member", Secrets: v.secrets}, nil
}

func (a *API) Envelope(_ context.Context, s vaultapi.Session, slug, secret string) (vaultapi.Envelope, error) {
	v, err := a.get(s, slug)
	if err != nil {
		return vaultapi.Envelope{}, err
	}
	e, ok := v.env[secret]
	if !ok {
		return vaultapi.Envelope{}, &vaultapi.APIError{Status: 404, Message: "This secret has no encrypted file yet."}
	}
	return vaultapi.Envelope{Raw: e, TeamID: v.team, Version: 1}, nil
}

func (a *API) Create(_ context.Context, s vaultapi.Session, slug, secret, label string, e []byte) error {
	v, err := a.get(s, slug)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	v.secrets = append(v.secrets, vaultapi.Secret{Slug: secret, Label: label, HasEnvelope: true, CurrentVersion: 1})
	v.env[secret] = e
	return nil
}

func (a *API) Update(_ context.Context, s vaultapi.Session, slug, secret string, e []byte) error {
	v, err := a.get(s, slug)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	v.env[secret] = e
	return nil
}

func (a *API) SignOut(_ context.Context, s vaultapi.Session) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if s.Token == a.token {
		a.token = ""
	}
	return nil
}

type sample struct {
	slug, label, body string
	keyed             bool
}

// SignIn stands in for the browser: it issues the demo session at once.
func (a *API) SignIn(_ context.Context, origin, device string) (vaultapi.Token, error) {
	if origin != Origin {
		return vaultapi.Token{}, &vaultapi.APIError{Status: 400, Message: "The demo signs in to " + Origin + " only."}
	}
	a.mu.Lock()
	a.token = token
	a.mu.Unlock()
	return vaultapi.Token{Token: token, ExpiresAt: time.Now().Add(90 * 24 * time.Hour), User: vaultapi.User{Email: "ada@example.com", Name: "Ada Lovelace"}}, nil
}

// New returns a controller over sample data, already signed in. Keys for
// most secrets are already "on this Mac"; some are not, to show the prompt.
func New() (*app.Controller, error) {
	dir, err := os.MkdirTemp("", "envdesktop-demo-")
	if err != nil {
		return nil, err
	}
	acct, err := account.Load(filepath.Join(dir, "account.json"))
	if err != nil {
		return nil, err
	}
	keys := keystore.NewMemory()
	api := &API{vaults: map[string]*vault{}}
	add := func(name, slug, team, role string, samples []sample) error {
		v := &vault{name: name, team: team, role: role, env: map[string][]byte{}}
		for _, s := range samples {
			v.secrets = append(v.secrets, vaultapi.Secret{Slug: s.slug, Label: s.label, HasEnvelope: s.body != "", CurrentVersion: map[bool]int{true: 1}[s.body != ""]})
			if s.body == "" {
				continue
			}
			key, err := envcrypto.GenerateKey()
			if err != nil {
				return err
			}
			if v.env[s.slug], err = envcrypto.Seal([]byte(s.body), key, team, s.slug); err != nil {
				return err
			}
			if s.keyed {
				_ = keys.Set(keystore.KeyAccount(Origin, slug, s.slug), key)
			}
		}
		api.order = append(api.order, slug)
		api.vaults[slug] = v
		return nil
	}
	if err := add("My Vault", "my-vault", "demo-team-1", "owner", []sample{
		{"production", "Production", "# Payments API\nAPI_URL=https://api.example.com\nDATABASE_URL=postgres://app:Zp4q-81vX@db.internal:5432/app\nSTRIPE_SECRET_KEY=sk_live_demo_51HxQv2\nSESSION_SECRET=8f1c0e7b5d2a4c69\nLOG_LEVEL=info\n", true},
		{"staging", "Staging", "API_URL=https://staging.example.com\nDATABASE_URL=postgres://app:staging@db.staging:5432/app\nLOG_LEVEL=debug\n", true},
		{"development", "Development", "API_URL=http://localhost:8080\nDATABASE_URL=postgres://localhost/app_dev\n", false},
		{"nginx-conf", "Production", "server {\n  listen 443 ssl;\n  server_name example.com;\n}\n", true},
		{"ci", "Custom", "", false},
	}); err != nil {
		return nil, err
	}
	if err := add("Acme Platform", "acme-platform", "demo-team-2", "member", []sample{
		{"billing-service", "Production", "BILLING_DB=postgres://billing:demo@db/billing\nWEBHOOK_SECRET=whsec_demo_9a8b7c\n", true},
		{"search-service", "Staging", "OPENSEARCH_URL=https://search.staging.example.com\n", true},
	}); err != nil {
		return nil, err
	}
	ctl := &app.Controller{API: api, Keys: keys, Account: acct, SignIn: api.SignIn, Device: "Demo Mac"}
	if _, err := ctl.Login(context.Background(), Origin); err != nil {
		return nil, err
	}
	return ctl, nil
}
