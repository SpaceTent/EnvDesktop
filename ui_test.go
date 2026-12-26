package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/SpaceTent/EnvDesktop/internal/app"
	"github.com/SpaceTent/EnvDesktop/internal/demo"
	"github.com/SpaceTent/EnvDesktop/internal/deviceauth"
	"github.com/SpaceTent/EnvDesktop/internal/envcrypto"
	"github.com/SpaceTent/EnvDesktop/internal/keystore"
	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
	"github.com/wailsapp/wails/v3/pkg/fluidui"
)

func demoDesk(t *testing.T, auth deviceauth.Authenticator) *desk {
	t.Helper()
	ctl, err := demo.New()
	if err != nil {
		t.Fatal(err)
	}
	return newDesk(ctl, auth)
}

// TestContentMounts builds the whole window headlessly, which fails on any
// binding a control cannot take or a repeated ID.
func TestContentMounts(t *testing.T) {
	d := demoDesk(t, deviceauth.None)
	ui := fluidui.NewUI()
	if err := ui.AddTree(d.content()); err != nil {
		t.Fatal(err)
	}
	if err := ui.Layout(fluidui.Rect{W: 1120, H: 720}); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{unlockButton, signInButton, serverField, vaultList, secretList, searchField, varList, keyInput, signOutDialog, signOutButton} {
		if _, ok := ui.Lookup(id); !ok {
			t.Errorf("widget %q missing", id)
		}
	}
}

func secretBySlug(t *testing.T, d *desk, slug string) app.Secret {
	t.Helper()
	for _, s := range d.secretRows.Get() {
		if s.Slug == slug {
			return s
		}
	}
	t.Fatalf("no secret %q", slug)
	return app.Secret{}
}

func TestDeskFlow(t *testing.T) {
	d := demoDesk(t, deviceauth.None)

	if err := d.unlock(); err != nil {
		t.Fatal(err)
	}
	if !d.signedIn.Get() || d.who.Get() != "Ada Lovelace" {
		t.Fatalf("demo should start signed in: %v %q", d.signedIn.Get(), d.who.Get())
	}
	if !d.unlocked.Get() || d.currentVault.Get().Name != "My Vault" || len(d.secretRows.Get()) != 5 {
		t.Fatalf("after unlock: %v %q %d", d.unlocked.Get(), d.currentVault.Get().Name, len(d.secretRows.Get()))
	}

	prod := secretBySlug(t, d, "production")
	d.current.Set(prod)
	if err := d.openSecret(prod); err != nil {
		t.Fatal(err)
	}
	if d.mode.Get() != modeEnv || len(d.vars.Get()) != 5 {
		t.Fatalf("mode %s vars %d", d.mode.Get(), len(d.vars.Get()))
	}
	first := d.vars.Get()[0]
	if first.Revealed || first.Key != "API_URL" {
		t.Fatalf("first row %+v", first)
	}
	d.toggleReveal(first.ID)
	if !d.vars.Get()[0].Revealed || d.vars.Get()[1].Revealed {
		t.Fatal("reveal toggled the wrong rows")
	}
	if ex := d.exports(); !strings.Contains(ex, "export API_URL='https://api.example.com'\n") || strings.Count(ex, "export ") != 5 {
		t.Fatalf("exports:\n%s", ex)
	}

	raw := secretBySlug(t, d, "nginx-conf")
	if err := d.openSecret(raw); err != nil {
		t.Fatal(err)
	}
	if d.mode.Get() != modeRaw || !strings.Contains(d.raw.Get(), "server_name") || d.rawRevealed.Get() || len(d.vars.Get()) != 0 {
		t.Fatalf("raw: mode %s", d.mode.Get())
	}

	dev := secretBySlug(t, d, "development")
	d.current.Set(dev)
	if err := d.openSecret(dev); err != nil || d.mode.Get() != modeNeedKey {
		t.Fatalf("development: %s %v", d.mode.Get(), err)
	}
	wrong, _ := envcrypto.GenerateKey()
	var fe *fluidui.FieldError
	if err := d.saveKey(wrong); !errors.As(err, &fe) || fe.Field != keyInput || !strings.Contains(fe.Message, "does not open") {
		t.Fatalf("wrong key: %v", err)
	}

	ci := secretBySlug(t, d, "ci")
	if err := d.openSecret(ci); err != nil || d.mode.Get() != modeEmpty {
		t.Fatalf("ci: %s %v", d.mode.Get(), err)
	}

	d.current.Set(prod)
	_ = d.openSecret(prod)
	d.lock()
	if d.unlocked.Get() || len(d.vars.Get()) != 0 || d.raw.Get() != "" || len(d.secretRows.Get()) != 0 || d.mode.Get() != modeNone {
		t.Fatal("lock left decrypted state behind")
	}
}

func TestUnlockCancelledStaysLocked(t *testing.T) {
	d := demoDesk(t, deviceauth.Func(func(string) error { return deviceauth.ErrCancelled }))
	if err := d.unlock(); err != nil {
		t.Fatalf("cancel should not be an error: %v", err)
	}
	if d.unlocked.Get() {
		t.Fatal("unlocked without authentication")
	}
	d = demoDesk(t, deviceauth.Func(func(string) error { return errors.New("no") }))
	if err := d.unlock(); err == nil || d.unlocked.Get() {
		t.Fatal("failed authentication unlocked")
	}
}

func TestForgetKey(t *testing.T) {
	d := demoDesk(t, deviceauth.None)
	_ = d.unlock()
	s := secretBySlug(t, d, "staging")
	d.current.Set(s)
	_ = d.openSecret(s)
	if err := d.forgetKey(); err != nil {
		t.Fatal(err)
	}
	if d.mode.Get() != modeNeedKey || secretBySlug(t, d, "staging").HasKey || len(d.vars.Get()) != 0 {
		t.Fatal("forget key did not clear state")
	}
}

func TestReadOnlyVault(t *testing.T) {
	d := demoDesk(t, deviceauth.None)
	_ = d.unlock()
	var acme app.Vault
	for _, v := range d.vaultRows.Get() {
		if v.Slug == "acme-platform" {
			acme = v
		}
	}
	if acme.CanWrite || roleText(acme) != "Member  ·  read only" {
		t.Fatalf("acme %+v %q", acme, roleText(acme))
	}
	if err := d.loadSecrets(acme); err != nil || len(d.secretRows.Get()) != 2 {
		t.Fatalf("acme secrets: %v %d", err, len(d.secretRows.Get()))
	}
}

func TestSignOutAndBackIn(t *testing.T) {
	d := demoDesk(t, deviceauth.None)
	_ = d.unlock()
	if err := d.signOut(); err != nil {
		t.Fatal(err)
	}
	if d.signedIn.Get() || d.unlocked.Get() || len(d.vaultRows.Get()) != 0 || d.who.Get() != "" {
		t.Fatal("sign out left state behind")
	}
	d.signInForm.Set(signInForm{URL: demo.Origin})
	if err := d.signIn(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !d.signedIn.Get() || !d.unlocked.Get() || len(d.vaultRows.Get()) != 2 || d.signInMsg.Get() != "" {
		t.Fatalf("after sign-in: %v %v %d %q", d.signedIn.Get(), d.unlocked.Get(), len(d.vaultRows.Get()), d.signInMsg.Get())
	}
	// Keys survive signing out.
	prod := secretBySlug(t, d, "production")
	if !prod.HasKey {
		t.Fatal("key lost on sign out")
	}
}

func TestSignInFailureShowsReason(t *testing.T) {
	d := demoDesk(t, deviceauth.None)
	_ = d.signOut()
	d.signInForm.Set(signInForm{URL: "http://vault.example"})
	if err := d.signIn(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if d.signedIn.Get() || !strings.Contains(d.signInMsg.Get(), "https") {
		t.Fatalf("msg %q", d.signInMsg.Get())
	}
}

func TestRevokedSessionReturnsToSignIn(t *testing.T) {
	d := demoDesk(t, deviceauth.None)
	_ = d.unlock()
	// Revoke on the "server" only, as the Devices page in EnvVault does.
	_ = d.ctl.API.SignOut(context.Background(), sessionOf(t, d))
	if err := d.refresh(); err != nil {
		t.Fatal(err)
	}
	if d.signedIn.Get() || !strings.Contains(d.signInMsg.Get(), "Sign in again") {
		t.Fatalf("signed in %v msg %q", d.signedIn.Get(), d.signInMsg.Get())
	}
}

func sessionOf(t *testing.T, d *desk) vaultapi.Session {
	t.Helper()
	a, _ := d.ctl.Account.Get()
	token, err := d.ctl.Keys.Get(keystore.SessionAccount(a.URL))
	if err != nil {
		t.Fatal(err)
	}
	return vaultapi.Session{Origin: a.URL, Token: token}
}
