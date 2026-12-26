// Command envdesktop is the EnvVault desktop client: it lists your vaults and
// secrets and decrypts them on this Mac, with keys kept in the Keychain.
package main

import (
	"context"
	"log"
	"os"
	"strings"

	"github.com/SpaceTent/EnvDesktop/internal/account"
	"github.com/SpaceTent/EnvDesktop/internal/app"
	"github.com/SpaceTent/EnvDesktop/internal/demo"
	"github.com/SpaceTent/EnvDesktop/internal/desktopauth"
	"github.com/SpaceTent/EnvDesktop/internal/deviceauth"
	"github.com/SpaceTent/EnvDesktop/internal/keystore"
	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/fluidui"
	"github.com/wailsapp/wails/v3/pkg/fluidui/skins"
	"github.com/wailsapp/wails/v3/pkg/fluidui/window"
)

// brandTheme uses EnvVault's colours: Electric Blue in light mode and Vault
// Cyan on the dark surface, as in the brand guidelines.
const brandTheme = `{
	"extends": "borealis",
	"tokens": { "primary": "#087EF5", "ring": "{primary}" },
	"dark": { "primary": "#08DFF1", "primaryForeground": "#0B1016", "background": "#0B1016", "card": "#111820", "border": "#2B3947" }
}`

// deviceName labels this Mac on EnvVault's Desktop devices page.
func deviceName() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return strings.TrimSuffix(h, ".local")
	}
	return "Mac"
}

func controller(browser func(string) error) (*app.Controller, deviceauth.Authenticator, bool) {
	if os.Getenv("ENVDESKTOP_DEMO") == "1" {
		ctl, err := demo.New()
		if err != nil {
			log.Fatal(err)
		}
		return ctl, deviceauth.None, true
	}
	path, err := account.DefaultPath()
	if err != nil {
		log.Fatal(err)
	}
	acct, err := account.Load(path)
	if err != nil {
		log.Fatal(err)
	}
	api := vaultapi.New()
	flow := desktopauth.Flow{API: api, Open: browser}
	ctl := &app.Controller{API: api, Keys: keystore.Default(), Account: acct, SignIn: flow.SignIn, Device: deviceName()}
	return ctl, deviceauth.Default(), false
}

func main() {
	app := application.New(application.Options{
		Name: "EnvDesktop",
		Mac:  application.MacOptions{ApplicationShouldTerminateAfterLastWindowClosed: true},
	})
	ctl, auth, isDemo := controller(app.Browser.OpenURL)
	d := newDesk(ctl, auth)
	if isDemo {
		// Demo data is fictitious, so start signed in and unlocked, unless
		// ENVDESKTOP_DEMO_SIGNED_OUT=1 asks for the sign-in screen.
		if os.Getenv("ENVDESKTOP_DEMO_SIGNED_OUT") == "1" {
			_ = ctl.Logout(context.Background())
			d.toSignIn("")
			d.signInForm.Set(signInForm{URL: demo.Origin})
		} else {
			d.unlocked.Set(true)
			if err := d.reloadVaults(""); err != nil {
				log.Fatal(err)
			}
		}
		want := os.Getenv("ENVDESKTOP_DEMO_OPEN")
		if want == "" {
			want = "production"
		}
		for _, s := range d.secretRows.Get() {
			if s.Slug == want {
				d.current.Set(s)
				_ = d.openSecret(s)
			}
		}
	}
	go d.watchIdle()

	theme, err := skins.ParseTheme("envvault", []byte(brandTheme))
	if err != nil {
		log.Fatal(err)
	}

	app.KeyBinding.Add("CmdOrCtrl+L", func(application.Window) { d.lock() })
	app.KeyBinding.Add("CmdOrCtrl+F", func(application.Window) {
		if d.ui != nil {
			d.ui.Post(func() { _ = d.ui.Focus(searchField) })
		}
	})

	app.Window.NewFluidUIWindow(application.FluidUIWindowOptions{
		Title: "EnvDesktop", Width: 1120, Height: 720, MinWidth: 900, MinHeight: 520,
		BackgroundType: application.BackgroundTypeTranslucent,
		Mac: application.MacWindow{
			Backdrop: application.MacBackdropTranslucent,
			TitleBar: application.MacTitleBarHiddenInset,
		},
		Windows: application.WindowsWindow{BackdropType: application.Mica},
		Content: window.Content(d.content,
			window.Theme(theme),
			window.FontSmoothing(fluidui.FontSmoothingMacOS),
			window.WithView(func(v *window.View) {
				d.ui = v.UI
				prev := v.UI.OnEvent
				v.UI.OnEvent = func(e fluidui.Event) {
					d.touch()
					if prev != nil {
						prev(e)
					}
				}
			}),
		),
	})
	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
