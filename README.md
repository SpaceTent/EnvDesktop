# EnvDesktop

A macOS desktop client for [EnvVault](https://www.envvault.net), in the spirit of the
1Password app: sign in once, unlock with Touch ID, browse your vaults and secrets, and reveal or copy
values. Secrets are decrypted on this Mac with EnvSetter's `envvaultclient`; keys never
leave it.

Built with Wails v3 and FluidUI (experimental): the whole interface is Go, drawn on the
GPU, with no web frontend.

## How it works

- **Sign in**: *Sign in with browser* opens EnvVault's `/desktop/authorize` page, where
  you sign in with Google as usual and press *Allow*. EnvVault returns a one-time code to
  a listener on `127.0.0.1`, and EnvDesktop exchanges it, with a PKCE verifier, for an
  `evd_` desktop token (RFC 8252). The token is kept in the login Keychain (this device
  only, never synced) and lasts 90 days. `account.json` in
  `~/Library/Application Support/EnvDesktop/` holds the server, name and email only.
  *Sign out* revokes the token in EnvVault; so does *Sign out* on EnvVault's
  **Desktop devices** page, after which EnvDesktop returns to the sign-in screen.
- **Unlock**: once signed in, the window opens locked. Touch ID (or the Mac password) unlocks it, through
  LocalAuthentication. It locks again after 5 minutes idle, or with ⌘L.
- **Vaults**: every vault you belong to is listed, with your role. Members are read only.
- **Keys**: the first time you open a secret, paste its decryption key. EnvDesktop proves
  it opens the secret, then keeps it in the Keychain. Keys are never sent to EnvVault and
  stay in the Keychain when you sign out.
- **Values**: masked until revealed. *Copy* puts a value on the clipboard and clears it
  after 30 seconds. *Copy as exports* copies the whole file as shell `export` lines.
  Files that are not `KEY=value` are shown whole, hidden until revealed.

## Layout

- `main.go`, `ui.go`: the window, its state and actions.
- `internal/app`: the controller (sign in and out, list, open, save key). No UI code.
- `internal/desktopauth`: the browser sign-in (loopback listener, PKCE, state check).
- `internal/vaultapi`: EnvVault's `/v1/desktop` client. Token in the header only;
  plain http only for localhost.
- `internal/account`: `account.json`, the signed-in server and person.
- `internal/envcrypto`: open (from EnvSetter) and seal (for writes) v1 envelopes.
- `internal/keystore`: Keychain storage for the session token and keys.
- `internal/deviceauth`: Touch ID / password check.
- `internal/demo`: an in-memory EnvVault with fictitious data.

## Demo mode

```sh
ENVDESKTOP_DEMO=1 wails3 dev
ENVDESKTOP_DEMO=1 wails3 shot --dark
ENVDESKTOP_DEMO=1 ENVDESKTOP_DEMO_OPEN=development wails3 shot   # the key prompt
ENVDESKTOP_DEMO=1 ENVDESKTOP_DEMO_SIGNED_OUT=1 wails3 shot       # the sign-in screen
```

Demo mode uses sample vaults in memory and signs in without a browser. It never contacts a server or the Keychain.

## Sign in to a local EnvVault

Run EnvVault on `http://localhost:8080` (plain http is accepted only for loopback), start
EnvDesktop with `wails3 dev`, and enter `http://localhost:8080` as the server. EnvVault
must include the desktop sign-in routes (`/desktop/authorize`, `/v1/desktop`).

## Test

```sh
go test ./...
ENVDESKTOP_KEYCHAIN_TEST=1 go test ./internal/keystore/   # one throwaway Keychain item
```

## Run

```sh
wails3 dev
```

Save a `.go` file and the application rebuilds and restarts.

## See it without a window

```sh
wails3 shot
```

This draws the first window to `shot.png`. Add `--dark`, `--width`, `--height` or `--out`.

## Let an agent use it

```sh
WAILS_FLUIDUI_MCP=127.0.0.1:8765 wails3 dev
```

In PowerShell on Windows:

```powershell
$env:WAILS_FLUIDUI_MCP = "127.0.0.1:8765"; wails3 dev
```

An AI agent can then connect to the MCP server at `http://127.0.0.1:8765/mcp` to inspect
the running application, click, type, take a screenshot and read what happened.
`AGENTS.md` explains how. It is off unless you set the address, because anything on your
computer could reach it, and a production build does not contain it.

## Find a widget

```sh
go doc github.com/wailsapp/wails/v3/pkg/fluidui
go doc github.com/wailsapp/wails/v3/pkg/fluidui Element
```

`Background` paints any element with a colour, gradient or image, and takes one line:

```go
ui.Card("note", title).Background(ui.LinearFill(135, ui.ColorPrimary, ui.ColorAccent)).Radius(12)
```

`AGENTS.md` explains the project to AI agents, and is a short guide for people too.

## Build

```sh
wails3 build
```

The application is in `bin/`.

## Package

```sh
wails3 package
```

This makes a production build you can hand to someone, in `bin/`:

- macOS: `EnvDesktop.app`, signed ad hoc. Try it with `open bin/EnvDesktop.app`.
  Someone you send it to sees "Not Opened", with only Move to Trash and Done. System
  Settings > Privacy & Security then lists it with an Open Anyway button, which has not
  been tested. The real answer is a Developer ID certificate and notarization: put them
  under `signing` and `notarization` in the `darwin` block of `wails.yaml`, then run
  `wails3 sign`.
- Windows: `envdesktop.exe`, and an installer made in Go. Both carry the icon and
  version. NSIS is needed only for what only NSIS does, such as your own installer script.
- Linux: `.deb`, `.rpm` and Arch packages, which install GTK 4 and WebKitGTK as
  dependencies, and an AppImage that bundles them. The AppImage can only be made on Linux,
  and needs an internet connection the first time; if it cannot be made you are told why,
  and the packages are still there.

The name, version and identifier come from `project` in `wails.yaml`. Everything a build
generates goes in `.wails/`, which is yours to delete and is not in Git. The icons come
from `build/appicon.png`, and the disk image's window shows
`build/darwin/dmg-background.png`.

## Requirements

This project builds against the FluidUI folder you installed from, through the
`replace` lines in `go.mod`, so keep that folder where it is. If you move this project,
or that folder, run `wails3 edit toolkit` here to rewrite those lines.

## Editors and plain go commands

`wails3 build` and `wails3 dev` build this project with cgo on macOS and Linux, as a plain
`go build` does: on Linux that needs a C compiler and the GTK 4 and WebKitGTK 6.0
development packages, which `wails3 doctor` lists. To build without cgo, set
`CGO_ENABLED: "0"` on each macOS and Linux target under `targets:` in `wails.yaml`, since phones build with cgo. The settings in `.vscode/`
and `.zed/` give gopls the experimental `fluidui` tag, so the editor works without those
packages too. For another editor, give gopls `buildFlags` of `-tags=fluidui`.
