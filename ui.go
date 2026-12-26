package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/SpaceTent/EnvDesktop/internal/app"
	"github.com/SpaceTent/EnvDesktop/internal/deviceauth"
	"github.com/SpaceTent/EnvDesktop/internal/envcrypto"
	"github.com/SpaceTent/EnvDesktop/internal/envdoc"
	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
	"github.com/wailsapp/wails/v3/pkg/fluidui"
)

// IDs of what code, tests and agents refer to.
const (
	unlockButton   = "unlock"
	signInButton   = "sign-in"
	cancelSignIn   = "cancel-sign-in"
	serverField    = "server"
	vaultList      = "vaults"
	signOutButton  = "sign-out"
	lockButton     = "lock"
	searchField    = "search"
	secretList     = "secrets"
	varList        = "vars"
	keyInput       = "key-input"
	saveKeyButton  = "save-key"
	signOutDialog  = "sign-out-dialog"
	staySignedIn   = "stay-signed-in"
	confirmSignOut = "confirm-sign-out"
	copyAllButton  = "copy-all"
	refreshButton  = "refresh"
	forgetKeyBtn   = "forget-key"
	revealRawBtn   = "reveal-raw"
	rawText        = "raw-text"
)

const (
	idleLock       = 5 * time.Minute
	clipboardClear = 30 * time.Second
	requestTimeout = 20 * time.Second
	mask           = "••••••••••••"
)

// Detail pane modes.
const (
	modeNone    = "none"
	modeLoading = "loading"
	modeNeedKey = "needkey"
	modeEnv     = "env"
	modeRaw     = "raw"
	modeEmpty   = "empty"
	modeError   = "error"
)

type varRow struct {
	ID       string
	Key      string
	Value    string
	Revealed bool
}

type signInForm struct {
	URL string
}

// desk holds the window's state. Properties are safe from any goroutine.
type desk struct {
	ctl  *app.Controller
	auth deviceauth.Authenticator
	ui   *fluidui.UI // set by window.WithView; use on the UI thread only

	signedIn     *fluidui.Property[bool]
	who          *fluidui.Property[string]
	server       *fluidui.Property[string]
	signInForm   *fluidui.Property[signInForm]
	signInMsg    *fluidui.Property[string]
	signInJob    *fluidui.Job
	unlocked     *fluidui.Property[bool]
	vaultRows    *fluidui.Property[[]app.Vault]
	currentVault *fluidui.Property[app.Vault]
	secretRows   *fluidui.Property[[]app.Secret]
	query        *fluidui.Property[string]
	current      *fluidui.Property[app.Secret]
	mode         *fluidui.Property[string]
	message      *fluidui.Property[string]
	vars         *fluidui.Property[[]varRow]
	raw          *fluidui.Property[string]
	rawRevealed  *fluidui.Property[bool]
	key          *fluidui.Property[string]
	signOutOpen  *fluidui.Property[bool]
	toasts       *fluidui.Toaster

	lastActivity atomic.Int64
}

func newDesk(ctl *app.Controller, auth deviceauth.Authenticator) *desk {
	d := &desk{
		ctl:          ctl,
		auth:         auth,
		signedIn:     fluidui.NewProperty(false),
		who:          fluidui.NewProperty(""),
		server:       fluidui.NewProperty(""),
		signInForm:   fluidui.NewProperty(signInForm{URL: vaultapi.DefaultURL}),
		signInMsg:    fluidui.NewProperty(""),
		signInJob:    fluidui.NewJob(),
		unlocked:     fluidui.NewProperty(false),
		vaultRows:    fluidui.NewProperty([]app.Vault{}),
		currentVault: fluidui.NewProperty(app.Vault{}),
		secretRows:   fluidui.NewProperty([]app.Secret{}),
		query:        fluidui.NewProperty(""),
		current:      fluidui.NewProperty(app.Secret{}),
		mode:         fluidui.NewProperty(modeNone),
		message:      fluidui.NewProperty(""),
		vars:         fluidui.NewProperty([]varRow{}),
		raw:          fluidui.NewProperty(""),
		rawRevealed:  fluidui.NewProperty(false),
		key:          fluidui.NewProperty(""),
		signOutOpen:  fluidui.NewProperty(false),
	}
	if a, ok := ctl.Current(); ok && !ctl.Expired(time.Now()) {
		d.setAccount(a.URL, a.Email, a.Name)
	} else if a.URL != "" {
		d.signInForm.Set(signInForm{URL: a.URL})
	}
	d.vars.MarkSecret()
	d.raw.MarkSecret()
	d.key.MarkSecret()
	d.touch()
	return d
}

// setAccount shows a signed-in account.
func (d *desk) setAccount(url, email, name string) {
	who := email
	if name != "" {
		who = name
	}
	d.who.Set(who)
	d.server.Set(email)
	d.signInForm.Set(signInForm{URL: url})
	d.signedIn.Set(true)
}

// signIn runs the browser sign-in. It is a Job, so Cancel stops the wait.
func (d *desk) signIn(c context.Context, _ func(float64)) error {
	d.signInMsg.Set("")
	a, err := d.ctl.Login(c, d.signInForm.Get().URL)
	if err != nil {
		if c.Err() != nil {
			return c.Err()
		}
		d.signInMsg.Set(describe(err))
		return nil
	}
	d.setAccount(a.URL, a.Email, a.Name)
	d.touch()
	d.unlocked.Set(true)
	return d.reloadVaults("")
}

// signOut revokes the session and returns to the sign-in screen.
func (d *desk) signOut() error {
	cx, cancel := ctx()
	defer cancel()
	err := d.ctl.Logout(cx)
	d.toSignIn("")
	return err
}

// toSignIn forgets everything on screen and shows the sign-in screen.
func (d *desk) toSignIn(reason string) {
	d.lock()
	d.vaultRows.Set([]app.Vault{})
	d.who.Set("")
	d.server.Set("")
	d.signInMsg.Set(reason)
	d.signedIn.Set(false)
}

// guard turns ErrSignedOut into the sign-in screen with a reason.
func (d *desk) guard(err error) error {
	if errors.Is(err, app.ErrSignedOut) {
		d.toSignIn("Your sign-in has expired or was revoked. Sign in again.")
		return nil
	}
	return err
}

func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), requestTimeout)
}

func (d *desk) touch() { d.lastActivity.Store(time.Now().UnixNano()) }

// watchIdle locks the window after idleLock without activity.
func (d *desk) watchIdle() {
	for range time.Tick(15 * time.Second) {
		if d.signedIn.Get() && d.ctl.Expired(time.Now()) {
			_ = d.guard(app.ErrSignedOut)
		}
		if d.unlocked.Get() && time.Since(time.Unix(0, d.lastActivity.Load())) > idleLock {
			d.lock()
		}
	}
}

// clearDocument drops all decrypted state.
func (d *desk) clearDocument() {
	d.vars.Set([]varRow{})
	d.raw.Set("")
	d.rawRevealed.Set(false)
	d.key.Set("")
	d.message.Set("")
}

// lock hides everything and forgets plaintext.
func (d *desk) lock() {
	d.clearDocument()
	d.mode.Set(modeNone)
	d.current.Set(app.Secret{})
	d.secretRows.Set([]app.Secret{})
	d.currentVault.Set(app.Vault{})
	d.signOutOpen.Set(false)
	d.unlocked.Set(false)
}

func (d *desk) unlock() error {
	if err := d.auth.Authenticate("unlock your EnvVault secrets"); err != nil {
		if errors.Is(err, deviceauth.ErrCancelled) {
			return nil
		}
		return err
	}
	d.touch()
	d.unlocked.Set(true)
	return d.reloadVaults("")
}

func (d *desk) reloadVaults(selectSlug string) error {
	cx, cancel := ctx()
	defer cancel()
	list, err := d.ctl.Vaults(cx)
	if err != nil {
		return d.guard(err)
	}
	d.vaultRows.Set(list)
	if len(list) == 0 {
		d.currentVault.Set(app.Vault{})
		d.secretRows.Set([]app.Secret{})
		return nil
	}
	pick := list[0]
	for _, v := range list {
		if v.Slug == selectSlug {
			pick = v
		}
	}
	d.currentVault.Set(pick)
	return d.loadSecrets(pick)
}

func (d *desk) loadSecrets(v app.Vault) error {
	d.touch()
	d.clearDocument()
	d.mode.Set(modeNone)
	d.current.Set(app.Secret{})
	d.query.Set("")
	cx, cancel := ctx()
	defer cancel()
	rows, err := d.ctl.Secrets(cx, v.Slug)
	if err != nil {
		d.secretRows.Set([]app.Secret{})
		return d.guard(err)
	}
	d.secretRows.Set(rows)
	return nil
}

func (d *desk) openSecret(s app.Secret) error {
	d.touch()
	d.clearDocument()
	if !s.HasEnvelope {
		d.mode.Set(modeEmpty)
		return nil
	}
	d.mode.Set(modeLoading)
	cx, cancel := ctx()
	defer cancel()
	doc, err := d.ctl.Open(cx, s.Vault, s.Slug)
	switch {
	case errors.Is(err, app.ErrSignedOut):
		return d.guard(err)
	case errors.Is(err, app.ErrNeedKey):
		d.mode.Set(modeNeedKey)
		return nil
	case errors.Is(err, app.ErrNoEnvelope):
		d.mode.Set(modeEmpty)
		return nil
	case err != nil:
		d.message.Set(describe(err))
		d.mode.Set(modeError)
		return nil
	}
	if doc.IsEnv {
		rows := make([]varRow, 0, len(doc.Vars))
		for _, v := range doc.Vars {
			rows = append(rows, varRow{ID: v.Key + "#" + itoa(v.Line), Key: v.Key, Value: v.Value})
		}
		d.vars.Set(rows)
		d.mode.Set(modeEnv)
	} else {
		d.raw.Set(doc.Raw)
		d.mode.Set(modeRaw)
	}
	return nil
}

func (d *desk) saveKey(key string) error {
	s := d.current.Get()
	if s.Slug == "" {
		return nil
	}
	cx, cancel := ctx()
	defer cancel()
	if err := d.ctl.SaveKey(cx, s.Vault, s.Slug, key); err != nil {
		if errors.Is(err, app.ErrSignedOut) {
			return d.guard(err)
		}
		return &fluidui.FieldError{Field: keyInput, Message: describe(err)}
	}
	d.key.Set("")
	s.HasKey = true
	d.replaceSecret(s)
	return d.openSecret(s)
}

func (d *desk) forgetKey() error {
	s := d.current.Get()
	if s.Slug == "" {
		return nil
	}
	if err := d.ctl.ForgetKey(s.Vault, s.Slug); err != nil {
		return err
	}
	s.HasKey = false
	d.replaceSecret(s)
	d.clearDocument()
	d.mode.Set(modeNeedKey)
	return nil
}

func (d *desk) replaceSecret(s app.Secret) {
	d.secretRows.Update(func(all []app.Secret) []app.Secret {
		out := slices.Clone(all)
		for i := range out {
			if out[i].ID == s.ID {
				out[i] = s
			}
		}
		return out
	})
	d.current.Set(s)
}

func (d *desk) refresh() error {
	v := d.currentVault.Get()
	if v.Slug == "" {
		return nil
	}
	selected := d.current.Get()
	if err := d.loadSecrets(v); err != nil {
		return err
	}
	for _, s := range d.secretRows.Get() {
		if s.ID == selected.ID {
			d.current.Set(s)
			return d.openSecret(s)
		}
	}
	return nil
}

// copyText writes to the clipboard on the UI thread and clears it after
// clipboardClear if it still holds the same text.
func (d *desk) copyText(text, what string) {
	if d.ui == nil || d.ui.Clipboard == nil {
		return
	}
	d.touch()
	if err := d.ui.Clipboard.WriteText(text); err != nil {
		d.ui.ReportError("copy", err)
		return
	}
	if d.toasts != nil {
		_, _ = d.toasts.Add(fluidui.ToastOptions{Title: what + " copied", Description: "The clipboard clears in 30 seconds.", Duration: 3 * time.Second})
	}
	ui := d.ui
	time.AfterFunc(clipboardClear, func() {
		ui.Post(func() {
			ui.ReadClipboardText(func(cur string, err error) {
				if err == nil && cur == text {
					_ = ui.Clipboard.WriteText("")
				}
			})
		})
	})
}

func (d *desk) toggleReveal(id string) {
	d.touch()
	d.vars.Update(func(all []varRow) []varRow {
		out := slices.Clone(all)
		for i := range out {
			if out[i].ID == id {
				out[i].Revealed = !out[i].Revealed
			}
		}
		return out
	})
}

func (d *desk) exports() string {
	var b strings.Builder
	for _, v := range d.vars.Get() {
		b.WriteString(envdoc.ExportLine(envdoc.Var{Key: v.Key, Value: v.Value}))
		b.WriteByte('\n')
	}
	return b.String()
}

// describe turns an error into a sentence for the person at the Mac.
func describe(err error) string {
	switch {
	case errors.Is(err, envcrypto.ErrWrongKey):
		return "That key does not open this secret."
	case errors.Is(err, envcrypto.ErrInvalidKey):
		return "A key is 43 characters of base64url, as shown when the secret was encrypted."
	case errors.Is(err, envcrypto.ErrEnvelope):
		return "EnvVault returned an envelope that does not belong to this secret. It has not been opened."
	case vaultapi.IsStatus(err, 401):
		return "Your sign-in has expired or was revoked. Sign in again."
	case vaultapi.IsStatus(err, 403):
		return "Your role in this vault does not allow that."
	case vaultapi.IsStatus(err, 429):
		return "EnvVault is rate limiting requests. Try again in a minute."
	}
	return err.Error()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ---- Elements ----

func (d *desk) is(m string) fluidui.Ref[bool] {
	return fluidui.Computed(d.mode, func(cur string) bool { return cur == m })
}

func password(e fluidui.Element) fluidui.Element {
	return e.WithBeforeLayout(func(_ *fluidui.UI, w *fluidui.Widget) { w.Password = true })
}

func (d *desk) content() fluidui.Element {
	signedOut := fluidui.Computed(d.signedIn, func(in bool) bool { return !in })
	locked := fluidui.Computed2(d.signedIn, d.unlocked, func(in, u bool) bool { return in && !u })
	open := fluidui.Computed2(d.signedIn, d.unlocked, func(in, u bool) bool { return in && u })
	return fluidui.FlexColumn(
		d.signInScreen().BindVisible(signedOut),
		d.lockScreen().BindVisible(locked),
		d.mainView().BindVisible(open),
		d.signOutDialog(),
		fluidui.NewToaster(fluidui.ToasterOptions{}).Into(&d.toasts),
	).Fill()
}

func (d *desk) lockScreen() fluidui.Element {
	return fluidui.FlexColumn(
		fluidui.FlexColumn(
			fluidui.NewTypography("EnvDesktop", fluidui.TypographyProps{Style: fluidui.Heading2}),
			fluidui.Text("Your vaults are locked.").Muted(),
			fluidui.Button("Unlock with Touch ID").ID(unlockButton).Do(d.unlock),
			fluidui.Text("").BindText(d.server).FontSize(12).Muted(),
		).Gap(12).Align(fluidui.AlignCenter),
	).Center().Fill().Grow(1).WindowDrag().Background(fluidui.Solid(fluidui.ColorCard))
}

func (d *desk) signInScreen() fluidui.Element {
	url := fluidui.FieldOf(d.signInForm, func(f *signInForm) *string { return &f.URL })
	idle := fluidui.Computed(d.signInJob.Running, func(r bool) bool { return !r })
	hasMsg := fluidui.Computed(d.signInMsg, func(m string) bool { return m != "" })
	return fluidui.FlexColumn(
		fluidui.FlexColumn(
			fluidui.NewTypography("EnvDesktop", fluidui.TypographyProps{Style: fluidui.Heading2}),
			fluidui.Text("Sign in to EnvVault in your browser. EnvDesktop never sees your Google password, and secrets are decrypted only on this Mac.").Muted(),
			fluidui.Field(fluidui.Input().ID(serverField).BindValue(url).Fluid()).Label("Server"),
			fluidui.Button("Sign in with browser").ID(signInButton).Fluid().
				Do(d.signInJob.Run(d.signIn)).BindEnabled(idle),
			fluidui.FlexRow(
				fluidui.NewSpinner(),
				fluidui.Text("Waiting for the browser…").Muted().Grow(1),
				fluidui.Button("Cancel").ID(cancelSignIn).Variant(fluidui.Ghost).Small().OnClick(d.signInJob.Cancel),
			).Gap(8).Align(fluidui.AlignCenter).BindVisible(d.signInJob.Running),
			fluidui.Text("").BindText(d.signInMsg).Tone(fluidui.ToneDestructive).BindVisible(hasMsg),
		).Gap(14).Width(fluidui.Px(400)),
	).Center().Fill().Grow(1).WindowDrag().Background(fluidui.Solid(fluidui.ColorCard))
}

func (d *desk) mainView() fluidui.Element {
	return fluidui.FlexRow(
		d.sidebar(),
		fluidui.FlexRow(
			d.secretsColumn(),
			fluidui.FlexColumn().Width(fluidui.Px(1)).NoShrink().Background(fluidui.Solid(fluidui.ColorBorder)),
			d.detail(),
		).Grow(1).Fill().Background(fluidui.Solid(fluidui.ColorCard)),
	).Fill().Grow(1)
}

func (d *desk) sidebar() fluidui.Element {
	row := func(v app.Vault) fluidui.Element {
		return fluidui.FlexColumn(
			fluidui.Text(v.Name).Weight(500).Truncate(),
			fluidui.Text(roleText(v)).FontSize(11).Muted().Truncate(),
		).Gap(1).Padding(6, 8)
	}
	none := fluidui.Computed(d.vaultRows, func(v []app.Vault) bool { return len(v) == 0 })
	return fluidui.FlexColumn(
		fluidui.FlexColumn(fluidui.NewTypography("EnvDesktop", fluidui.TypographyProps{Style: fluidui.Heading4})).Padding(40, 8, 8, 8),
		fluidui.Text("VAULTS").FontSize(11).Weight(600).Muted().Padding(4, 8),
		fluidui.Text("You are not a member of any vault yet.").Muted().Padding(4, 8).BindVisible(none),
		fluidui.List(d.vaultRows, row).ID(vaultList).
			Key(func(v app.Vault) string { return v.Slug }).
			Select(d.currentVault).
			OnRow(d.loadSecrets).Grow(1),
		fluidui.FlexColumn(
			fluidui.Text("").BindText(d.who).FontSize(12).Weight(500).Truncate(),
			fluidui.Text("").BindText(d.server).FontSize(11).Muted().Truncate(),
		).Gap(1).Padding(4, 8),
		fluidui.FlexRow(
			fluidui.Button("Lock").ID(lockButton).Variant(fluidui.Outline).Small().Grow(1).OnClick(d.lock),
			fluidui.Button("Sign out").ID(signOutButton).Variant(fluidui.Ghost).Small().Grow(1).
				OnClick(func() { d.touch(); d.signOutOpen.Set(true) }),
		).Gap(6),
	).Width(fluidui.Px(230)).NoShrink().Gap(4).Padding(0, 10, 12, 10).WindowDrag()
}

func (d *desk) secretsColumn() fluidui.Element {
	visible := fluidui.Computed2(d.secretRows, d.query, func(all []app.Secret, q string) []app.Secret {
		q = strings.ToLower(strings.TrimSpace(q))
		if q == "" {
			return all
		}
		var out []app.Secret
		for _, s := range all {
			if strings.Contains(strings.ToLower(s.Slug), q) || strings.Contains(strings.ToLower(s.Label), q) {
				out = append(out, s)
			}
		}
		return out
	})
	row := func(s app.Secret) fluidui.Element {
		var badge fluidui.Element
		switch {
		case !s.HasEnvelope:
			badge = fluidui.NewBadge("Empty", fluidui.Outline)
		case !s.HasKey:
			badge = fluidui.NewBadge("No key", fluidui.Secondary)
		default:
			badge = fluidui.NewBadge(s.Label, fluidui.Secondary).Tone(labelTone(s.Label))
		}
		return fluidui.FlexRow(
			fluidui.FlexColumn(
				fluidui.Text(s.Slug).Weight(600).Truncate(),
				fluidui.Text(s.Label).FontSize(12).Muted().Truncate(),
			).Gap(2).Grow(1),
			badge,
		).Gap(8).Align(fluidui.AlignCenter).Padding(8, 10)
	}
	title := fluidui.Computed(d.currentVault, func(v app.Vault) string {
		if v.Name == "" {
			return "Secrets"
		}
		return v.Name
	})
	count := fluidui.Computed(visible, func(v []app.Secret) string {
		if len(v) == 1 {
			return "1 secret"
		}
		return itoa(len(v)) + " secrets"
	})
	return fluidui.FlexColumn(
		fluidui.FlexRow(
			fluidui.NewTypography("", fluidui.TypographyProps{Style: fluidui.Heading4}).BindText(title).Grow(1).Truncate(),
			fluidui.Button("Refresh").ID(refreshButton).Variant(fluidui.Ghost).Small().Do(d.refresh),
		).Align(fluidui.AlignCenter).Gap(8).WindowDrag().Padding(28, 0, 0, 0),
		fluidui.Input().ID(searchField).Placeholder("Search secrets  ⌘F").BindValue(d.query).Fluid(),
		fluidui.List(visible, row).ID(secretList).
			Key(func(s app.Secret) string { return s.ID }).
			Select(d.current).
			OnRow(d.openSecret).Grow(1),
		fluidui.Text("").BindText(count).FontSize(12).Muted(),
	).Width(fluidui.Px(300)).NoShrink().Gap(10).Padding(12, 14)
}

func labelTone(label string) fluidui.Tone {
	switch strings.ToLower(label) {
	case "production":
		return fluidui.ToneDestructive
	case "staging":
		return fluidui.Tone("warning")
	case "development":
		return fluidui.Tone("success")
	}
	return fluidui.ToneInfo
}

func (d *desk) detail() fluidui.Element {
	title := fluidui.Computed(d.current, func(s app.Secret) string { return s.Slug })
	subtitle := fluidui.Computed2(d.current, d.currentVault, func(s app.Secret, v app.Vault) string {
		if s.Slug == "" {
			return ""
		}
		if s.Version > 0 {
			return s.Label + "  ·  " + v.Name + "  ·  version " + itoa(s.Version)
		}
		return s.Label + "  ·  " + v.Name
	})
	hasSecret := fluidui.Computed(d.current, func(s app.Secret) bool { return s.Slug != "" })
	noSecret := fluidui.Computed(d.current, func(s app.Secret) bool { return s.Slug == "" })
	opened := fluidui.Computed(d.mode, func(m string) bool { return m == modeEnv || m == modeRaw })

	header := fluidui.FlexRow(
		fluidui.FlexColumn(
			fluidui.NewTypography("", fluidui.TypographyProps{Style: fluidui.Heading3}).BindText(title).Truncate(),
			fluidui.Text("").BindText(subtitle).Muted(),
		).Gap(2).Grow(1),
		fluidui.Button("Copy as exports").ID(copyAllButton).Variant(fluidui.Outline).Small().
			OnClick(func() { d.copyText(d.exports(), "Exports") }).BindVisible(d.is(modeEnv)),
		fluidui.Button("Forget key").ID(forgetKeyBtn).Variant(fluidui.Ghost).Small().
			Do(d.forgetKey).BindVisible(opened),
	).Gap(8).Align(fluidui.AlignCenter).WindowDrag().Padding(28, 0, 8, 0).BindVisible(hasSecret)

	return fluidui.FlexColumn(
		header,
		fluidui.NewEmpty("Choose a secret", fluidui.EmptyProps{Description: "Pick a vault on the left, then a secret, to see its variables."}).
			BindVisible(noSecret).Grow(1),
		fluidui.FlexRow(fluidui.NewSpinner(), fluidui.Text("Decrypting on this Mac…").Muted()).Gap(8).
			BindVisible(d.is(modeLoading)),
		d.needKeyPane().BindVisible(d.is(modeNeedKey)),
		fluidui.NewEmpty("Nothing encrypted yet", fluidui.EmptyProps{Description: "Upload a file to this secret from EnvVault or with envv set."}).
			BindVisible(d.is(modeEmpty)).Grow(1),
		fluidui.FlexColumn(
			fluidui.Text("Could not open this secret").Weight(600).Tone(fluidui.ToneDestructive),
			fluidui.Text("").BindText(d.message),
		).Gap(4).BindVisible(d.is(modeError)),
		d.varsPane().BindVisible(d.is(modeEnv)),
		d.rawPane().BindVisible(d.is(modeRaw)),
	).Grow(1).Fill().Gap(12).Padding(12, 20, 16, 20)
}

func (d *desk) needKeyPane() fluidui.Element {
	form := fluidui.NewProperty(struct{ Key string }{})
	key := fluidui.FieldOf(form, func(f *struct{ Key string }) *string { return &f.Key })
	return fluidui.FlexColumn(
		fluidui.FlexColumn(
			fluidui.Text("This Mac does not have the key for this secret").Weight(600),
			fluidui.Text("Paste the decryption key shown when the file was encrypted. EnvDesktop checks it against the secret, then keeps it in your Keychain. It is never sent to EnvVault.").Muted(),
		).Gap(6),
		fluidui.FormOf(form, func(f struct{ Key string }) error {
			if err := d.saveKey(f.Key); err != nil {
				return err
			}
			form.Set(struct{ Key string }{})
			return nil
		},
			fluidui.Field(password(fluidui.Input().ID(keyInput).Placeholder("43-character key").BindValue(key))).
				Label("Decryption key").Required(),
			fluidui.Button("Unlock secret").ID(saveKeyButton),
		).Gap(10),
	).Gap(14).MaxWidth(fluidui.Px(520))
}

func (d *desk) varsPane() fluidui.Element {
	row := func(v varRow) fluidui.Element {
		shown := mask
		label := "Reveal"
		if v.Revealed {
			shown, label = v.Value, "Hide"
		}
		if v.Value == "" {
			shown = "(empty)"
		}
		id, value, name := v.ID, v.Value, v.Key
		return fluidui.FlexRow(
			fluidui.Text(v.Key).WithFontFamily(fluidui.MonospaceFont).Weight(600).Truncate().
				Width(fluidui.Px(220)).NoShrink(),
			fluidui.Text(shown).WithFontFamily(fluidui.MonospaceFont).Truncate().Grow(1),
			fluidui.Button(label).Variant(fluidui.Ghost).Small().OnClick(func() { d.toggleReveal(id) }),
			fluidui.Button("Copy").Variant(fluidui.Outline).Small().OnClick(func() { d.copyText(envdoc.Unquote(value), name) }),
		).Gap(10).Align(fluidui.AlignCenter).Padding(6, 8)
	}
	return fluidui.FlexColumn(
		fluidui.List(d.vars, row).ID(varList).Key(func(v varRow) string { return v.ID }).Grow(1),
	).Grow(1).Fill()
}

func (d *desk) rawPane() fluidui.Element {
	hidden := fluidui.Computed2(d.raw, d.rawRevealed, func(raw string, on bool) string {
		lines := strings.Count(strings.TrimRight(raw, "\n"), "\n") + 1
		return "This file is not KEY=value, so it is shown whole. Its " + itoa(lines) + " lines are hidden until you reveal them."
	})
	concealed := fluidui.Computed(d.rawRevealed, func(on bool) bool { return !on })
	label := fluidui.Computed(d.rawRevealed, func(on bool) string {
		if on {
			return "Hide file"
		}
		return "Reveal file"
	})
	return fluidui.FlexColumn(
		fluidui.FlexRow(
			fluidui.Button("").ID(revealRawBtn).BindText(label).Variant(fluidui.Outline).Small().
				OnClick(func() { d.touch(); d.rawRevealed.Set(!d.rawRevealed.Get()) }),
			fluidui.Button("Copy file").Variant(fluidui.Outline).Small().
				OnClick(func() { d.copyText(d.raw.Get(), "File") }),
		).Gap(8),
		fluidui.Text("").BindText(hidden).Muted().BindVisible(concealed),
		readOnly(fluidui.Textarea().ID(rawText).BindValue(d.raw)).WithFontFamily(fluidui.MonospaceFont).
			Fluid().Grow(1).BindVisible(d.rawRevealed),
	).Gap(10).Grow(1).Fill()
}

func readOnly(e fluidui.Element) fluidui.Element {
	return e.WithBeforeLayout(func(_ *fluidui.UI, w *fluidui.Widget) { w.ReadOnly = true })
}

func (d *desk) signOutDialog() fluidui.Element {
	return fluidui.AlertDialog(
		fluidui.FlexRow(
			fluidui.Button("Cancel").ID(staySignedIn).Variant(fluidui.Outline).CloseTarget(signOutDialog),
			fluidui.Button("Sign out").ID(confirmSignOut).Variant(fluidui.Destructive).CloseTarget(signOutDialog).Do(d.signOut),
		).Gap(8),
	).ID(signOutDialog).Title("Sign out of EnvVault?").
		Description("This Mac's sign-in is revoked in EnvVault. Decryption keys stay in your Keychain, so secrets open again when you sign back in.").
		CancelID(staySignedIn).BindOpen(d.signOutOpen)
}

// roleText describes a vault role, such as "Admin" or "Member · read only".
func roleText(v app.Vault) string {
	if v.Role == "" {
		return ""
	}
	r := strings.ToUpper(v.Role[:1]) + v.Role[1:]
	if !v.CanWrite {
		r += "  ·  read only"
	}
	return r
}

func host(origin string) string {
	return strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://")
}
