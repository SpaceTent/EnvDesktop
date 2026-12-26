// Package desktopauth signs EnvDesktop in to EnvVault with OAuth 2.0 for
// native apps (RFC 8252) and PKCE (RFC 7636).
//
// It listens on a random 127.0.0.1 port, opens EnvVault's /desktop/authorize
// page in the browser, waits for the browser to return with a one-time code,
// and exchanges that code and the PKCE verifier for an evd_ token.
package desktopauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
)

// ErrDenied means the person pressed Deny in the browser.
var ErrDenied = errors.New("sign-in was declined in the browser")

// Timeout bounds how long sign-in waits for the browser.
const Timeout = 5 * time.Minute

// Exchanger trades a code for a token. *vaultapi.Client implements it.
type Exchanger interface {
	Exchange(ctx context.Context, origin, code, verifier, redirectURI string) (vaultapi.Token, error)
}

// Flow holds what sign-in needs from the application.
type Flow struct {
	API Exchanger
	// Open shows a URL in the person's browser.
	Open func(url string) error
}

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Challenge returns the S256 PKCE challenge for verifier.
func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

type result struct {
	code string
	err  error
}

const page = `<!doctype html><meta charset="utf-8"><title>EnvDesktop</title>
<style>body{font:16px -apple-system,system-ui,sans-serif;background:#0B1016;color:#F5F7FA;display:grid;place-items:center;height:100vh;margin:0}h1{color:#08DFF1;font-size:22px}</style>
<div><h1>%s</h1><p>%s</p></div>`

// SignIn runs the whole flow and returns the token.
func (f Flow) SignIn(ctx context.Context, origin, deviceName string) (vaultapi.Token, error) {
	origin, err := vaultapi.CheckOrigin(origin)
	if err != nil {
		return vaultapi.Token{}, err
	}
	verifier, err := random(32)
	if err != nil {
		return vaultapi.Token{}, err
	}
	state, err := random(24)
	if err != nil {
		return vaultapi.Token{}, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return vaultapi.Token{}, fmt.Errorf("cannot listen for the browser: %w", err)
	}
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)

	done := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, page, "Sign-in did not match", "Start again from EnvDesktop.")
			return
		}
		var res result
		switch {
		case q.Get("error") == "access_denied":
			res.err = ErrDenied
			_, _ = fmt.Fprintf(w, page, "Sign-in declined", "You can close this tab.")
		case q.Get("code") == "":
			res.err = errors.New("EnvVault did not return a sign-in code")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, page, "Sign-in failed", "Start again from EnvDesktop.")
		default:
			res.code = q.Get("code")
			_, _ = fmt.Fprintf(w, page, "You are signed in", "Return to EnvDesktop. You can close this tab.")
		}
		select {
		case done <- res:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		shut, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
	}()

	authURL := origin + "/desktop/authorize?" + url.Values{
		"redirect_uri":          {redirect},
		"code_challenge":        {Challenge(verifier)},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"device_name":           {deviceName},
	}.Encode()
	if err := f.Open(authURL); err != nil {
		return vaultapi.Token{}, fmt.Errorf("cannot open the browser: %w", err)
	}

	wait, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	var res result
	select {
	case res = <-done:
	case <-wait.Done():
		if errors.Is(wait.Err(), context.DeadlineExceeded) {
			return vaultapi.Token{}, fmt.Errorf("sign-in timed out waiting for the browser: %w", wait.Err())
		}
		return vaultapi.Token{}, wait.Err()
	}
	if res.err != nil {
		return vaultapi.Token{}, res.err
	}
	return f.API.Exchange(ctx, origin, res.code, verifier, redirect)
}
