package desktopauth

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SpaceTent/EnvDesktop/internal/vaultapi"
)

// fakeServer plays EnvVault: it records the authorisation request and checks
// the exchange the way the server does.
type fakeServer struct {
	challenge, redirect string
	code                string
}

func (s *fakeServer) Exchange(_ context.Context, origin, code, verifier, redirectURI string) (vaultapi.Token, error) {
	if origin != "https://vault.example" || code != s.code || redirectURI != s.redirect || Challenge(verifier) != s.challenge {
		return vaultapi.Token{}, &vaultapi.APIError{Status: 400, Code: "invalid_grant"}
	}
	return vaultapi.Token{Token: "evd_ok", User: vaultapi.User{Email: "ada@example.com"}}, nil
}

// browser follows the authorize URL as a person pressing a button would.
func browser(t *testing.T, s *fakeServer, decision string, tamperState bool) func(string) error {
	return func(raw string) error {
		u, err := url.Parse(raw)
		if err != nil || u.Path != "/desktop/authorize" {
			t.Errorf("authorize URL %s", raw)
		}
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || len(q.Get("code_challenge")) != 43 || q.Get("device_name") != "Ada's Mac" {
			t.Errorf("authorize params %v", q)
		}
		if !strings.HasPrefix(q.Get("redirect_uri"), "http://127.0.0.1:") {
			t.Errorf("redirect %s", q.Get("redirect_uri"))
		}
		s.challenge, s.redirect, s.code = q.Get("code_challenge"), q.Get("redirect_uri"), "one-time"
		state := q.Get("state")
		if tamperState {
			state = "forged-state-value"
		}
		back := url.Values{"state": {state}}
		if decision == "allow" {
			back.Set("code", s.code)
		} else {
			back.Set("error", "access_denied")
		}
		go func() {
			resp, err := http.Get(s.redirect + "?" + back.Encode())
			if err == nil {
				_ = resp.Body.Close()
			}
		}()
		return nil
	}
}

func TestSignIn(t *testing.T) {
	s := &fakeServer{}
	tok, err := Flow{API: s, Open: browser(t, s, "allow", false)}.SignIn(context.Background(), "https://vault.example/", "Ada's Mac")
	if err != nil || tok.Token != "evd_ok" {
		t.Fatalf("%+v %v", tok, err)
	}
}

func TestSignInDenied(t *testing.T) {
	s := &fakeServer{}
	_, err := Flow{API: s, Open: browser(t, s, "deny", false)}.SignIn(context.Background(), "https://vault.example", "Ada's Mac")
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("got %v", err)
	}
}

func TestSignInIgnoresForgedState(t *testing.T) {
	s := &fakeServer{}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := Flow{API: s, Open: browser(t, s, "allow", true)}.SignIn(ctx, "https://vault.example", "Ada's Mac")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("forged state was accepted or wrong error: %v", err)
	}
}

func TestSignInRejectsBadOrigin(t *testing.T) {
	_, err := Flow{API: &fakeServer{}, Open: func(string) error { t.Fatal("opened browser"); return nil }}.SignIn(context.Background(), "http://vault.example", "Mac")
	if err == nil {
		t.Fatal("accepted plain http origin")
	}
}
