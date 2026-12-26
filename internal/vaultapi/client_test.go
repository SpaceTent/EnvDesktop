package vaultapi

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const token = "evd_test_token"

func server(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/desktop/token" {
			if r.Header.Get("Authorization") != "" {
				t.Error("token exchange sent an Authorization header")
			}
			b, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(b), `"code_verifier":"v"`) {
				w.WriteHeader(400)
				return
			}
			_, _ = io.WriteString(w, `{"token":"evd_new","token_type":"Bearer","expires_at":"2027-03-01T00:00:00Z","user":{"email":"ada@example.com","name":"Ada"}}`)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":{"code":"unauthenticated","message":"This desktop sign-in has expired or was revoked. Sign in again."}}`)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/desktop/me":
			_, _ = io.WriteString(w, `{"email":"ada@example.com","name":"Ada","device":"Mac"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/desktop/vaults":
			_, _ = io.WriteString(w, `{"vaults":[{"slug":"acme","name":"Acme","team_id":"team-1","role":"admin","can_write":true}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/desktop/vaults/acme/secrets":
			_, _ = io.WriteString(w, `{"team_id":"team-1","vault":"acme","name":"Acme","role":"admin","can_write":true,"secrets":[{"slug":"production","label":"Production","has_envelope":true,"current_version":4}]}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/desktop/vaults/acme/secrets/production":
			w.Header().Set(TeamIDHeader, "team-1")
			w.Header().Set(VersionHeader, "4")
			_, _ = io.WriteString(w, `{"v":1}`)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/desktop/vaults/acme/secrets/production":
			if r.Header.Get("Content-Type") != "application/json" {
				w.WriteHeader(415)
				return
			}
			_, _ = io.WriteString(w, `{"saved":true}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/desktop/vaults/acme/secrets/new":
			if r.URL.Query().Get("label") != "Staging" {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(201)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/desktop/session":
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
}

func TestClient(t *testing.T) {
	srv := server(t)
	defer srv.Close()
	c := &Client{HTTP: srv.Client()}
	s := Session{Origin: srv.URL, Token: token}
	ctx := context.Background()

	tok, err := c.Exchange(ctx, srv.URL, "code", "v", "http://127.0.0.1:1/callback")
	if err != nil || tok.Token != "evd_new" || tok.User.Email != "ada@example.com" || tok.ExpiresAt.Year() != 2027 {
		t.Fatalf("exchange %+v %v", tok, err)
	}
	if _, err := c.Exchange(ctx, srv.URL, "code", "wrong", "x"); !IsStatus(err, 400) {
		t.Fatalf("bad exchange: %v", err)
	}

	if u, err := c.Me(ctx, s); err != nil || u.Device != "Mac" {
		t.Fatalf("me %+v %v", u, err)
	}
	vs, err := c.Vaults(ctx, s)
	if err != nil || len(vs) != 1 || !vs[0].CanWrite || vs[0].TeamID != "team-1" {
		t.Fatalf("vaults %+v %v", vs, err)
	}
	l, err := c.Secrets(ctx, s, "acme")
	if err != nil || l.TeamID != "team-1" || len(l.Secrets) != 1 || l.Secrets[0].CurrentVersion != 4 {
		t.Fatalf("secrets %+v %v", l, err)
	}
	env, err := c.Envelope(ctx, s, "acme", "production")
	if err != nil || env.TeamID != "team-1" || env.Version != 4 || string(env.Raw) != `{"v":1}` {
		t.Fatalf("envelope %+v %v", env, err)
	}
	if err := c.Update(ctx, s, "acme", "production", []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, s, "acme", "new", "Staging", []byte(`{"v":1}`)); err != nil {
		t.Fatal(err)
	}
	if err := c.SignOut(ctx, s); err != nil {
		t.Fatal(err)
	}

	bad := s
	bad.Token = "evd_wrong"
	if _, err := c.Vaults(ctx, bad); !IsStatus(err, 401) || !strings.Contains(err.Error(), "Sign in again") {
		t.Fatalf("bad token: %v", err)
	}
	bad.Token = "mvt_wrong"
	if _, err := c.Vaults(ctx, bad); !IsStatus(err, 401) {
		t.Fatalf("non-desktop token: %v", err)
	}
}

func TestCheckOrigin(t *testing.T) {
	ok := map[string]string{
		"https://www.envvault.net/": "https://www.envvault.net",
		"http://localhost:8080":     "http://localhost:8080",
		"http://127.0.0.1:18089":    "http://127.0.0.1:18089",
	}
	for in, want := range ok {
		got, err := CheckOrigin(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q %v", in, got, err)
		}
	}
	for _, in := range []string{"http://envvault.net", "ftp://x", "https://x/path", "https://u:p@x", "https://x?a=1", ""} {
		if _, err := CheckOrigin(in); err == nil {
			t.Errorf("%s: accepted", in)
		}
	}
}
