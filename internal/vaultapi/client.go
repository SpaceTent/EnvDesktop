// Package vaultapi talks to EnvVault's desktop API (/v1/desktop).
//
// Every request carries the account's evd_ token in the Authorization header
// only. Responses are ciphertext and metadata; this package never sees a key
// or plaintext.
package vaultapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultURL is the hosted EnvVault origin.
	DefaultURL = "https://www.envvault.net"
	// TokenPrefix marks a desktop session token.
	TokenPrefix = "evd_"
	// TeamIDHeader carries the team ID bound into each envelope's AAD.
	TeamIDHeader = "X-Envvault-Team-ID"
	// VersionHeader carries the version number of a returned envelope.
	VersionHeader = "X-Envvault-Version"
	// MaxEnvelopeBytes matches the server's upload limit.
	MaxEnvelopeBytes = 262144
	maxListBytes     = 1 << 20
	defaultTimeout   = 20 * time.Second
)

// Session is a signed-in account on one EnvVault server.
type Session struct {
	Origin string
	Token  string
}

// User is the signed-in person.
type User struct {
	Email  string `json:"email"`
	Name   string `json:"name"`
	Device string `json:"device"`
}

// Vault is one vault the user belongs to.
type Vault struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	TeamID   string `json:"team_id"`
	Role     string `json:"role"`
	CanWrite bool   `json:"can_write"`
}

// Secret is one entry in a vault listing.
type Secret struct {
	Slug           string `json:"slug"`
	Label          string `json:"label"`
	HasEnvelope    bool   `json:"has_envelope"`
	CurrentVersion int    `json:"current_version"`
	UpdatedAt      string `json:"updated_at"`
}

// Listing is a vault's secrets.
type Listing struct {
	TeamID   string   `json:"team_id"`
	Vault    string   `json:"vault"`
	Name     string   `json:"name"`
	Role     string   `json:"role"`
	CanWrite bool     `json:"can_write"`
	Secrets  []Secret `json:"secrets"`
}

// Envelope is a secret's ciphertext with the values Open needs.
type Envelope struct {
	Raw     []byte
	TeamID  string
	Version int
}

// Token is the result of a sign-in.
type Token struct {
	Token     string    `json:"token"`
	TokenType string    `json:"token_type"`
	ExpiresAt time.Time `json:"expires_at"`
	User      User      `json:"user"`
}

// APIError is a non-success response. Message is EnvVault's own text, which
// never contains the token.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.Code != "" {
		return fmt.Sprintf("EnvVault returned HTTP %d (%s)", e.Status, e.Code)
	}
	return fmt.Sprintf("EnvVault returned HTTP %d", e.Status)
}

// IsStatus reports whether err is an APIError with the given status.
func IsStatus(err error, status int) bool {
	var e *APIError
	return errors.As(err, &e) && e.Status == status
}

// Client is safe for concurrent use.
type Client struct {
	HTTP *http.Client
}

// New returns a client with a bounded timeout.
func New() *Client { return &Client{HTTP: &http.Client{Timeout: defaultTimeout}} }

// CheckOrigin validates an EnvVault origin. Plain http is accepted only for
// loopback hosts, so a token is never sent in clear over a network.
func CheckOrigin(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", errors.New("server address must be a URL such as https://www.envvault.net")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("server address must be an origin, without a path, query or credentials")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", errors.New("plain http is allowed only for localhost; use https")
		}
	default:
		return "", errors.New("server address must start with https://")
	}
	return u.Scheme + "://" + u.Host, nil
}

func (cl *Client) hc() *http.Client {
	if cl.HTTP != nil {
		return cl.HTTP
	}
	return &http.Client{Timeout: defaultTimeout}
}

// send performs one request. token may be empty for the token exchange.
func (cl *Client) send(ctx context.Context, origin, token, method, path string, body []byte, limit int64) ([]byte, http.Header, error) {
	origin, err := CheckOrigin(origin)
	if err != nil {
		return nil, nil, err
	}
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, origin+path, rdr)
	if err != nil {
		return nil, nil, errors.New("invalid request")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.hc().Do(req)
	if err != nil {
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, nil, fmt.Errorf("cannot reach EnvVault: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, nil, errors.New("reading EnvVault response failed")
	}
	if int64(len(data)) > limit {
		return nil, nil, errors.New("EnvVault response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return nil, nil, &APIError{Status: resp.StatusCode, Code: e.Error.Code, Message: e.Error.Message}
	}
	return data, resp.Header, nil
}

func (cl *Client) do(ctx context.Context, s Session, method, path string, body []byte, limit int64) ([]byte, http.Header, error) {
	if !strings.HasPrefix(s.Token, TokenPrefix) {
		return nil, nil, &APIError{Status: 401, Code: "unauthenticated", Message: "Sign in to EnvVault."}
	}
	return cl.send(ctx, s.Origin, s.Token, method, path, body, limit)
}

func getJSON[T any](ctx context.Context, cl *Client, s Session, path string, out *T) error {
	data, _, err := cl.do(ctx, s, http.MethodGet, path, nil, maxListBytes)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("EnvVault returned an unexpected response")
	}
	return nil
}

func vaultPath(vault string) string { return "/v1/desktop/vaults/" + url.PathEscape(vault) }

func secretPath(vault, secret string) string {
	return vaultPath(vault) + "/secrets/" + url.PathEscape(secret)
}

// Exchange trades a one-time code and its PKCE verifier for a token.
func (cl *Client) Exchange(ctx context.Context, origin, code, verifier, redirectURI string) (Token, error) {
	body, _ := json.Marshal(map[string]string{"code": code, "code_verifier": verifier, "redirect_uri": redirectURI})
	data, _, err := cl.send(ctx, origin, "", http.MethodPost, "/v1/desktop/token", body, 4096)
	if err != nil {
		return Token{}, err
	}
	var t Token
	if err := json.Unmarshal(data, &t); err != nil || !strings.HasPrefix(t.Token, TokenPrefix) {
		return Token{}, errors.New("EnvVault returned an unexpected sign-in response")
	}
	return t, nil
}

// Me returns the signed-in user.
func (cl *Client) Me(ctx context.Context, s Session) (User, error) {
	var u User
	return u, getJSON(ctx, cl, s, "/v1/desktop/me", &u)
}

// Vaults lists the vaults the user belongs to.
func (cl *Client) Vaults(ctx context.Context, s Session) ([]Vault, error) {
	var out struct {
		Vaults []Vault `json:"vaults"`
	}
	return out.Vaults, getJSON(ctx, cl, s, "/v1/desktop/vaults", &out)
}

// Secrets lists a vault's secrets.
func (cl *Client) Secrets(ctx context.Context, s Session, vault string) (Listing, error) {
	var l Listing
	if err := getJSON(ctx, cl, s, vaultPath(vault)+"/secrets", &l); err != nil {
		return Listing{}, err
	}
	if l.TeamID == "" {
		return Listing{}, errors.New("EnvVault listing has no team ID")
	}
	return l, nil
}

// Envelope returns a secret's current ciphertext.
func (cl *Client) Envelope(ctx context.Context, s Session, vault, secret string) (Envelope, error) {
	data, h, err := cl.do(ctx, s, http.MethodGet, secretPath(vault, secret), nil, MaxEnvelopeBytes)
	if err != nil {
		return Envelope{}, err
	}
	team := h.Get(TeamIDHeader)
	if team == "" {
		return Envelope{}, errors.New("EnvVault response is missing " + TeamIDHeader)
	}
	v, _ := strconv.Atoi(h.Get(VersionHeader))
	return Envelope{Raw: data, TeamID: team, Version: v}, nil
}

// Create stores a new secret with its first envelope.
func (cl *Client) Create(ctx context.Context, s Session, vault, secret, label string, envelope []byte) error {
	path := secretPath(vault, secret)
	if label != "" {
		path += "?" + url.Values{"label": {label}}.Encode()
	}
	return cl.write(ctx, s, http.MethodPost, path, envelope)
}

// Update stores a new version of an existing secret.
func (cl *Client) Update(ctx context.Context, s Session, vault, secret string, envelope []byte) error {
	return cl.write(ctx, s, http.MethodPut, secretPath(vault, secret), envelope)
}

func (cl *Client) write(ctx context.Context, s Session, method, path string, envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > MaxEnvelopeBytes {
		return errors.New("encrypted envelope is empty or too large")
	}
	_, _, err := cl.do(ctx, s, method, path, envelope, 4096)
	return err
}

// SignOut revokes the session's token on the server.
func (cl *Client) SignOut(ctx context.Context, s Session) error {
	_, _, err := cl.do(ctx, s, http.MethodDelete, "/v1/desktop/session", nil, 4096)
	return err
}
