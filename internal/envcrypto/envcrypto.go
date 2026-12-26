// Package envcrypto seals and opens EnvVault envelopes on this machine.
//
// Decryption and envelope validation come from EnvSetter's envvaultclient, so
// EnvDesktop accepts exactly what the command-line client accepts. Seal writes
// the same AES-256-GCM v1 envelope the EnvVault browser client writes. Keys
// and plaintext never leave the process.
package envcrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"

	"github.com/SpaceTent/EnvSetter/pkg/envvaultclient"
)

// Errors re-exported so callers depend on one package.
var (
	ErrWrongKey   = envvaultclient.ErrWrongKey
	ErrInvalidKey = envvaultclient.ErrInvalidKey
	ErrEnvelope   = envvaultclient.ErrEnvelope
)

// KeySize is the AES-256 key length in bytes.
const KeySize = 32

// AAD returns the authenticated data bound to an envelope.
func AAD(teamID, secret string) string { return envvaultclient.AAD(teamID, secret) }

// Open validates an envelope against its team and secret name and decrypts it.
func Open(raw []byte, key, teamID, secret string) ([]byte, error) {
	return envvaultclient.Open(raw, key, teamID, secret)
}

// GenerateKey returns a new random key as unpadded base64url.
func GenerateKey() (string, error) {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		return "", errors.New("envvault: unable to generate key")
	}
	return base64.RawURLEncoding.EncodeToString(k), nil
}

// ValidKey reports whether key is 32 bytes of unpadded base64url.
func ValidKey(key string) bool {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key))
	return err == nil && len(raw) == KeySize
}

type envelope struct {
	V          int    `json:"v"`
	Alg        string `json:"alg"`
	IV         string `json:"iv"`
	Ciphertext string `json:"ciphertext"`
	AAD        string `json:"aad"`
}

// Seal encrypts plain into a v1 envelope bound to teamID and secret.
func Seal(plain []byte, key, teamID, secret string) ([]byte, error) {
	if teamID == "" || secret == "" {
		return nil, errors.New("envvault: team and secret name are required to seal")
	}
	rawKey, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil || len(rawKey) != KeySize {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(rawKey)
	if err != nil {
		return nil, ErrInvalidKey
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, ErrInvalidKey
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(iv); err != nil {
		return nil, errors.New("envvault: unable to create encryption nonce")
	}
	aad := AAD(teamID, secret)
	ct := gcm.Seal(nil, iv, plain, []byte(aad))
	return json.Marshal(envelope{
		V:          1,
		Alg:        "AES-256-GCM",
		IV:         base64.RawURLEncoding.EncodeToString(iv),
		Ciphertext: base64.RawURLEncoding.EncodeToString(ct),
		AAD:        aad,
	})
}

// Zero overwrites b. Use it on plaintext buffers that are no longer needed.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
