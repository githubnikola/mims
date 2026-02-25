package crypto

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	ProtocolAPIV1 = "MIMS_V1"
)

// Identity is the local long-lived signing keypair.
type Identity struct {
	PrivateKey  ed25519.PrivateKey
	PublicKey   ed25519.PublicKey
	Fingerprint string
}

// Envelope is the signed request container exchanged between peers.
type Envelope struct {
	Proto           string          `json:"proto"`
	Type            string          `json:"type"`
	FromUser        string          `json:"from_user"`
	FromFingerprint string          `json:"from_fingerprint"`
	ToUser          string          `json:"to_user"`
	TS              int64           `json:"ts"`
	Nonce           string          `json:"nonce"`
	Body            json.RawMessage `json:"body"`
	Sig             string          `json:"sig"`
}

type signableEnvelope struct {
	Proto           string          `json:"proto"`
	Type            string          `json:"type"`
	FromUser        string          `json:"from_user"`
	FromFingerprint string          `json:"from_fingerprint"`
	ToUser          string          `json:"to_user"`
	TS              int64           `json:"ts"`
	Nonce           string          `json:"nonce"`
	Body            json.RawMessage `json:"body"`
}

func fingerprintForPub(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:12]
}

func EnsureIdentity(dataDir string) (*Identity, error) {
	identDir := filepath.Join(dataDir, "identity")
	if err := os.MkdirAll(identDir, 0o700); err != nil {
		return nil, err
	}
	privPath := filepath.Join(identDir, "private_key")
	pubPath := filepath.Join(identDir, "public_key")

	privBytes, privErr := os.ReadFile(privPath)
	pubBytes, pubErr := os.ReadFile(pubPath)
	if privErr == nil && pubErr == nil {
		if len(privBytes) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("private key size invalid in %s", privPath)
		}
		if len(pubBytes) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("public key size invalid in %s", pubPath)
		}
		if err := os.Chmod(privPath, 0o600); err != nil {
			return nil, err
		}
		return &Identity{
			PrivateKey:  ed25519.PrivateKey(privBytes),
			PublicKey:   ed25519.PublicKey(pubBytes),
			Fingerprint: fingerprintForPub(ed25519.PublicKey(pubBytes)),
		}, nil
	}
	if privErr != nil && !errors.Is(privErr, os.ErrNotExist) {
		return nil, privErr
	}
	if pubErr != nil && !errors.Is(pubErr, os.ErrNotExist) {
		return nil, pubErr
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(privPath, priv, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(pubPath, pub, 0o644); err != nil {
		return nil, err
	}
	return &Identity{PrivateKey: priv, PublicKey: pub, Fingerprint: fingerprintForPub(pub)}, nil
}

func PublicKeyB64(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

func ParsePublicKeyB64(v string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil {
		return nil, err
	}
	if len(b) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key size: %d", len(b))
	}
	return ed25519.PublicKey(b), nil
}

func CanonicalSignBytes(env Envelope) ([]byte, error) {
	// Deterministic signing payload:
	// - `sig` is excluded
	// - struct fields preserve stable key ordering
	// - `body` is carried as raw JSON bytes
	se := signableEnvelope{
		Proto:           env.Proto,
		Type:            env.Type,
		FromUser:        env.FromUser,
		FromFingerprint: env.FromFingerprint,
		ToUser:          env.ToUser,
		TS:              env.TS,
		Nonce:           env.Nonce,
		Body:            env.Body,
	}
	return json.Marshal(se)
}

func SignEnvelope(priv ed25519.PrivateKey, env *Envelope) error {
	payload, err := CanonicalSignBytes(*env)
	if err != nil {
		return err
	}
	h := sha256.Sum256(payload)
	sig := ed25519.Sign(priv, h[:])
	env.Sig = base64.StdEncoding.EncodeToString(sig)
	return nil
}

func VerifyEnvelope(pub ed25519.PublicKey, env Envelope) (bool, error) {
	payload, err := CanonicalSignBytes(env)
	if err != nil {
		return false, err
	}
	h := sha256.Sum256(payload)
	sig, err := base64.StdEncoding.DecodeString(env.Sig)
	if err != nil {
		return false, err
	}
	return ed25519.Verify(pub, h[:], sig), nil
}

func RandomNonce(n int) (string, error) {
	if n <= 0 {
		n = 24
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// NonceCache tracks seen nonces for anti-replay checks.
type NonceCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	items map[string]time.Time
}

func NewNonceCache(ttl time.Duration) *NonceCache {
	return &NonceCache{ttl: ttl, items: make(map[string]time.Time)}
}

// SeenOrAdd returns true if key is still active, otherwise stores it and returns false.
func (n *NonceCache) SeenOrAdd(key string, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	for k, exp := range n.items {
		if now.After(exp) {
			delete(n.items, k)
		}
	}
	if exp, ok := n.items[key]; ok && now.Before(exp) {
		return true
	}
	n.items[key] = now.Add(n.ttl)
	return false
}
