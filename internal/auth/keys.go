// Package auth manages server-issued API keys for remote agyquota clients.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"agyquota/internal/atomicfile"
)

const keyPrefix = "agyk_"

// KeyRecord is persisted in auth-keys.json. The plaintext secret is never stored.
type KeyRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name,omitempty"`
	Prefix    string `json:"prefix"`
	Hash      string `json:"hash"`
	CreatedAt string `json:"created_at"`
	RevokedAt string `json:"revoked_at,omitempty"`
}

// Active reports whether the key has not been revoked.
func (k KeyRecord) Active() bool {
	return k.RevokedAt == ""
}

type keyFile struct {
	Keys []KeyRecord `json:"keys"`
}

// HashKey returns the lowercase hex SHA-256 digest of a plaintext API key.
func HashKey(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// Generate creates a new cryptographically random key record and returns both
// the record (with only the SHA-256 hash) and the one-time plaintext key.
func Generate(name string, now time.Time) (KeyRecord, string, error) {
	idBytes := make([]byte, 6)
	if _, err := rand.Read(idBytes); err != nil {
		return KeyRecord{}, "", fmt.Errorf("generate key id: %w", err)
	}
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return KeyRecord{}, "", fmt.Errorf("generate key secret: %w", err)
	}
	plaintext := keyPrefix + hex.EncodeToString(secretBytes)
	rec := KeyRecord{
		ID:        hex.EncodeToString(idBytes),
		Name:      strings.TrimSpace(name),
		Prefix:    plaintext[:len(keyPrefix)+8] + "...",
		Hash:      HashKey(plaintext),
		CreatedAt: now.UTC().Format(time.RFC3339),
	}
	return rec, plaintext, nil
}

// Load reads key records from path. Missing files return an empty slice and nil error.
func Load(path string) ([]KeyRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []KeyRecord{}, nil
		}
		return nil, fmt.Errorf("read auth keys: %w", err)
	}
	var kf keyFile
	if err := json.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("parse auth keys: %w", err)
	}
	if kf.Keys == nil {
		return []KeyRecord{}, nil
	}
	return kf.Keys, nil
}

// Save atomically writes key records to path with mode 0600.
func Save(path string, keys []KeyRecord) error {
	if keys == nil {
		keys = []KeyRecord{}
	}
	data, err := json.MarshalIndent(keyFile{Keys: keys}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal auth keys: %w", err)
	}
	data = append(data, '\n')
	if err := atomicfile.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write auth keys: %w", err)
	}
	return nil
}

// Create generates a new key, appends it to path, and returns the record and
// one-time plaintext key. Caller should hold the store lock.
func Create(path, name string, now time.Time) (KeyRecord, string, error) {
	keys, err := Load(path)
	if err != nil {
		return KeyRecord{}, "", err
	}
	rec, plaintext, err := Generate(name, now)
	if err != nil {
		return KeyRecord{}, "", err
	}
	keys = append(keys, rec)
	if err := Save(path, keys); err != nil {
		return KeyRecord{}, "", err
	}
	return rec, plaintext, nil
}

// EnsureActive returns an active key if one already exists, or creates a new
// default key and returns its one-time plaintext value (created=true).
// Caller should hold the store lock.
func EnsureActive(path, defaultName string, now time.Time) (rec KeyRecord, plaintext string, created bool, err error) {
	keys, err := Load(path)
	if err != nil {
		return KeyRecord{}, "", false, err
	}
	for _, k := range keys {
		if k.Active() {
			return k, "", false, nil
		}
	}
	rec, plaintext, err = Generate(defaultName, now)
	if err != nil {
		return KeyRecord{}, "", false, err
	}
	keys = append(keys, rec)
	if err := Save(path, keys); err != nil {
		return KeyRecord{}, "", false, err
	}
	return rec, plaintext, true, nil
}

// Revoke marks the key matching id as revoked. Caller should hold the store lock.
func Revoke(path, id string, now time.Time) (KeyRecord, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return KeyRecord{}, errors.New("key id is required")
	}
	keys, err := Load(path)
	if err != nil {
		return KeyRecord{}, err
	}
	for i := range keys {
		if keys[i].ID == id {
			if !keys[i].Active() {
				return keys[i], fmt.Errorf("key %q is already revoked", id)
			}
			keys[i].RevokedAt = now.UTC().Format(time.RFC3339)
			if err := Save(path, keys); err != nil {
				return KeyRecord{}, err
			}
			return keys[i], nil
		}
	}
	return KeyRecord{}, fmt.Errorf("key %q not found", id)
}

// Verify checks whether plaintext matches any active key record using
// constant-time comparison across all active keys.
func Verify(keys []KeyRecord, plaintext string) (KeyRecord, bool) {
	if strings.TrimSpace(plaintext) == "" {
		return KeyRecord{}, false
	}
	target := []byte(HashKey(plaintext))
	var matched KeyRecord
	found := false
	for _, k := range keys {
		if !k.Active() || len(k.Hash) != len(target) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(k.Hash), target) == 1 {
			matched = k
			found = true
		}
	}
	return matched, found
}
