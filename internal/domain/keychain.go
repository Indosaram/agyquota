package domain

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// macOS Keychain item that agy uses for its login.
const (
	KeychainService   = "gemini"
	KeychainAccount   = "antigravity"
	KeychainBase64Pfx = "go-keyring-base64:"
	KeychainHexPfx    = "go-keyring-encoded:"
)

// EncodeKeychainValue encodes a token document the way agy (go-keyring) stores it.
func EncodeKeychainValue(tokenJSON []byte) string {
	return KeychainBase64Pfx + base64.StdEncoding.EncodeToString(tokenJSON)
}

// DecodeKeychainValue decodes a go-keyring value (base64 or hex variant).
func DecodeKeychainValue(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	switch {
	case strings.HasPrefix(value, KeychainBase64Pfx):
		b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(value, KeychainBase64Pfx))
		if err != nil {
			return nil, fmt.Errorf("decode keychain base64: %w", err)
		}
		return b, nil
	case strings.HasPrefix(value, KeychainHexPfx):
		b, err := hex.DecodeString(strings.TrimPrefix(value, KeychainHexPfx))
		if err != nil {
			return nil, fmt.Errorf("decode keychain hex: %w", err)
		}
		return b, nil
	default:
		return nil, errors.New("unknown keychain value prefix")
	}
}
