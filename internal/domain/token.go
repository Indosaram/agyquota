package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type tokenEnvelope struct {
	Token struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		TokenType    string `json:"token_type"`
		Expiry       string `json:"expiry"`
		ExpiresIn    int    `json:"expires_in"`
	} `json:"token"`
	AuthMethod string `json:"auth_method"`
	Email      string `json:"id_token_email"`
}

// ValidateToken checks that raw is an agy token document with the required fields.
func ValidateToken(raw []byte) error {
	if len(raw) == 0 {
		return errors.New("empty token document")
	}
	var env tokenEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("invalid token JSON: %w", err)
	}
	if strings.TrimSpace(env.Token.AccessToken) == "" {
		return errors.New("token.access_token is missing")
	}
	if strings.TrimSpace(env.Token.RefreshToken) == "" {
		return errors.New("token.refresh_token is missing")
	}
	return nil
}

// TokenEmail extracts id_token_email from a token document.
func TokenEmail(raw []byte) string {
	var env tokenEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return ""
	}
	return env.Email
}

// TokenExpiry returns the parsed token expiry if present.
func TokenExpiry(raw []byte) (time.Time, bool) {
	var env tokenEnvelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Token.Expiry == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, env.Token.Expiry)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
