package export

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const (
	validTokenA = "{\n  \"token\": {\n    \"access_token\": \"acc-a\",\n    \"refresh_token\": \"ref-a\",\n    \"token_type\": \"Bearer\"\n  },\n  \"auth_method\": \"consumer\",\n  \"id_token_email\": \"a@example.com\"\n}\n"
	validTokenB = `{"token":{"access_token":"acc-b","refresh_token":"ref-b","token_type":"Bearer"},"auth_method":"consumer","id_token_email":"b@example.com"}`
)

func TestTokenReplacesWithExactBytesAndMode0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "export")
	target := filepath.Join(dir, "antigravity-oauth-token")

	if err := Token(target, []byte(validTokenA)); err != nil {
		t.Fatalf("initial Token() error: %v", err)
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %o, want 700", dirInfo.Mode().Perm())
	}

	if err := Token(target, []byte(validTokenB)); err != nil {
		t.Fatalf("replacement Token() error: %v", err)
	}

	got, err := Read(target)
	if err != nil {
		t.Fatalf("Read() error: %v", err)
	}
	if !bytes.Equal(got, []byte(validTokenB)) {
		t.Fatalf("Read() = %q, want %q", got, validTokenB)
	}

	info, err := os.Stat(target)
	if err != nil {
		t.Fatalf("stat target: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("target perm = %o, want 600", info.Mode().Perm())
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir() error: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "antigravity-oauth-token" {
		names := make([]string, len(entries))
		for i, e := range entries {
			names[i] = e.Name()
		}
		t.Fatalf("unexpected directory entries: %v", names)
	}
}

func TestTokenInvalidLeavesExistingUntouched(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "antigravity-oauth-token")

	if err := Token(target, []byte(validTokenA)); err != nil {
		t.Fatalf("seed Token() error: %v", err)
	}

	invalidCases := []struct {
		name string
		data []byte
	}{
		{name: "empty", data: nil},
		{name: "bad json", data: []byte("{not json")},
		{name: "missing access token", data: []byte(`{"token":{"refresh_token":"ref"}}`)},
		{name: "missing refresh token", data: []byte(`{"token":{"access_token":"acc"}}`)},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := Token(target, tc.data); err == nil {
				t.Fatalf("Token(%s) = nil, want error", tc.name)
			}
			got, err := Read(target)
			if err != nil {
				t.Fatalf("Read() after invalid write error: %v", err)
			}
			if !bytes.Equal(got, []byte(validTokenA)) {
				t.Fatalf("existing file changed: got %q, want %q", got, validTokenA)
			}
			info, err := os.Stat(target)
			if err != nil {
				t.Fatalf("stat target: %v", err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("target perm = %o, want 600", info.Mode().Perm())
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatalf("ReadDir() error: %v", err)
			}
			if len(entries) != 1 || entries[0].Name() != "antigravity-oauth-token" {
				names := make([]string, len(entries))
				for i, e := range entries {
					names[i] = e.Name()
				}
				t.Fatalf("unexpected directory entries: %v", names)
			}
		})
	}
}

func TestReadMissingFile(t *testing.T) {
	_, err := Read(filepath.Join(t.TempDir(), "does-not-exist"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Read(missing) err = %v, want os.ErrNotExist", err)
	}
}
