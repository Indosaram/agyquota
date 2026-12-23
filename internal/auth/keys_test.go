package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCreateVerifyRevoke(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth-keys.json")
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)

	rec, plain, err := Create(path, "macbook", now)
	if err != nil {
		t.Fatalf("Create failed: %v", err)
	}
	if !strings.HasPrefix(plain, "agyk_") || len(plain) != len("agyk_")+64 {
		t.Fatalf("unexpected key format: %q", plain)
	}
	if rec.Name != "macbook" || !rec.Active() {
		t.Fatalf("unexpected record: %+v", rec)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read file: %v", err)
	}
	if strings.Contains(string(raw), plain) {
		t.Fatalf("plaintext key leaked to disk")
	}

	keys, err := Load(path)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	got, ok := Verify(keys, plain)
	if !ok || got.ID != rec.ID {
		t.Fatalf("Verify failed for valid key: ok=%v got=%+v", ok, got)
	}
	if _, ok := Verify(keys, plain+"x"); ok {
		t.Fatalf("Verify succeeded for invalid key")
	}

	if _, err := Revoke(path, rec.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("Revoke failed: %v", err)
	}
	keys, err = Load(path)
	if err != nil {
		t.Fatalf("Load after revoke failed: %v", err)
	}
	if _, ok := Verify(keys, plain); ok {
		t.Fatalf("Verify succeeded for revoked key")
	}
}

func TestEnsureActive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth-keys.json")
	now := time.Date(2026, 12, 23, 8, 0, 0, 0, time.UTC)

	rec1, plain1, created1, err := EnsureActive(path, "default", now)
	if err != nil {
		t.Fatalf("EnsureActive first call failed: %v", err)
	}
	if !created1 || plain1 == "" || rec1.ID == "" {
		t.Fatalf("expected new key on first call, got created=%v rec=%+v", created1, rec1)
	}

	rec2, plain2, created2, err := EnsureActive(path, "default", now.Add(time.Second))
	if err != nil {
		t.Fatalf("EnsureActive second call failed: %v", err)
	}
	if created2 || plain2 != "" || rec2.ID != rec1.ID {
		t.Fatalf("expected existing active key, got created=%v rec=%+v", created2, rec2)
	}
}
