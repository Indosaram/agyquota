package httpapi

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"agyquota/internal/auth"
	"agyquota/internal/export"
)

const sampleToken = `{"token":{"access_token":"ya29.test","refresh_token":"1//test-refresh","expiry":"2026-12-30T00:00:00Z"},"id_token_email":"user@example.com"}`

func TestServerAuthAndETag(t *testing.T) {
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "antigravity-oauth-token")
	keysPath := filepath.Join(dir, "auth-keys.json")
	now := time.Now().UTC()

	if err := export.Token(exportPath, []byte(sampleToken)); err != nil {
		t.Fatalf("export token: %v", err)
	}
	rec, key, err := auth.Create(keysPath, "client-1", now)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	s := &Server{
		ExportPath: exportPath,
		KeysPath:   keysPath,
	}
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// Health check works without auth.
	resp, err := http.Get(ts.URL + "/healthz")
	if err != nil {
		t.Fatalf("healthz: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d, want 200", resp.StatusCode)
	}

	// Missing auth -> 401.
	resp, err = http.Get(ts.URL + "/v1/token")
	if err != nil {
		t.Fatalf("unauth request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth status = %d, want 401", resp.StatusCode)
	}

	// Valid auth -> 200 + ETag.
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/token", nil)
	req.Header.Set("Authorization", "Bearer "+key)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("auth request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("auth status = %d, want 200", resp.StatusCode)
	}
	etag := resp.Header.Get("ETag")
	if etag == "" {
		t.Fatalf("missing ETag header")
	}

	// Conditional request with ETag -> 304.
	req304, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/token", nil)
	req304.Header.Set("Authorization", "Bearer "+key)
	req304.Header.Set("If-None-Match", etag)
	resp, err = http.DefaultClient.Do(req304)
	if err != nil {
		t.Fatalf("304 request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotModified {
		t.Fatalf("conditional status = %d, want 304", resp.StatusCode)
	}

	// Live revocation without restarting server -> 401.
	if _, err := auth.Revoke(keysPath, rec.ID, now.Add(time.Second)); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	reqRevoked, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/token", nil)
	reqRevoked.Header.Set("Authorization", "Bearer "+key)
	resp, err = http.DefaultClient.Do(reqRevoked)
	if err != nil {
		t.Fatalf("revoked request: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked status = %d, want 401", resp.StatusCode)
	}
}
