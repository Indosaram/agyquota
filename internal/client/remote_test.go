package client

import (
	"bytes"
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agyquota/internal/auth"
	"agyquota/internal/domain"
	"agyquota/internal/export"
	"agyquota/internal/httpapi"
	"agyquota/internal/store"
)

func TestRemoteSetupSyncAndRevoke(t *testing.T) {
	dir := t.TempDir()
	exportPath := filepath.Join(dir, "export", "antigravity-oauth-token")
	keysPath := filepath.Join(dir, "auth-keys.json")
	now := time.Now().UTC()

	tok1 := []byte(`{"token":{"access_token":"ya29.one","refresh_token":"1//ref-1","expiry":"2026-12-30T00:00:00Z"},"id_token_email":"one@example.com"}`)
	tok2 := []byte(`{"token":{"access_token":"ya29.two","refresh_token":"1//ref-2","expiry":"2026-12-31T00:00:00Z"},"id_token_email":"two@example.com"}`)

	if err := export.Token(exportPath, tok1); err != nil {
		t.Fatalf("export tok1: %v", err)
	}
	rec, apiKey, err := auth.Create(keysPath, "remote-client", now)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	srv := &httpapi.Server{
		ExportPath: exportPath,
		KeysPath:   keysPath,
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	localToken := filepath.Join(dir, "client", "antigravity-oauth-token")
	cfgPath := filepath.Join(dir, "client", "client.json")

	// Setup with invalid key must fail.
	if _, _, err := Setup(Options{
		Server:     ts.URL,
		APIKey:     "agyk_invalid",
		Mode:       ModeFile,
		LocalToken: localToken,
		ConfigPath: cfgPath,
		NoKeychain: true,
	}); err == nil {
		t.Fatalf("expected setup failure with invalid key")
	}

	// Setup with valid key succeeds and writes local token + client.json.
	cfg, _, err := Setup(Options{
		Server:     ts.URL,
		APIKey:     apiKey,
		Mode:       ModeFile,
		LocalToken: localToken,
		ConfigPath: cfgPath,
		NoKeychain: true,
	})
	if err != nil {
		t.Fatalf("setup remote failed: %v", err)
	}
	got, err := os.ReadFile(localToken)
	if err != nil {
		t.Fatalf("read local token: %v", err)
	}
	if !bytes.Equal(got, tok1) {
		t.Fatalf("local token mismatch after setup")
	}

	// Syncer reuses ETag (304) when unchanged, and picks up rotated token when changed.
	syncer := &Syncer{Config: cfg}
	changed, err := syncer.SyncOnce()
	if err != nil {
		t.Fatalf("first SyncOnce failed: %v", err)
	}
	if changed {
		t.Fatalf("expected changed=false on unchanged token")
	}
	if syncer.lastETag == "" {
		t.Fatalf("expected lastETag to be populated")
	}

	// Second SyncOnce hits 304 Not Modified and remains valid.
	changed, err = syncer.SyncOnce()
	if err != nil {
		t.Fatalf("second SyncOnce (304) failed: %v", err)
	}
	if changed {
		t.Fatalf("expected changed=false on 304")
	}

	// Rotate server export token -> client picks up tok2.
	if err := export.Token(exportPath, tok2); err != nil {
		t.Fatalf("export tok2: %v", err)
	}
	changed, err = syncer.SyncOnce()
	if err != nil {
		t.Fatalf("third SyncOnce (rotated) failed: %v", err)
	}
	if !changed {
		t.Fatalf("expected changed=true after rotation")
	}
	got, _ = os.ReadFile(localToken)
	if !bytes.Equal(got, tok2) {
		t.Fatalf("local token did not update to tok2")
	}

	// Revoke key on server -> next SyncOnce fails with unauthorized.
	if _, err := auth.Revoke(keysPath, rec.ID, now.Add(time.Minute)); err != nil {
		t.Fatalf("revoke key: %v", err)
	}
	if _, err := syncer.SyncOnce(); err == nil {
		t.Fatalf("expected SyncOnce to fail after key revocation")
	}
}

func TestFetchRemotePool(t *testing.T) {
	st := store.New(t.TempDir())
	weekly := 55
	if err := st.SaveAccount(&domain.Account{ID: "ag-1", Health: domain.HealthOK, Quota: map[string]domain.QuotaGroup{domain.GroupClaude: {Weekly: &weekly, Enabled: true}}}); err != nil {
		t.Fatalf("save account: %v", err)
	}
	_, apiKey, err := auth.Create(st.AuthKeysPath(), "remote-client", time.Now())
	if err != nil {
		t.Fatalf("create key: %v", err)
	}
	ts := httptest.NewServer((&httpapi.Server{KeysPath: st.AuthKeysPath(), Store: st}).Handler())
	defer ts.Close()

	// A saved client config holds the /v1/token URL; the pool lives next to it.
	snap, err := FetchRemotePool(context.Background(), nil, ts.URL+"/v1/token", apiKey)
	if err != nil {
		t.Fatalf("FetchRemotePool: %v", err)
	}
	if len(snap.Accounts) != 1 || snap.Groups[domain.GroupClaude].Best != "ag-1" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
	if _, err := FetchRemotePool(context.Background(), nil, ts.URL, "agyk_invalid"); err == nil {
		t.Fatalf("expected rejection with invalid key")
	}
}
