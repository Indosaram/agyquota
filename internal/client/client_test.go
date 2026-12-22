package client

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agyquota/internal/domain"
)

func sampleToken(email, access, refresh string) []byte {
	return sampleTokenWithExpiry(email, access, refresh, "2026-12-23T01:48:34+09:00")
}

func sampleTokenWithExpiry(email, access, refresh, expiry string) []byte {
	expField := ""
	if expiry != "" {
		expField = `,"expiry":"` + expiry + `"`
	}
	return []byte(`{"token":{"access_token":"` + access + `","token_type":"Bearer","refresh_token":"` + refresh + `"` + expField + `,"expires_in":3599},"auth_method":"consumer","id_token_email":"` + email + `"}`)
}

func writeFakeSecurity(t *testing.T, dir, storeFile, logFile string) string {
	t.Helper()
	scriptPath := filepath.Join(dir, "security")
	script := `#!/bin/sh
STORE=` + shellQuote(storeFile) + `
LOG=` + shellQuote(logFile) + `
if [ "$1" = "find-generic-password" ]; then
  if [ -f "$STORE" ]; then
    cat "$STORE"
    printf '\n'
    exit 0
  fi
  echo "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." >&2
  exit 44
fi
if [ "$1" = "-i" ]; then
  while IFS= read -r line; do
    printf '%s\n' "$line" >> "$LOG"
    if [ "${FAIL_WRITE:-0}" = "1" ]; then
      echo "simulated keychain write failure" >&2
      exit 1
    fi
    case "$line" in
      add-generic-password*-w\ *)
        val=$(printf '%s\n' "$line" | sed -n 's/.* -w "\(.*\)"$/\1/p')
        if [ -z "$val" ]; then
          val=$(printf '%s\n' "$line" | sed -n 's/.* -w \([^ ]*\)$/\1/p')
        fi
        printf '%s' "$val" > "$STORE"
        ;;
      *)
        echo "unexpected command: $line" >&2
        exit 2
        ;;
    esac
  done
  exit 0
fi
echo "unsupported args: $*" >&2
exit 2
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake security: %v", err)
	}
	return scriptPath
}

func writeFakeAgy(t *testing.T, dir, output string, exitCode int) string {
	t.Helper()
	scriptPath := filepath.Join(dir, "agy")
	script := `#!/bin/sh
if [ "$1" = "login" ] && [ "$2" = "--status" ]; then
  printf '%s\n' ` + shellQuote(output) + `
  exit ` + string(rune('0'+exitCode)) + `
fi
exit 2
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	return scriptPath
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

type stubKeychain struct {
	mu       sync.Mutex
	val      string
	readErr  error
	writeErr error
	reads    int
	writes   []string
}

func (k *stubKeychain) Read() (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reads++
	if k.readErr != nil {
		return "", k.readErr
	}
	return k.val, nil
}

func (k *stubKeychain) Write(value string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.writes = append(k.writes, value)
	if k.writeErr != nil {
		return k.writeErr
	}
	k.val = value
	return nil
}

func TestSecurityKeychainRoundtripAndNotFound(t *testing.T) {
	dir := t.TempDir()
	storeFile := filepath.Join(dir, "kc.val")
	logFile := filepath.Join(dir, "kc.log")
	bin := writeFakeSecurity(t, dir, storeFile, logFile)

	kc := &SecurityKeychain{
		Service: domain.KeychainService,
		Account: domain.KeychainAccount,
		Bin:     bin,
	}

	if _, err := kc.Read(); !errors.Is(err, ErrKeychainNotFound) {
		t.Fatalf("Read missing error = %v, want ErrKeychainNotFound", err)
	}

	tok := sampleToken("user@example.com", "acc-secret-1", "ref-secret-1")
	encoded := domain.EncodeKeychainValue(tok)
	if err := kc.Write(encoded); err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	logged, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	wantCmd := `add-generic-password -U -s "gemini" -a "antigravity" -w "` + encoded + `"` + "\n"
	if string(logged) != wantCmd {
		t.Fatalf("logged command = %q, want %q", string(logged), wantCmd)
	}

	gotRaw, err := kc.Read()
	if err != nil {
		t.Fatalf("Read after write failed: %v", err)
	}
	if gotRaw != encoded {
		t.Fatalf("Read value mismatch: got %q, want %q", gotRaw, encoded)
	}
	decoded, err := domain.DecodeKeychainValue(gotRaw)
	if err != nil {
		t.Fatalf("DecodeKeychainValue failed: %v", err)
	}
	if !bytes.Equal(decoded, tok) {
		t.Fatalf("decoded token mismatch")
	}
}

func TestSetupFileModeCopyAndBackup(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(mountPath), 0o700); err != nil {
		t.Fatal(err)
	}
	mountTok := sampleToken("mount@example.com", "acc-mount", "ref-mount")
	if err := os.WriteFile(mountPath, mountTok, 0o600); err != nil {
		t.Fatal(err)
	}

	localPath := filepath.Join(dir, "home", ".gemini", "antigravity-cli", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		t.Fatal(err)
	}
	origTok := sampleToken("orig@example.com", "acc-orig", "ref-orig")
	if err := os.WriteFile(localPath, origTok, 0o600); err != nil {
		t.Fatal(err)
	}

	// Pass NoKeychain: false and a failing keychain stub to verify ModeFile forces NoKeychain=true.
	kc := &stubKeychain{readErr: errors.New("keychain must not be accessed in file mode")}
	configPath := filepath.Join(dir, "config", "client.json")
	cfg, summary, err := Setup(Options{
		Mount:      mountPath,
		Mode:       ModeFile,
		LocalToken: localPath,
		ConfigPath: configPath,
		NoKeychain: false,
		Keychain:   kc,
	})
	if err != nil {
		t.Fatalf("Setup file mode failed: %v", err)
	}
	if cfg.Mode != ModeFile {
		t.Fatalf("cfg.Mode = %q, want %q", cfg.Mode, ModeFile)
	}
	if !cfg.NoKeychain {
		t.Fatalf("cfg.NoKeychain = false, want true in ModeFile")
	}
	if len(kc.writes) != 0 {
		t.Fatalf("keychain writes = %d, want 0 in ModeFile", len(kc.writes))
	}
	loaded, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if !loaded.NoKeychain {
		t.Fatalf("persisted config NoKeychain = false, want true")
	}
	if strings.Contains(summary, "acc-mount") || strings.Contains(summary, "acc-orig") || strings.Contains(summary, "ref-mount") || strings.Contains(summary, "ref-orig") {
		t.Fatalf("summary leaked token value: %s", summary)
	}
	if strings.Contains(strings.ToLower(summary), "symlink") || strings.Contains(summary, "linked ") {
		t.Fatalf("summary should describe copy/file mode, not symlink: %s", summary)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), backupKeychainName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("keychain backup should not be created in ModeFile: err=%v", err)
	}

	backupPath := filepath.Join(filepath.Dir(configPath), backupTokenName)
	backupData, err := os.ReadFile(backupPath)
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if !bytes.Equal(backupData, origTok) {
		t.Fatalf("backup contents do not match original token")
	}

	info, err := os.Lstat(localPath)
	if err != nil {
		t.Fatalf("lstat local token: %v", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected regular file, got symlink at %s", localPath)
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("expected regular file at %s, got mode %v", localPath, info.Mode())
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("local token perm = %v, want 0600", info.Mode().Perm())
	}
	gotLocal, err := os.ReadFile(localPath)
	if err != nil || !bytes.Equal(gotLocal, mountTok) {
		t.Fatalf("copied local token mismatch: err=%v", err)
	}

	agyBin := writeFakeAgy(t, dir, "Signed in as mount@example.com", 0)
	res := Check(cfg, nil, agyBin)
	if !res.OK {
		t.Fatalf("Check failed for file mode: %v", res.Details)
	}
	for _, d := range res.Details {
		if strings.Contains(strings.ToLower(d), "symlink") {
			t.Fatalf("Check detail should not mention symlink: %s", d)
		}
	}

	// Setup ModeFile must also replace a legacy symlink with a regular copied file.
	legacyDir := filepath.Join(dir, "legacy")
	legacyLocal := filepath.Join(legacyDir, "antigravity-oauth-token")
	legacyTarget := filepath.Join(legacyDir, "old-target")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacyTarget, origTok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(legacyTarget, legacyLocal); err != nil {
		t.Fatal(err)
	}
	legacyCfgPath := filepath.Join(dir, "legacy-cfg", "client.json")
	legacyCfg, _, err := Setup(Options{
		Mount:      mountPath,
		Mode:       ModeFile,
		LocalToken: legacyLocal,
		ConfigPath: legacyCfgPath,
	})
	if err != nil {
		t.Fatalf("Setup file mode over legacy symlink failed: %v", err)
	}
	info, err = os.Lstat(legacyLocal)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("legacy symlink was not replaced with regular 0600 file: info=%v err=%v", info, err)
	}
	legacyBackup, err := os.ReadFile(filepath.Join(filepath.Dir(legacyCfgPath), backupTokenName))
	if err != nil || !bytes.Equal(legacyBackup, origTok) {
		t.Fatalf("legacy symlink target was not backed up: err=%v", err)
	}
	if !legacyCfg.NoKeychain {
		t.Fatalf("legacyCfg.NoKeychain = false, want true")
	}

	// Check in ModeFile must still accept a legacy symlink when its content matches mount.
	symLocal := filepath.Join(dir, "sym-check", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(symLocal), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mountPath, symLocal); err != nil {
		t.Fatal(err)
	}
	res = Check(&Config{Mode: ModeFile, Mount: mountPath, LocalToken: symLocal, NoKeychain: true}, nil, agyBin)
	if !res.OK {
		t.Fatalf("Check should accept legacy symlink matching mount: %v", res.Details)
	}
}

func TestSetupSyncModeAndIdempotentSyncOnce(t *testing.T) {
	dir := t.TempDir()
	storeFile := filepath.Join(dir, "kc.val")
	logFile := filepath.Join(dir, "kc.log")
	secBin := writeFakeSecurity(t, dir, storeFile, logFile)
	kc := &SecurityKeychain{
		Service: domain.KeychainService,
		Account: domain.KeychainAccount,
		Bin:     secBin,
	}

	oldTok := sampleToken("old@example.com", "acc-old", "ref-old")
	oldKC := domain.EncodeKeychainValue(oldTok)
	if err := os.WriteFile(storeFile, []byte(oldKC), 0o600); err != nil {
		t.Fatal(err)
	}

	mountPath := filepath.Join(dir, "mount", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(mountPath), 0o700); err != nil {
		t.Fatal(err)
	}
	mountTok := sampleToken("new@example.com", "acc-new", "ref-new")
	if err := os.WriteFile(mountPath, mountTok, 0o600); err != nil {
		t.Fatal(err)
	}

	localPath := filepath.Join(dir, "local", "antigravity-oauth-token")
	if err := os.MkdirAll(filepath.Dir(localPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, oldTok, 0o600); err != nil {
		t.Fatal(err)
	}

	configPath := filepath.Join(dir, "config", "client.json")
	cfg, summary, err := Setup(Options{
		Mount:      mountPath,
		Mode:       ModeSync,
		LocalToken: localPath,
		ConfigPath: configPath,
		Keychain:   kc,
	})
	if err != nil {
		t.Fatalf("Setup sync mode failed: %v", err)
	}
	if strings.Contains(summary, "acc-new") || strings.Contains(summary, "acc-old") || strings.Contains(summary, oldKC) {
		t.Fatalf("summary leaked secrets: %s", summary)
	}

	gotTokBackup, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), backupTokenName))
	if err != nil || !bytes.Equal(gotTokBackup, oldTok) {
		t.Fatalf("local token backup mismatch: err=%v", err)
	}
	gotKCBackup, err := os.ReadFile(filepath.Join(filepath.Dir(configPath), backupKeychainName))
	if err != nil || string(gotKCBackup) != oldKC {
		t.Fatalf("keychain backup mismatch: err=%v", err)
	}

	loaded, err := LoadConfig(configPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if loaded.Mode != ModeSync || loaded.Mount != mountPath || loaded.LocalToken != localPath {
		t.Fatalf("loaded config mismatch: %+v", loaded)
	}

	gotLocal, err := os.ReadFile(localPath)
	if err != nil || !bytes.Equal(gotLocal, mountTok) {
		t.Fatalf("local token not updated: err=%v", err)
	}
	info, err := os.Stat(localPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("local token perm = %v, want 0600 (err=%v)", info.Mode().Perm(), err)
	}

	gotKC, err := kc.Read()
	if err != nil {
		t.Fatalf("kc.Read failed: %v", err)
	}
	decoded, err := domain.DecodeKeychainValue(gotKC)
	if err != nil || !bytes.Equal(decoded, mountTok) {
		t.Fatalf("keychain token mismatch: err=%v", err)
	}

	syncer := &Syncer{Config: cfg, Keychain: kc}
	changed, err := syncer.SyncOnce()
	if err != nil {
		t.Fatalf("second SyncOnce error: %v", err)
	}
	if changed {
		t.Fatalf("second SyncOnce changed = true, want false")
	}
}

func TestSyncOnceKeychainWriteFailureUpdatesLocalFile(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tok := sampleToken("u@example.com", "acc-1", "ref-1")
	if err := os.WriteFile(mountPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}

	kc := &stubKeychain{
		readErr:  ErrKeychainNotFound,
		writeErr: errors.New("boom"),
	}
	cfg := &Config{
		Mode:        ModeSync,
		Mount:       mountPath,
		LocalToken:  localPath,
		PollSeconds: 1,
	}
	syncer := &Syncer{Config: cfg, Keychain: kc}
	changed, err := syncer.SyncOnce()
	if err == nil {
		t.Fatalf("expected error on keychain write failure")
	}
	if !changed {
		t.Fatalf("expected changed=true because local file was updated")
	}
	gotLocal, readErr := os.ReadFile(localPath)
	if readErr != nil || !bytes.Equal(gotLocal, tok) {
		t.Fatalf("local file should still be updated despite keychain failure: err=%v", readErr)
	}
}

func TestSyncOnceMergeSameRefreshNewerLocalAndKeychain(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	t1 := sampleTokenWithExpiry("u@example.com", "acc-t1", "ref-same", "2026-12-23T01:00:00Z")
	t2 := sampleTokenWithExpiry("u@example.com", "acc-t2", "ref-same", "2026-12-23T02:00:00Z")
	t3 := sampleTokenWithExpiry("u@example.com", "acc-t3", "ref-same", "2026-12-23T03:00:00Z")
	cfg := &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, PollSeconds: 2}

	// Both local and keychain already hold the same newer token (t2 > mount t1): no writes.
	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, t2, 0o600); err != nil {
		t.Fatal(err)
	}
	kc := &stubKeychain{val: domain.EncodeKeychainValue(t2)}
	s := &Syncer{Config: cfg, Keychain: kc}
	changed, err := s.SyncOnce()
	if err != nil {
		t.Fatalf("SyncOnce unexpected error: %v", err)
	}
	if changed {
		t.Fatalf("changed = true, want false when local already holds newer same-refresh token")
	}
	if len(kc.writes) != 0 {
		t.Fatalf("keychain writes = %d, want 0", len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t2) {
		t.Fatalf("local token was reverted: got %s", got)
	}

	// Keychain newer than local (kc t3 > local t2 > mount t1): local promoted, keychain unchanged.
	kc = &stubKeychain{val: domain.EncodeKeychainValue(t3)}
	s = &Syncer{Config: cfg, Keychain: kc}
	changed, err = s.SyncOnce()
	if err != nil {
		t.Fatalf("SyncOnce promote keychain error: %v", err)
	}
	if !changed {
		t.Fatalf("changed = false, want true when promoting newer keychain token to local")
	}
	if len(kc.writes) != 0 {
		t.Fatalf("keychain writes = %d, want 0 when keychain already matches canonical", len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t3) {
		t.Fatalf("local token not promoted to keychain token")
	}

	// Local newer than keychain (local t3 > kc t1 == mount t1): local kept, keychain promoted.
	kc = &stubKeychain{val: domain.EncodeKeychainValue(t1)}
	s = &Syncer{Config: cfg, Keychain: kc}
	changed, err = s.SyncOnce()
	if err != nil {
		t.Fatalf("SyncOnce promote local error: %v", err)
	}
	if changed {
		t.Fatalf("changed = true, want false when local already equals canonical")
	}
	if len(kc.writes) != 1 {
		t.Fatalf("keychain writes = %d, want 1", len(kc.writes))
	}
	if gotDec, err := domain.DecodeKeychainValue(kc.val); err != nil || !bytes.Equal(gotDec, t3) {
		t.Fatalf("keychain was not promoted to newer local token: err=%v", err)
	}
}

func TestSyncOnceMergeMountNewerAndAccountRotationAndEqualExpiry(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	cfg := &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, PollSeconds: 2}

	t1 := sampleTokenWithExpiry("u@example.com", "acc-t1", "ref-same", "2026-12-23T01:00:00Z")
	t2 := sampleTokenWithExpiry("u@example.com", "acc-t2", "ref-same", "2026-12-23T02:00:00Z")
	t3 := sampleTokenWithExpiry("u@example.com", "acc-t3", "ref-same", "2026-12-23T03:00:00Z")

	// Same refresh, mount newer (server refresh): both local and keychain update.
	if err := os.WriteFile(mountPath, t3, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, t2, 0o600); err != nil {
		t.Fatal(err)
	}
	kc := &stubKeychain{val: domain.EncodeKeychainValue(t2)}
	changed, err := (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("mount newer SyncOnce error: %v", err)
	}
	if !changed || len(kc.writes) != 1 {
		t.Fatalf("mount newer: changed=%v kc.writes=%d, want true and 1", changed, len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t3) {
		t.Fatalf("local not updated to newer mount")
	}
	if dec, err := domain.DecodeKeychainValue(kc.val); err != nil || !bytes.Equal(dec, t3) {
		t.Fatalf("keychain not updated to newer mount: err=%v", err)
	}

	// Different refresh_token (account rotation) with later local/keychain expiry: mount wins.
	rotatedMount := sampleTokenWithExpiry("rot@example.com", "acc-rot", "ref-rotated", "2026-12-23T01:00:00Z")
	if err := os.WriteFile(mountPath, rotatedMount, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, t3, 0o600); err != nil {
		t.Fatal(err)
	}
	kc = &stubKeychain{val: domain.EncodeKeychainValue(t3)}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("rotation SyncOnce error: %v", err)
	}
	if !changed || len(kc.writes) != 1 {
		t.Fatalf("rotation: changed=%v kc.writes=%d, want true and 1", changed, len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, rotatedMount) {
		t.Fatalf("local not updated on account rotation")
	}
	if dec, err := domain.DecodeKeychainValue(kc.val); err != nil || !bytes.Equal(dec, rotatedMount) {
		t.Fatalf("keychain not updated on account rotation: err=%v", err)
	}

	// Equal expiry instant (different timezone format and access_token): mount base wins deterministically.
	t1Offset := sampleTokenWithExpiry("u@example.com", "acc-alt", "ref-same", "2026-12-23T10:00:00+09:00")
	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, t1Offset, 0o600); err != nil {
		t.Fatal(err)
	}
	kc = &stubKeychain{val: domain.EncodeKeychainValue(t1Offset)}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("equal expiry SyncOnce error: %v", err)
	}
	if !changed || len(kc.writes) != 1 {
		t.Fatalf("equal expiry: changed=%v kc.writes=%d, want true and 1", changed, len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t1) {
		t.Fatalf("mount should win on equal expiry")
	}
	if dec, err := domain.DecodeKeychainValue(kc.val); err != nil || !bytes.Equal(dec, t1) {
		t.Fatalf("keychain should converge to mount on equal expiry: err=%v", err)
	}
}

func TestSyncOnceMissingOrInvalidCandidatesAndExpiryEdge(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	cfg := &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, PollSeconds: 2}
	mountTok := sampleTokenWithExpiry("u@example.com", "acc-mount", "ref-1", "2026-12-23T01:00:00Z")
	if err := os.WriteFile(mountPath, mountTok, 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing local + invalid keychain value -> mount written to both.
	kc := &stubKeychain{val: "not-a-valid-keyring-value"}
	changed, err := (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("invalid keychain SyncOnce error: %v", err)
	}
	if !changed || len(kc.writes) != 1 {
		t.Fatalf("invalid keychain: changed=%v kc.writes=%d, want true and 1", changed, len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, mountTok) {
		t.Fatalf("local not written from mount")
	}
	if dec, err := domain.DecodeKeychainValue(kc.val); err != nil || !bytes.Equal(dec, mountTok) {
		t.Fatalf("keychain not repaired from mount: err=%v", err)
	}

	// Invalid local JSON + ErrKeychainNotFound -> mount written to both.
	if err := os.WriteFile(localPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	kc = &stubKeychain{readErr: ErrKeychainNotFound}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("missing keychain SyncOnce error: %v", err)
	}
	if !changed || len(kc.writes) != 1 {
		t.Fatalf("missing keychain: changed=%v kc.writes=%d, want true and 1", changed, len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, mountTok) {
		t.Fatalf("corrupt local not replaced by mount")
	}

	// Mount without expiry + valid local same refresh with parseable expiry -> local wins.
	noExpMount := sampleTokenWithExpiry("u@example.com", "acc-noexp", "ref-1", "")
	localWithExp := sampleTokenWithExpiry("u@example.com", "acc-withexp", "ref-1", "2026-12-23T01:00:00Z")
	if err := os.WriteFile(mountPath, noExpMount, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, localWithExp, 0o600); err != nil {
		t.Fatal(err)
	}
	kc = &stubKeychain{val: domain.EncodeKeychainValue(noExpMount)}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("no-expiry mount SyncOnce error: %v", err)
	}
	if changed || len(kc.writes) != 1 {
		t.Fatalf("no-expiry mount: changed=%v kc.writes=%d, want false and 1", changed, len(kc.writes))
	}
	if dec, err := domain.DecodeKeychainValue(kc.val); err != nil || !bytes.Equal(dec, localWithExp) {
		t.Fatalf("keychain should promote local token when mount lacks expiry: err=%v", err)
	}

	// Local without expiry + mount with expiry -> mount wins.
	if err := os.WriteFile(mountPath, mountTok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, noExpMount, 0o600); err != nil {
		t.Fatal(err)
	}
	kc = &stubKeychain{val: domain.EncodeKeychainValue(mountTok)}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil {
		t.Fatalf("no-expiry local SyncOnce error: %v", err)
	}
	if !changed || len(kc.writes) != 0 {
		t.Fatalf("no-expiry local: changed=%v kc.writes=%d, want true and 0", changed, len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, mountTok) {
		t.Fatalf("mount should win when local lacks expiry")
	}
}

func TestSyncOnceKeychainReadErrorUpdatesLocalFile(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	t1 := sampleTokenWithExpiry("u@example.com", "acc-1", "ref-1", "2026-12-23T01:00:00Z")
	t2 := sampleTokenWithExpiry("u@example.com", "acc-2", "ref-1", "2026-12-23T02:00:00Z")
	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}

	kc := &stubKeychain{readErr: errors.New("keychain locked")}
	cfg := &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, PollSeconds: 2}
	changed, err := (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err == nil {
		t.Fatalf("expected error on non-notfound keychain read failure")
	}
	if !changed {
		t.Fatalf("expected changed=true because local file should still be updated")
	}
	if len(kc.writes) != 0 {
		t.Fatalf("keychain writes = %d, want 0 on read error", len(kc.writes))
	}
	if got, readErr := os.ReadFile(localPath); readErr != nil || !bytes.Equal(got, t1) {
		t.Fatalf("local file should be updated from mount despite keychain read error: err=%v", readErr)
	}

	// Newer same-refresh local token must be preserved even when keychain read fails.
	if err := os.WriteFile(localPath, t2, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err == nil {
		t.Fatalf("expected error on non-notfound keychain read failure")
	}
	if changed {
		t.Fatalf("expected changed=false so newer local token is preserved")
	}
	if len(kc.writes) != 0 {
		t.Fatalf("keychain writes = %d, want 0 on read error", len(kc.writes))
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t2) {
		t.Fatalf("newer local token was reverted on keychain read error")
	}
}

func TestFileModeSyncOnceRotationEndToEnd(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount", "antigravity-oauth-token")
	localPath := filepath.Join(dir, "home", ".gemini", "antigravity-cli", "antigravity-oauth-token")
	configPath := filepath.Join(dir, "config", "client.json")
	if err := os.MkdirAll(filepath.Dir(mountPath), 0o700); err != nil {
		t.Fatal(err)
	}

	t1 := sampleTokenWithExpiry("a@example.com", "acc-a1", "ref-a", "2026-12-23T01:00:00Z")
	t2 := sampleTokenWithExpiry("a@example.com", "acc-a2", "ref-a", "2026-12-23T02:00:00Z")
	t3 := sampleTokenWithExpiry("a@example.com", "acc-a3", "ref-a", "2026-12-23T03:00:00Z")
	t4 := sampleTokenWithExpiry("a@example.com", "acc-a4", "ref-a", "2026-12-23T04:00:00Z")
	rotB := sampleTokenWithExpiry("b@example.com", "acc-b1", "ref-b", "2026-12-23T01:30:00Z")

	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := Setup(Options{Mount: mountPath, Mode: ModeFile, LocalToken: localPath, ConfigPath: configPath})
	if err != nil {
		t.Fatalf("Setup ModeFile failed: %v", err)
	}
	s := &Syncer{Config: cfg}

	assertRegularLocal := func(want []byte) {
		t.Helper()
		info, err := os.Lstat(localPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected regular 0600 local file: info=%v err=%v", info, err)
		}
		got, err := os.ReadFile(localPath)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("local file mismatch: got=%s want=%s err=%v", got, want, err)
		}
	}

	assertRegularLocal(t1)

	// Local refresh (same refresh_token, later expiry): SyncOnce leaves it alone.
	if err := os.WriteFile(localPath, t2, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err := s.SyncOnce()
	if err != nil || changed {
		t.Fatalf("local refresh: changed=%v err=%v, want false nil", changed, err)
	}
	assertRegularLocal(t2)

	// Server refresh (same refresh_token, even later expiry): local updates.
	if err := os.WriteFile(mountPath, t3, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = s.SyncOnce()
	if err != nil || !changed {
		t.Fatalf("server refresh: changed=%v err=%v, want true nil", changed, err)
	}
	assertRegularLocal(t3)

	// Another local refresh, followed by account rotation with earlier expiry: mount wins.
	if err := os.WriteFile(localPath, t4, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = s.SyncOnce()
	if err != nil || changed {
		t.Fatalf("second local refresh: changed=%v err=%v, want false nil", changed, err)
	}
	assertRegularLocal(t4)

	if err := os.WriteFile(mountPath, rotB, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = s.SyncOnce()
	if err != nil || !changed {
		t.Fatalf("account rotation: changed=%v err=%v, want true nil", changed, err)
	}
	assertRegularLocal(rotB)
}

func TestCheckOKAndMismatches(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tokMount := sampleTokenWithExpiry("ok@example.com", "acc-mount-1", "ref-ok-1", "2026-12-23T02:00:00Z")
	tokNewer := sampleTokenWithExpiry("ok@example.com", "acc-newer-1", "ref-ok-1", "2026-12-23T03:00:00Z")
	tokStale := sampleTokenWithExpiry("ok@example.com", "acc-stale-1", "ref-ok-1", "2026-12-23T01:00:00Z")
	tokEqualDiff := sampleTokenWithExpiry("ok@example.com", "acc-eq-1", "ref-ok-1", "2026-12-23T02:00:00Z")
	tokOther := sampleTokenWithExpiry("other@example.com", "acc-other-2", "ref-other-2", "2026-12-23T05:00:00Z")
	noSecrets := func(details []string) {
		t.Helper()
		secrets := []string{"acc-mount-1", "acc-newer-1", "acc-stale-1", "acc-eq-1", "acc-other-2", "ref-ok-1", "ref-other-2", domain.KeychainBase64Pfx}
		for _, d := range details {
			for _, sec := range secrets {
				if strings.Contains(d, sec) {
					t.Fatalf("Check detail leaked secret %q: %s", sec, d)
				}
			}
		}
	}

	if err := os.WriteFile(mountPath, tokMount, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, tokMount, 0o600); err != nil {
		t.Fatal(err)
	}
	agyOK := writeFakeAgy(t, dir, "Signed in as ok@example.com", 0)
	kc := &stubKeychain{val: domain.EncodeKeychainValue(tokMount)}

	cfg := &Config{
		Mode:        ModeSync,
		Mount:       mountPath,
		LocalToken:  localPath,
		PollSeconds: 2,
	}

	res := Check(cfg, kc, agyOK)
	if !res.OK {
		t.Fatalf("expected OK CheckResult, got details=%v", res.Details)
	}
	noSecrets(res.Details)

	// Newer same-refresh local and keychain are accepted.
	if err := os.WriteFile(localPath, tokNewer, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(cfg, kc, agyOK)
	if !res.OK {
		t.Fatalf("expected OK for newer local same refresh, got details=%v", res.Details)
	}
	noSecrets(res.Details)

	if err := os.WriteFile(localPath, tokMount, 0o600); err != nil {
		t.Fatal(err)
	}
	kc.val = domain.EncodeKeychainValue(tokNewer)
	res = Check(cfg, kc, agyOK)
	if !res.OK {
		t.Fatalf("expected OK for newer keychain same refresh, got details=%v", res.Details)
	}
	noSecrets(res.Details)

	// Stale earlier expiry same-refresh fails for local and keychain.
	kc.val = domain.EncodeKeychainValue(tokMount)
	if err := os.WriteFile(localPath, tokStale, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on stale local token")
	}
	noSecrets(res.Details)

	if err := os.WriteFile(localPath, tokMount, 0o600); err != nil {
		t.Fatal(err)
	}
	kc.val = domain.EncodeKeychainValue(tokStale)
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on stale keychain token")
	}
	noSecrets(res.Details)

	// Equal expiry with differing bytes fails.
	kc.val = domain.EncodeKeychainValue(tokMount)
	if err := os.WriteFile(localPath, tokEqualDiff, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on equal expiry differing bytes")
	}
	noSecrets(res.Details)

	// Different refresh_token fails even when expiry is later.
	if err := os.WriteFile(localPath, tokOther, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on local different refresh_token")
	}
	noSecrets(res.Details)

	if err := os.WriteFile(localPath, tokMount, 0o600); err != nil {
		t.Fatal(err)
	}
	kc.val = domain.EncodeKeychainValue(tokOther)
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on keychain different refresh_token")
	}
	noSecrets(res.Details)

	// Invalid local token fails without leaking contents.
	kc.val = domain.EncodeKeychainValue(tokMount)
	if err := os.WriteFile(localPath, []byte(`{"broken":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on invalid local token")
	}
	noSecrets(res.Details)

	// ModeFile accepts newer regular file and newer legacy symlink, rejects stale/different refresh.
	fileCfg := &Config{Mode: ModeFile, Mount: mountPath, LocalToken: localPath, NoKeychain: true}
	if err := os.WriteFile(localPath, tokNewer, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(fileCfg, nil, agyOK)
	if !res.OK {
		t.Fatalf("expected OK for ModeFile newer regular file, got details=%v", res.Details)
	}
	noSecrets(res.Details)

	if err := os.WriteFile(localPath, tokStale, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(fileCfg, nil, agyOK)
	if res.OK {
		t.Fatalf("expected failure for ModeFile stale regular file")
	}
	noSecrets(res.Details)

	newerTarget := filepath.Join(dir, "newer-target")
	if err := os.WriteFile(newerTarget, tokNewer, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(localPath)
	if err := os.Symlink(newerTarget, localPath); err != nil {
		t.Fatal(err)
	}
	res = Check(fileCfg, nil, agyOK)
	if !res.OK {
		t.Fatalf("expected OK for ModeFile legacy symlink with newer same refresh, got details=%v", res.Details)
	}
	noSecrets(res.Details)
}

func TestCheckAgyStatusFailure(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tok := sampleToken("ok@example.com", "acc-1", "ref-1")
	if err := os.WriteFile(mountPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}
	kc := &stubKeychain{val: domain.EncodeKeychainValue(tok)}
	cfg := &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, PollSeconds: 2}

	agyBad := writeFakeAgy(t, dir, "Not signed in", 0)
	res := Check(cfg, kc, agyBad)
	if res.OK {
		t.Fatalf("expected failure when agy output lacks Signed in as prefix")
	}
}

func TestSyncLoopCancelsAfterFirstTick(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tok := sampleToken("loop@example.com", "acc-loop", "ref-loop")
	if err := os.WriteFile(mountPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		Mode:        ModeSync,
		Mount:       mountPath,
		LocalToken:  localPath,
		PollSeconds: 1,
		NoKeychain:  true,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var logged int
	s := &Syncer{
		Config: cfg,
		Logf: func(string, ...any) {
			logged++
			cancel()
		},
	}

	done := make(chan error, 1)
	go func() {
		done <- s.syncLoopWithInterval(ctx, 50*time.Millisecond)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("syncLoopWithInterval returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		cancel()
		t.Fatal("timed out waiting for sync loop tick and cancel")
	}

	if logged == 0 {
		t.Fatalf("expected at least one sync log before cancel")
	}
	got, err := os.ReadFile(localPath)
	if err != nil || !bytes.Equal(got, tok) {
		t.Fatalf("local token not synced in loop: err=%v", err)
	}
}

func TestSecurityKeychainNonNotFoundExitIsNotNotFound(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "security")
	script := "#!/bin/sh\necho 'User interaction is not allowed.' >&2\nexit 36\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	kc := &SecurityKeychain{Service: domain.KeychainService, Account: domain.KeychainAccount, Bin: bin}
	_, err := kc.Read()
	if err == nil {
		t.Fatal("expected error for exit 36")
	}
	if errors.Is(err, ErrKeychainNotFound) {
		t.Fatalf("exit 36 must not map to ErrKeychainNotFound: %v", err)
	}
	if !strings.Contains(err.Error(), "User interaction is not allowed.") {
		t.Fatalf("error should include stderr, got %v", err)
	}
}

func TestMergeCanonicalTokenDeterministicOnEqualExpiryTie(t *testing.T) {
	mountTok := sampleTokenWithExpiry("u@example.com", "acc-m", "ref-1", "2026-12-23T01:00:00Z")
	a := sampleTokenWithExpiry("u@example.com", "acc-a", "ref-1", "2026-12-23T03:00:00Z")
	b := sampleTokenWithExpiry("u@example.com", "acc-z", "ref-1", "2026-12-23T03:00:00Z")
	ab := mergeCanonicalToken(mountTok, a, b)
	ba := mergeCanonicalToken(mountTok, b, a)
	if !bytes.Equal(ab, ba) {
		t.Fatalf("merge depends on candidate order: ab=%s ba=%s", ab, ba)
	}
	if !bytes.Equal(ab, b) {
		t.Fatalf("equal newer expiry should pick lexicographically greater candidate: got %s", ab)
	}
	spaced := sampleTokenWithExpiry("u@example.com", "acc-sp", " ref-1 ", "2026-12-23T04:00:00Z")
	if got := mergeCanonicalToken(mountTok, spaced); !bytes.Equal(got, mountTok) {
		t.Fatalf("refresh_token with whitespace must not match: got %s", got)
	}
}

func TestSyncOnceModeFileLegacyConfigSkipsKeychainAndConvertsSymlink(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	t1 := sampleTokenWithExpiry("u@example.com", "acc-1", "ref-1", "2026-12-23T01:00:00Z")
	t2 := sampleTokenWithExpiry("u@example.com", "acc-2", "ref-1", "2026-12-23T02:00:00Z")
	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(mountPath, localPath); err != nil {
		t.Fatal(err)
	}
	// Legacy config: mode=file but no_keychain is false. Keychain must still be ignored.
	cfg := &Config{Mode: ModeFile, Mount: mountPath, LocalToken: localPath, PollSeconds: 2, NoKeychain: false}
	kc := &stubKeychain{readErr: errors.New("keychain must not be read in file mode")}
	changed, err := (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil || !changed {
		t.Fatalf("symlink conversion: changed=%v err=%v, want true nil", changed, err)
	}
	if kc.reads != 0 || len(kc.writes) != 0 {
		t.Fatalf("file mode touched keychain: reads=%d writes=%d", kc.reads, len(kc.writes))
	}
	info, err := os.Lstat(localPath)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
		t.Fatalf("local token not converted to regular 0600: info=%v err=%v", info, err)
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t1) {
		t.Fatalf("converted local token mismatch")
	}
	if got, _ := os.ReadFile(mountPath); !bytes.Equal(got, t1) {
		t.Fatalf("mount target must not change")
	}
	agyBin := writeFakeAgy(t, dir, "Signed in as u@example.com", 0)
	if res := Check(cfg, kc, agyBin); !res.OK {
		t.Fatalf("legacy ModeFile Check failed: %v", res.Details)
	}
	if kc.reads != 0 {
		t.Fatalf("legacy ModeFile Check read keychain %d times", kc.reads)
	}
	// A newer same-refresh local token is preserved rather than reverted to mount.
	if err := os.WriteFile(localPath, t2, 0o600); err != nil {
		t.Fatal(err)
	}
	changed, err = (&Syncer{Config: cfg, Keychain: kc}).SyncOnce()
	if err != nil || changed {
		t.Fatalf("newer local: changed=%v err=%v, want false nil", changed, err)
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t2) {
		t.Fatalf("newer local token was reverted in file mode")
	}
	if kc.reads != 0 || len(kc.writes) != 0 {
		t.Fatalf("file mode touched keychain after local update: reads=%d writes=%d", kc.reads, len(kc.writes))
	}
}

func TestSetupFileModeMountSamePathAndNewerLocal(t *testing.T) {
	// Mount and local token are the same path: Setup must not delete the mount file.
	dir := t.TempDir()
	tokenPath := filepath.Join(dir, "token.json")
	t1 := sampleTokenWithExpiry("u@example.com", "acc-1", "ref-1", "2026-12-23T01:00:00Z")
	if err := os.WriteFile(tokenPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "cfg", "client.json")
	cfg, _, err := Setup(Options{Mount: tokenPath, Mode: ModeFile, LocalToken: tokenPath, ConfigPath: configPath})
	if err != nil {
		t.Fatalf("Setup with mount==local failed: %v", err)
	}
	if cfg.Mode != ModeFile || !cfg.NoKeychain {
		t.Fatalf("unexpected config: %+v", cfg)
	}
	if got, err := os.ReadFile(tokenPath); err != nil || !bytes.Equal(got, t1) {
		t.Fatalf("mount file damaged when mount==local: err=%v", err)
	}
	if _, err := os.Stat(configPath); err != nil {
		t.Fatalf("config not saved: %v", err)
	}

	// Re-running Setup on a newer same-refresh local token preserves the newer token.
	dir2 := t.TempDir()
	mountPath := filepath.Join(dir2, "mount.json")
	localPath := filepath.Join(dir2, "local.json")
	t2 := sampleTokenWithExpiry("u@example.com", "acc-2", "ref-1", "2026-12-23T02:00:00Z")
	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, t2, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg2Path := filepath.Join(dir2, "cfg", "client.json")
	if _, _, err := Setup(Options{Mount: mountPath, Mode: ModeFile, LocalToken: localPath, ConfigPath: cfg2Path}); err != nil {
		t.Fatalf("Setup second time failed: %v", err)
	}
	if got, _ := os.ReadFile(localPath); !bytes.Equal(got, t2) {
		t.Fatalf("Setup ModeFile reverted newer local token to mount")
	}
	backup, err := os.ReadFile(filepath.Join(filepath.Dir(cfg2Path), backupTokenName))
	if err != nil || !bytes.Equal(backup, t2) {
		t.Fatalf("backup should hold the pre-existing local token: err=%v", err)
	}
}

func TestSetupSyncModeFailureDoesNotSaveConfig(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount.json")
	t1 := sampleTokenWithExpiry("u@example.com", "acc-1", "ref-1", "2026-12-23T01:00:00Z")
	old := sampleTokenWithExpiry("old@example.com", "acc-old", "ref-old", "2026-12-23T01:00:00Z")
	if err := os.WriteFile(mountPath, t1, 0o600); err != nil {
		t.Fatal(err)
	}
	kc := &stubKeychain{val: domain.EncodeKeychainValue(old), writeErr: errors.New("write fail")}
	configPath := filepath.Join(dir, "cfg", "client.json")
	localPath := filepath.Join(dir, "local.json")
	if _, _, err := Setup(Options{Mount: mountPath, Mode: ModeSync, LocalToken: localPath, ConfigPath: configPath, Keychain: kc}); err == nil {
		t.Fatal("expected initial sync failure")
	}
	if _, err := os.Stat(configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("client config must not be saved after failed initial sync: err=%v", err)
	}
}

func TestLoadConfigRejectsNull(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "client.json")
	if err := os.WriteFile(path, []byte("null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := LoadConfig(path); err == nil || cfg != nil {
		t.Fatalf("LoadConfig(null) = %+v, %v; want nil, error", cfg, err)
	}
}
