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
	return []byte(`{"token":{"access_token":"` + access + `","token_type":"Bearer","refresh_token":"` + refresh + `","expiry":"2026-12-23T01:48:34+09:00","expires_in":3599},"auth_method":"consumer","id_token_email":"` + email + `"}`)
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
	writes   []string
}

func (k *stubKeychain) Read() (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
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

func TestSetupFileModeSymlinkAndBackup(t *testing.T) {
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

	configPath := filepath.Join(dir, "config", "client.json")
	cfg, summary, err := Setup(Options{
		Mount:      mountPath,
		Mode:       ModeFile,
		LocalToken: localPath,
		ConfigPath: configPath,
		NoKeychain: true,
	})
	if err != nil {
		t.Fatalf("Setup file mode failed: %v", err)
	}
	if cfg.Mode != ModeFile {
		t.Fatalf("cfg.Mode = %q, want %q", cfg.Mode, ModeFile)
	}
	if strings.Contains(summary, "acc-mount") || strings.Contains(summary, "acc-orig") {
		t.Fatalf("summary leaked token value: %s", summary)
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
	if info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected symlink at %s", localPath)
	}
	target, err := os.Readlink(localPath)
	if err != nil {
		t.Fatalf("readlink: %v", err)
	}
	if target != mountPath {
		t.Fatalf("symlink target = %q, want %q", target, mountPath)
	}

	agyBin := writeFakeAgy(t, dir, "Signed in as mount@example.com", 0)
	res := Check(cfg, nil, agyBin)
	if !res.OK {
		t.Fatalf("Check failed for file mode: %v", res.Details)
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

func TestCheckOKAndMismatches(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tok1 := sampleToken("ok@example.com", "acc-ok-1", "ref-ok-1")
	tok2 := sampleToken("other@example.com", "acc-other-2", "ref-other-2")
	if err := os.WriteFile(mountPath, tok1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, tok1, 0o600); err != nil {
		t.Fatal(err)
	}
	agyOK := writeFakeAgy(t, dir, "Signed in as ok@example.com", 0)
	kc := &stubKeychain{val: domain.EncodeKeychainValue(tok1)}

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
	for _, d := range res.Details {
		if strings.Contains(d, "acc-ok-1") || strings.Contains(d, "ref-ok-1") {
			t.Fatalf("Check detail leaked token value: %s", d)
		}
	}

	if err := os.WriteFile(localPath, tok2, 0o600); err != nil {
		t.Fatal(err)
	}
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on local file mismatch")
	}

	if err := os.WriteFile(localPath, tok1, 0o600); err != nil {
		t.Fatal(err)
	}
	kc.val = domain.EncodeKeychainValue(tok2)
	res = Check(cfg, kc, agyOK)
	if res.OK {
		t.Fatalf("expected failure on keychain mismatch")
	}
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
