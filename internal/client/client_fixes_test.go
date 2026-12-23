package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"agyquota/internal/domain"
)

func writeFakeLaunchctl(t *testing.T, dir, logFile string, bootstrapExit int, bootstrapErrMsg string) string {
	t.Helper()
	scriptPath := filepath.Join(dir, "launchctl")
	errLine := ":"
	if bootstrapErrMsg != "" {
		errLine = "echo " + shellQuote(bootstrapErrMsg) + " >&2"
	}
	script := `#!/bin/sh
printf '%s\n' "$*" >> ` + shellQuote(logFile) + `
if [ "$1" = "bootout" ]; then
  if [ "${BOOTOUT_EXIT:-0}" != "0" ]; then
    echo "Boot-out failed: 3: No such process" >&2
    exit "$BOOTOUT_EXIT"
  fi
  exit 0
fi
if [ "$1" = "bootstrap" ]; then
  if [ ` + strconv.Itoa(bootstrapExit) + ` -ne 0 ]; then
    ` + errLine + `
    exit ` + strconv.Itoa(bootstrapExit) + `
  fi
  exit 0
fi
echo "unexpected launchctl args: $*" >&2
exit 2
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake launchctl: %v", err)
	}
	return scriptPath
}

func TestSetupResolvesRelativePathsAndInstallsAgentWithConfig(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("LaunchAgent bootstrap test runs on darwin")
	}
	tmpRoot := t.TempDir()
	fakeHome := filepath.Join(tmpRoot, "home")
	workDir := filepath.Join(tmpRoot, "work")
	binDir := filepath.Join(tmpRoot, "bin")
	for _, d := range []string{fakeHome, workDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("HOME", fakeHome)
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	launchLog := filepath.Join(tmpRoot, "launchctl.log")
	writeFakeLaunchctl(t, binDir, launchLog, 0, "")
	t.Setenv("BOOTOUT_EXIT", "3")

	secStore := filepath.Join(tmpRoot, "kc.val")
	secLog := filepath.Join(tmpRoot, "kc.log")
	secBin := writeFakeSecurity(t, binDir, secStore, secLog)
	kc := &SecurityKeychain{
		Service: domain.KeychainService,
		Account: domain.KeychainAccount,
		Bin:     secBin,
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origWD) }()

	relMount := filepath.Join("rel", "mount-token")
	relLocal := filepath.Join("rel", "local-token")
	relConfig := filepath.Join("rel", "client.json")
	relBinary := filepath.Join("rel", "agyquota")
	if err := os.MkdirAll(filepath.Join(workDir, "rel"), 0o700); err != nil {
		t.Fatal(err)
	}
	tok := sampleToken("agent@example.com", "acc-agent", "ref-agent")
	if err := os.WriteFile(relMount, tok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(relBinary, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	absMount, _ := filepath.Abs(relMount)
	absLocal, _ := filepath.Abs(relLocal)
	absConfig, _ := filepath.Abs(relConfig)
	absBinary, _ := filepath.Abs(relBinary)
	plistPath := filepath.Join(fakeHome, "Library", "LaunchAgents", launchAgentLabel+".plist")
	uid := strconv.Itoa(os.Getuid())
	wantBootout := fmt.Sprintf("bootout gui/%s/%s", uid, launchAgentLabel)
	wantBootstrap := fmt.Sprintf("bootstrap gui/%s %s", uid, plistPath)

	t.Run("initial setup resolves abs paths and ignores bootout error", func(t *testing.T) {
		cfg, _, err := Setup(Options{
			Mount:        relMount,
			Mode:         ModeSync,
			LocalToken:   relLocal,
			ConfigPath:   relConfig,
			InstallAgent: true,
			BinaryPath:   relBinary,
			Keychain:     kc,
		})
		if err != nil {
			t.Fatalf("Setup with InstallAgent failed: %v", err)
		}
		if cfg.Mount != absMount || cfg.LocalToken != absLocal {
			t.Fatalf("cfg paths not absolute: mount=%q local=%q (want %q, %q)", cfg.Mount, cfg.LocalToken, absMount, absLocal)
		}
		loaded, err := LoadConfig(absConfig)
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if loaded.Mount != absMount || loaded.LocalToken != absLocal {
			t.Fatalf("saved config paths not absolute: %+v", loaded)
		}

		plistBytes, err := os.ReadFile(plistPath)
		if err != nil {
			t.Fatalf("read plist: %v", err)
		}
		plist := string(plistBytes)
		wantArgs := strings.Join([]string{
			"    <string>" + xmlEscape(absBinary) + "</string>",
			"    <string>client</string>",
			"    <string>sync</string>",
			"    <string>--config</string>",
			"    <string>" + xmlEscape(absConfig) + "</string>",
		}, "\n")
		if !strings.Contains(plist, wantArgs) {
			t.Fatalf("plist missing expected ProgramArguments:\n%s", plist)
		}

		logBytes, err := os.ReadFile(launchLog)
		if err != nil {
			t.Fatalf("read launchctl log: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
		if len(lines) != 2 || lines[0] != wantBootout || lines[1] != wantBootstrap {
			t.Fatalf("launchctl calls = %q, want [%q %q]", lines, wantBootout, wantBootstrap)
		}
	})

	t.Run("re-setup runs bootout before bootstrap", func(t *testing.T) {
		t.Setenv("BOOTOUT_EXIT", "0")
		if _, _, err := Setup(Options{
			Mount:        relMount,
			Mode:         ModeSync,
			LocalToken:   relLocal,
			ConfigPath:   relConfig,
			InstallAgent: true,
			BinaryPath:   relBinary,
			Keychain:     kc,
		}); err != nil {
			t.Fatalf("re-Setup failed: %v", err)
		}
		logBytes, err := os.ReadFile(launchLog)
		if err != nil {
			t.Fatalf("read launchctl log after re-setup: %v", err)
		}
		lines := strings.Split(strings.TrimSpace(string(logBytes)), "\n")
		if len(lines) != 4 || lines[2] != wantBootout || lines[3] != wantBootstrap {
			t.Fatalf("launchctl re-setup calls = %q, want second pair [%q %q]", lines, wantBootout, wantBootstrap)
		}
	})

	t.Run("bootstrap failure returns error", func(t *testing.T) {
		writeFakeLaunchctl(t, binDir, launchLog, 5, "simulated bootstrap failure")
		_, _, err := Setup(Options{
			Mount:        relMount,
			Mode:         ModeSync,
			LocalToken:   relLocal,
			ConfigPath:   relConfig,
			InstallAgent: true,
			BinaryPath:   relBinary,
			Keychain:     kc,
		})
		if err == nil {
			t.Fatal("expected error when launchctl bootstrap fails")
		}
		if !strings.Contains(err.Error(), "simulated bootstrap failure") {
			t.Fatalf("bootstrap error should include stderr, got %v", err)
		}
	})
}

func TestSystemdUnitIncludesConfig(t *testing.T) {
	unit := systemdUnit("/usr/local/bin/agyquota", "/etc/agyquota/client.json")
	want := "ExecStart=/usr/local/bin/agyquota client sync --config /etc/agyquota/client.json"
	if !strings.Contains(unit, want) {
		t.Fatalf("systemd unit missing %q:\n%s", want, unit)
	}

	spaced := systemdUnit("/opt/my bin/agyquota", "/tmp/my dir/client.json")
	wantSpaced := `ExecStart="/opt/my bin/agyquota" client sync --config "/tmp/my dir/client.json"`
	if !strings.Contains(spaced, wantSpaced) {
		t.Fatalf("systemd unit missing quoted %q:\n%s", wantSpaced, spaced)
	}
}

func TestCheckEmailComparison(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tokWithEmail := sampleToken("User@Example.com", "acc-1", "ref-1")
	tokNoEmail := []byte(`{"token":{"access_token":"acc-2","token_type":"Bearer","refresh_token":"ref-2","expiry":"2026-12-23T01:48:34+09:00","expires_in":3599},"auth_method":"consumer"}`)
	cfg := &Config{Mode: ModeFile, Mount: mountPath, LocalToken: localPath, NoKeychain: true}

	t.Run("case-insensitive match", func(t *testing.T) {
		if err := os.WriteFile(mountPath, tokWithEmail, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(localPath, tokWithEmail, 0o600); err != nil {
			t.Fatal(err)
		}
		agyMatch := writeFakeAgy(t, t.TempDir(), "Signed in as user@example.com", 0)
		if res := Check(cfg, nil, agyMatch); !res.OK {
			t.Fatalf("expected OK on case-insensitive email match, got %v", res.Details)
		}
	})

	t.Run("email mismatch fails", func(t *testing.T) {
		if err := os.WriteFile(mountPath, tokWithEmail, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(localPath, tokWithEmail, 0o600); err != nil {
			t.Fatal(err)
		}
		agyMismatch := writeFakeAgy(t, t.TempDir(), "signed in as other@example.com", 0)
		res := Check(cfg, nil, agyMismatch)
		if res.OK {
			t.Fatalf("expected failure on email mismatch, got %v", res.Details)
		}
		foundFail := false
		for _, d := range res.Details {
			if strings.HasPrefix(d, "FAIL") && strings.Contains(d, "mismatch") {
				foundFail = true
			}
		}
		if !foundFail {
			t.Fatalf("expected FAIL email mismatch detail, got %v", res.Details)
		}
	})

	t.Run("token without email succeeds", func(t *testing.T) {
		if err := os.WriteFile(mountPath, tokNoEmail, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(localPath, tokNoEmail, 0o600); err != nil {
			t.Fatal(err)
		}
		agyOther := writeFakeAgy(t, t.TempDir(), "signed in as other@example.com", 0)
		if res := Check(cfg, nil, agyOther); !res.OK {
			t.Fatalf("expected OK when token has no email, got %v", res.Details)
		}
	})
}

func writeSleepingSecurity(t *testing.T, dir, startedFile string) string {
	t.Helper()
	scriptPath := filepath.Join(dir, "security")
	script := `#!/bin/sh
echo started > ` + shellQuote(startedFile) + `
exec sleep 30
`
	if err := os.WriteFile(scriptPath, []byte(script), 0o755); err != nil {
		t.Fatalf("write sleeping security: %v", err)
	}
	return scriptPath
}

func waitForFile(t *testing.T, path string, deadline time.Duration) {
	t.Helper()
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		select {
		case <-timer.C:
			t.Fatalf("timed out waiting for %s", path)
		case <-tick.C:
		}
	}
}

func TestSecurityKeychainTimeoutAndContextCancel(t *testing.T) {
	dir := t.TempDir()
	startedFile := filepath.Join(dir, "started")
	bin := writeSleepingSecurity(t, dir, startedFile)

	t.Run("timeout bounds hung read and write", func(t *testing.T) {
		kc := &SecurityKeychain{
			Service: domain.KeychainService,
			Account: domain.KeychainAccount,
			Bin:     bin,
			Timeout: 120 * time.Millisecond,
		}
		if _, err := kc.Read(); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Read timeout error = %v, want DeadlineExceeded", err)
		}
		if err := kc.Write("value"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Write timeout error = %v, want DeadlineExceeded", err)
		}
		if kc.timeout() != 120*time.Millisecond {
			t.Fatalf("kc.timeout() = %v, want 120ms", kc.timeout())
		}
		if (&SecurityKeychain{}).timeout() != defaultKeychainTimeout {
			t.Fatalf("default timeout = %v, want %v", (&SecurityKeychain{}).timeout(), defaultKeychainTimeout)
		}
	})

	t.Run("canceling sync loop interrupts running security exec", func(t *testing.T) {
		_ = os.Remove(startedFile)
		mountPath := filepath.Join(dir, "mount-tok")
		localPath := filepath.Join(dir, "local-tok")
		if err := os.WriteFile(mountPath, sampleToken("ctx@example.com", "acc-c", "ref-c"), 0o600); err != nil {
			t.Fatal(err)
		}
		loopKC := &SecurityKeychain{
			Service: domain.KeychainService,
			Account: domain.KeychainAccount,
			Bin:     bin,
			Timeout: 30 * time.Second,
		}
		s := &Syncer{
			Config:   &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, PollSeconds: 1},
			Keychain: loopKC,
		}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- s.syncLoopWithInterval(ctx, 20*time.Millisecond)
		}()

		waitForFile(t, startedFile, 2*time.Second)
		cancel()

		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("syncLoopWithInterval returned error on cancel: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("syncLoopWithInterval did not exit promptly after context cancel")
		}
	})
}

func TestSyncOnceContextNilKeychainAndLegacyFallback(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tok := sampleToken("u@example.com", "acc-1", "ref-1")
	if err := os.WriteFile(mountPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{Mode: ModeSync, Mount: mountPath, LocalToken: localPath, NoKeychain: false}

	t.Run("sync mode nil keychain errors in both SyncOnce and Check", func(t *testing.T) {
		nilKC := &Syncer{Config: cfg}
		if _, err := nilKC.SyncOnceContext(context.Background()); err == nil || !strings.Contains(err.Error(), "keychain is nil") {
			t.Fatalf("SyncOnceContext with nil keychain = %v, want error containing 'keychain is nil'", err)
		}
		if _, err := nilKC.SyncOnce(); err == nil || !strings.Contains(err.Error(), "keychain is nil") {
			t.Fatalf("SyncOnce with nil keychain = %v, want error containing 'keychain is nil'", err)
		}

		agyBin := writeFakeAgy(t, dir, "Signed in as u@example.com", 0)
		if err := os.WriteFile(localPath, tok, 0o600); err != nil {
			t.Fatal(err)
		}
		res := Check(cfg, nil, agyBin)
		if res.OK {
			t.Fatalf("Check with nil keychain should fail: %v", res.Details)
		}
	})

	t.Run("legacy Keychain without ReadContext falls back", func(t *testing.T) {
		stub := &stubKeychain{readErr: ErrKeychainNotFound}
		changed, err := (&Syncer{Config: cfg, Keychain: stub}).SyncOnceContext(context.Background())
		if err != nil {
			t.Fatalf("legacy Keychain fallback failed: %v", err)
		}
		if changed {
			t.Fatalf("changed = true, want false when local already matches mount")
		}
		if stub.reads != 1 || len(stub.writes) != 1 {
			t.Fatalf("stub reads=%d writes=%d, want 1 and 1", stub.reads, len(stub.writes))
		}
	})
}

func TestSetupDanglingSymlinkContinuesWithoutBackup(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	configPath := filepath.Join(dir, "cfg", "client.json")
	tok := sampleToken("u@example.com", "acc-d", "ref-d")
	if err := os.WriteFile(mountPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "does-not-exist"), localPath); err != nil {
		t.Fatal(err)
	}

	t.Run("dangling symlink ENOENT skipped", func(t *testing.T) {
		cfg, _, err := Setup(Options{
			Mount:      mountPath,
			Mode:       ModeFile,
			LocalToken: localPath,
			ConfigPath: configPath,
		})
		if err != nil {
			t.Fatalf("Setup with dangling symlink failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(configPath), backupTokenName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("dangling symlink should not produce backup file: err=%v", err)
		}
		info, err := os.Lstat(localPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 {
			t.Fatalf("local token not replaced with regular 0600 file: info=%v err=%v", info, err)
		}
		got, err := os.ReadFile(localPath)
		if err != nil || !bytes.Equal(got, tok) {
			t.Fatalf("local token mismatch after dangling symlink setup: err=%v", err)
		}
		if cfg.LocalToken != localPath {
			t.Fatalf("cfg.LocalToken = %q, want %q", cfg.LocalToken, localPath)
		}
	})

	t.Run("non-ENOENT backup read error stays fatal", func(t *testing.T) {
		dirLocal := filepath.Join(dir, "local-dir")
		if err := os.MkdirAll(dirLocal, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, _, err := Setup(Options{
			Mount:      mountPath,
			Mode:       ModeFile,
			LocalToken: dirLocal,
			ConfigPath: filepath.Join(dir, "cfg2", "client.json"),
		}); err == nil {
			t.Fatal("expected error when reading existing local token directory for backup")
		}
	})
}

func TestSyncOnceEnforces0600WhenBytesMatch(t *testing.T) {
	dir := t.TempDir()
	mountPath := filepath.Join(dir, "mount-tok")
	localPath := filepath.Join(dir, "local-tok")
	tok := sampleToken("perm@example.com", "acc-p", "ref-p")
	if err := os.WriteFile(mountPath, tok, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(localPath, tok, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(localPath, 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Syncer{Config: &Config{Mode: ModeFile, Mount: mountPath, LocalToken: localPath, NoKeychain: true}}
	changed, err := s.SyncOnce()
	if err != nil {
		t.Fatalf("SyncOnce failed: %v", err)
	}
	if !changed {
		t.Fatalf("changed = false, want true when fixing 0644 mode to 0600")
	}
	info, err := os.Stat(localPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("local token perm = %v, want 0600 (err=%v)", info.Mode().Perm(), err)
	}

	changed, err = s.SyncOnce()
	if err != nil || changed {
		t.Fatalf("second SyncOnce: changed=%v err=%v, want false nil", changed, err)
	}
}
