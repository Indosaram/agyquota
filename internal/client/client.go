// Package client configures and runs the client-side token sync for agyquota.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"agyquota/internal/atomicfile"
	"agyquota/internal/domain"
)

const (
	ModeSync = "sync"
	ModeFile = "file"

	defaultPollSeconds     = 2
	defaultKeychainTimeout = 10 * time.Second
	launchAgentLabel       = "ai.indo.agyquota.sync"
	backupTokenName        = "backup-antigravity-oauth-token"
	backupKeychainName     = "keychain-backup.txt"
	checkAgyTimeout        = 5 * time.Second
)

// ErrKeychainNotFound is returned when the requested keychain item does not exist.
var ErrKeychainNotFound = errors.New("keychain item not found")

// Config holds client-side sync configuration.
type Config struct {
	Mode        string `json:"mode"`
	Mount       string `json:"mount,omitempty"`
	Server      string `json:"server,omitempty"`
	APIKey      string `json:"api_key,omitempty"`
	LocalToken  string `json:"local_token"`
	PollSeconds int    `json:"poll_seconds"`
	NoKeychain  bool   `json:"no_keychain,omitempty"`
}

// Keychain abstracts reading and writing the OS credential store entry.
type Keychain interface {
	Read() (string, error)
	Write(value string) error
}

// ContextKeychain is an optional Keychain extension supporting cancellation and deadlines.
type ContextKeychain interface {
	Keychain
	ReadContext(ctx context.Context) (string, error)
	WriteContext(ctx context.Context, value string) error
}

// SecurityKeychain accesses the macOS Keychain via the security CLI.
type SecurityKeychain struct {
	Service string
	Account string
	Bin     string
	Timeout time.Duration
}

// DefaultTokenPath returns ~/.gemini/antigravity-cli/antigravity-oauth-token.
func DefaultTokenPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".gemini", "antigravity-cli", "antigravity-oauth-token")
	}
	return filepath.Join(home, ".gemini", "antigravity-cli", "antigravity-oauth-token")
}

// DefaultConfigPath returns ~/.config/agyquota/client.json.
func DefaultConfigPath() string {
	return filepath.Join(DefaultBackupDir(), "client.json")
}

// DefaultBackupDir returns ~/.config/agyquota.
func DefaultBackupDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".config", "agyquota")
	}
	return filepath.Join(home, ".config", "agyquota")
}

// LoadConfig reads and parses a client configuration JSON file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read client config: %w", err)
	}
	var cfg *Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse client config: %w", err)
	}
	if cfg == nil {
		return nil, errors.New("parse client config: config is null")
	}
	return cfg, nil
}

// SaveConfig atomically writes cfg to path with mode 0600.
func SaveConfig(path string, cfg *Config) error {
	if cfg == nil {
		return errors.New("client config is nil")
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal client config: %w", err)
	}
	data = append(data, '\n')
	if err := atomicfile.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write client config: %w", err)
	}
	return nil
}

func (k *SecurityKeychain) bin() string {
	if k.Bin != "" {
		return k.Bin
	}
	return "security"
}

func (k *SecurityKeychain) service() string {
	if k.Service != "" {
		return k.Service
	}
	return domain.KeychainService
}

func (k *SecurityKeychain) account() string {
	if k.Account != "" {
		return k.Account
	}
	return domain.KeychainAccount
}

func (k *SecurityKeychain) timeout() time.Duration {
	if k.Timeout > 0 {
		return k.Timeout
	}
	return defaultKeychainTimeout
}

func (k *SecurityKeychain) commandContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, k.timeout())
}

// Read returns the raw keychain password value with trailing newlines trimmed.
// Only exit status 44 (item not found) wraps ErrKeychainNotFound; other
// failures (for example a locked keychain) return a separate error with stderr.
func (k *SecurityKeychain) Read() (string, error) {
	return k.ReadContext(context.Background())
}

// ReadContext behaves like Read but honors ctx cancellation and k.Timeout.
func (k *SecurityKeychain) ReadContext(ctx context.Context) (string, error) {
	runCtx, cancel := k.commandContext(ctx)
	defer cancel()
	cmd := exec.CommandContext(runCtx, k.bin(), "find-generic-password", "-s", k.service(), "-a", k.account(), "-w")
	cmd.WaitDelay = 500 * time.Millisecond
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return "", fmt.Errorf("run keychain read: %w", ctxErr)
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if exitErr.ExitCode() == 44 {
				return "", fmt.Errorf("%w: %v", ErrKeychainNotFound, err)
			}
			if msg := strings.TrimSpace(stderr.String()); msg != "" {
				return "", fmt.Errorf("%s: %w", msg, err)
			}
			return "", err
		}
		return "", fmt.Errorf("run keychain read: %w", err)
	}
	return strings.TrimRight(stdout.String(), "\r\n"), nil
}

// Write stores value via `security -i` so the value stays off argv.
func (k *SecurityKeychain) Write(value string) error {
	return k.WriteContext(context.Background(), value)
}

// WriteContext behaves like Write but honors ctx cancellation and k.Timeout.
func (k *SecurityKeychain) WriteContext(ctx context.Context, value string) error {
	if strings.ContainsAny(value, "\"\r\n") {
		return errors.New("keychain value contains invalid control or quote characters")
	}
	if strings.ContainsAny(k.service(), "\"\r\n") || strings.ContainsAny(k.account(), "\"\r\n") {
		return errors.New("keychain service or account contains invalid control or quote characters")
	}
	runCtx, cancel := k.commandContext(ctx)
	defer cancel()
	line := fmt.Sprintf("add-generic-password -U -s %q -a %q -w %q\n", k.service(), k.account(), value)
	cmd := exec.CommandContext(runCtx, k.bin(), "-i")
	cmd.WaitDelay = 500 * time.Millisecond
	cmd.Stdin = strings.NewReader(line)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return fmt.Errorf("keychain write failed: %w", ctxErr)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return fmt.Errorf("keychain write failed: %s: %w", msg, err)
		}
		return fmt.Errorf("keychain write failed: %w", err)
	}
	return nil
}

func readKeychain(ctx context.Context, kc Keychain) (string, error) {
	if ck, ok := kc.(ContextKeychain); ok {
		return ck.ReadContext(ctx)
	}
	return kc.Read()
}

func writeKeychain(ctx context.Context, kc Keychain, value string) error {
	if ck, ok := kc.(ContextKeychain); ok {
		return ck.WriteContext(ctx, value)
	}
	return kc.Write(value)
}

func tokenRefreshToken(raw []byte) string {
	var env struct {
		Token struct {
			RefreshToken string `json:"refresh_token"`
		} `json:"token"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return ""
	}
	return env.Token.RefreshToken
}

// tokenNewerSameRefresh reports whether candidate is a valid token for the same
// refresh_token as base with a parseable expiry strictly after base's expiry
// (or any parseable expiry when base has none).
func tokenNewerSameRefresh(candidate, base []byte) bool {
	if err := domain.ValidateToken(candidate); err != nil {
		return false
	}
	baseRefresh := tokenRefreshToken(base)
	candRefresh := tokenRefreshToken(candidate)
	if baseRefresh == "" || candRefresh != baseRefresh {
		return false
	}
	candExp, candOK := domain.TokenExpiry(candidate)
	if !candOK {
		return false
	}
	baseExp, baseOK := domain.TokenExpiry(base)
	if !baseOK {
		return true
	}
	return candExp.After(baseExp)
}

func mergeCanonicalToken(mountData []byte, candidates ...[]byte) []byte {
	canonical := mountData
	canonicalIsMount := true
	canonicalRefresh := tokenRefreshToken(canonical)
	if canonicalRefresh == "" {
		return canonical
	}
	canonicalExp, canonicalHasExp := domain.TokenExpiry(canonical)
	for _, cand := range candidates {
		if len(cand) == 0 || domain.ValidateToken(cand) != nil {
			continue
		}
		if tokenRefreshToken(cand) != canonicalRefresh {
			continue
		}
		candExp, candHasExp := domain.TokenExpiry(cand)
		if !candHasExp {
			continue
		}
		switch {
		case !canonicalHasExp:
			canonical = cand
			canonicalExp = candExp
			canonicalHasExp = true
			canonicalIsMount = false
		case candExp.After(canonicalExp):
			canonical = cand
			canonicalExp = candExp
			canonicalIsMount = false
		case candExp.Equal(canonicalExp) && !canonicalIsMount && bytes.Compare(cand, canonical) > 0:
			canonical = cand
		}
	}
	return canonical
}

func tokenMatchesOrNewer(actual, mountData []byte) (bool, string) {
	if bytes.Equal(actual, mountData) {
		return true, "matches mount"
	}
	if err := domain.ValidateToken(actual); err != nil {
		return false, fmt.Sprintf("invalid token: %v", err)
	}
	if tokenRefreshToken(actual) != tokenRefreshToken(mountData) {
		return false, "refresh_token differs from mount"
	}
	if tokenNewerSameRefresh(actual, mountData) {
		return true, "newer than mount for same refresh_token"
	}
	actualExp, actualOK := domain.TokenExpiry(actual)
	mountExp, mountOK := domain.TokenExpiry(mountData)
	if !actualOK {
		return false, "token expiry missing or invalid and bytes differ from mount"
	}
	if mountOK && actualExp.Before(mountExp) {
		return false, "token expiry is earlier than mount for same refresh_token"
	}
	return false, "token differs from mount without a later expiry"
}

// Options configures Setup.
type Options struct {
	Mount        string
	Server       string
	APIKey       string
	HTTPClient   *http.Client
	Mode         string
	LocalToken   string
	ConfigPath   string
	NoKeychain   bool
	InstallAgent bool
	BinaryPath   string
	Keychain     Keychain
}

// Setup validates options, backs up existing credentials once, configures the
// chosen mode, and optionally installs a LaunchAgent on darwin.
func Setup(opts Options) (*Config, string, error) {
	mode := opts.Mode
	if mode == "" {
		mode = ModeSync
	}
	if mode != ModeSync && mode != ModeFile {
		return nil, "", fmt.Errorf("invalid mode %q (want %q or %q)", mode, ModeSync, ModeFile)
	}
	hasMount := strings.TrimSpace(opts.Mount) != ""
	hasServer := strings.TrimSpace(opts.Server) != ""
	if hasMount == hasServer {
		return nil, "", errors.New("exactly one of mount path or server URL is required")
	}
	var (
		mountPath       string
		serverURL       string
		apiKey          string
		initialETag     string
		initialRemote   []byte
		err             error
	)
	if hasServer {
		serverURL, err = NormalizeServerURL(opts.Server)
		if err != nil {
			return nil, "", err
		}
		apiKey = strings.TrimSpace(opts.APIKey)
		if apiKey == "" {
			return nil, "", errors.New("api key is required when using --server")
		}
		remoteData, etag, _, fetchErr := FetchRemoteToken(context.Background(), opts.HTTPClient, serverURL, apiKey, "")
		if fetchErr != nil {
			return nil, "", fmt.Errorf("fetch server token: %w", fetchErr)
		}
		if err := domain.ValidateToken(remoteData); err != nil {
			return nil, "", fmt.Errorf("invalid server token: %w", err)
		}
		initialETag = etag
		initialRemote = remoteData
	} else {
		mountPath, err = filepath.Abs(opts.Mount)
		if err != nil {
			return nil, "", fmt.Errorf("resolve mount path: %w", err)
		}
		mountData, readErr := os.ReadFile(mountPath)
		if readErr != nil {
			return nil, "", fmt.Errorf("read mount token: %w", readErr)
		}
		if err := domain.ValidateToken(mountData); err != nil {
			return nil, "", fmt.Errorf("invalid mount token: %w", err)
		}
	}

	localToken := opts.LocalToken
	if localToken == "" {
		localToken = DefaultTokenPath()
	}
	localToken, err = filepath.Abs(localToken)
	if err != nil {
		return nil, "", fmt.Errorf("resolve local token path: %w", err)
	}
	configPath := opts.ConfigPath
	if configPath == "" {
		configPath = DefaultConfigPath()
	}
	configPath, err = filepath.Abs(configPath)
	if err != nil {
		return nil, "", fmt.Errorf("resolve config path: %w", err)
	}
	configDir := filepath.Dir(configPath)

	var summary []string

	backupTokenPath := filepath.Join(configDir, backupTokenName)
	if _, statErr := os.Lstat(localToken); statErr == nil {
		if _, err := os.Stat(backupTokenPath); errors.Is(err, os.ErrNotExist) {
			raw, readErr := os.ReadFile(localToken)
			if errors.Is(readErr, os.ErrNotExist) {
				summary = append(summary, "no existing local token to back up")
			} else if readErr != nil {
				return nil, "", fmt.Errorf("read existing local token for backup: %w", readErr)
			} else {
				if err := atomicfile.WriteFile(backupTokenPath, raw, 0o600); err != nil {
					return nil, "", fmt.Errorf("backup local token: %w", err)
				}
				summary = append(summary, fmt.Sprintf("backed up local token to %s", backupTokenPath))
			}
		} else if err != nil {
			return nil, "", fmt.Errorf("stat backup token: %w", err)
		} else {
			summary = append(summary, fmt.Sprintf("local token backup already exists at %s", backupTokenPath))
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return nil, "", fmt.Errorf("stat local token: %w", statErr)
	}

	noKeychain := opts.NoKeychain || mode == ModeFile
	kc := opts.Keychain
	if !noKeychain && kc == nil {
		kc = &SecurityKeychain{
			Service: domain.KeychainService,
			Account: domain.KeychainAccount,
		}
	}

	if !noKeychain && kc != nil {
		backupKCPath := filepath.Join(configDir, backupKeychainName)
		if _, err := os.Stat(backupKCPath); errors.Is(err, os.ErrNotExist) {
			raw, readErr := kc.Read()
			if readErr == nil {
				if err := atomicfile.WriteFile(backupKCPath, []byte(raw), 0o600); err != nil {
					return nil, "", fmt.Errorf("backup keychain value: %w", err)
				}
				summary = append(summary, fmt.Sprintf("backed up keychain item to %s", backupKCPath))
			} else if errors.Is(readErr, ErrKeychainNotFound) {
				summary = append(summary, "no existing keychain item to back up")
			} else {
				summary = append(summary, fmt.Sprintf("keychain backup skipped: %v", readErr))
			}
		} else if err == nil {
			summary = append(summary, fmt.Sprintf("keychain backup already exists at %s", backupKCPath))
		}
	}

	cfg := &Config{
		Mode:        mode,
		Mount:       mountPath,
		Server:      serverURL,
		APIKey:      apiKey,
		LocalToken:  localToken,
		PollSeconds: defaultPollSeconds,
		NoKeychain:  noKeychain,
	}

	switch mode {
	case ModeFile:
		syncer := &Syncer{
			Config:          cfg,
			HTTPClient:      opts.HTTPClient,
			lastETag:        initialETag,
			lastRemoteToken: initialRemote,
		}
		if _, syncErr := syncer.SyncOnce(); syncErr != nil {
			return nil, "", fmt.Errorf("initial file copy: %w", syncErr)
		}
		if err := SaveConfig(configPath, cfg); err != nil {
			return nil, "", err
		}
		sourceLabel := "mount"
		if cfg.Server != "" {
			sourceLabel = "server"
		}
		summary = append(summary, fmt.Sprintf("synced %s token to local regular file %s (mode=file, 0600, poll=%ds)", sourceLabel, localToken, cfg.PollSeconds))
		summary = append(summary, fmt.Sprintf("saved client config to %s (mode=file)", configPath))
		if runtime.GOOS == "darwin" {
			summary = append(summary, "note: on macOS, CLI agy reads Keychain before the token file; use mode=sync unless Keychain is unavailable")
		}
	case ModeSync:
		syncer := &Syncer{
			Config:          cfg,
			Keychain:        kc,
			HTTPClient:      opts.HTTPClient,
			lastETag:        initialETag,
			lastRemoteToken: initialRemote,
		}
		changed, syncErr := syncer.SyncOnce()
		if syncErr != nil {
			return nil, "", fmt.Errorf("initial sync: %w", syncErr)
		}
		if err := SaveConfig(configPath, cfg); err != nil {
			return nil, "", err
		}
		summary = append(summary, fmt.Sprintf("saved client config to %s (mode=sync, poll=%ds)", configPath, cfg.PollSeconds))
		if changed {
			summary = append(summary, fmt.Sprintf("synced local token file %s", localToken))
		} else {
			summary = append(summary, fmt.Sprintf("local token file %s already up to date", localToken))
		}
		if !noKeychain && kc != nil {
			summary = append(summary, fmt.Sprintf("synced keychain item %s/%s", domain.KeychainService, domain.KeychainAccount))
		}
	}

	if opts.InstallAgent {
		binaryPath := opts.BinaryPath
		if binaryPath != "" && (runtime.GOOS == "darwin" || strings.ContainsRune(binaryPath, os.PathSeparator)) {
			binaryPath, err = filepath.Abs(binaryPath)
			if err != nil {
				return nil, "", fmt.Errorf("resolve binary path: %w", err)
			}
		}
		agentLine, err := installAgent(binaryPath, configPath)
		if err != nil {
			return nil, "", err
		}
		summary = append(summary, agentLine)
	}

	return cfg, strings.Join(summary, "\n"), nil
}

func systemdExecArg(s string) string {
	if strings.ContainsAny(s, " \t\"'\\") {
		return strconv.Quote(s)
	}
	return s
}

func systemdUnit(binaryPath, configPath string) string {
	if binaryPath == "" {
		binaryPath = "agyquota"
	}
	return fmt.Sprintf("[Unit]\nDescription=agyquota client sync\n\n[Service]\nExecStart=%s client sync --config %s\nRestart=always\n\n[Install]\nWantedBy=default.target", systemdExecArg(binaryPath), systemdExecArg(configPath))
}

func launchAgentPlist(binaryPath, configPath string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>client</string>
    <string>sync</string>
    <string>--config</string>
    <string>%s</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
</dict>
</plist>
`, xmlEscape(launchAgentLabel), xmlEscape(binaryPath), xmlEscape(configPath))
}

func installAgent(binaryPath, configPath string) (string, error) {
	if configPath == "" {
		configPath = DefaultConfigPath()
	}
	absConfigPath, err := filepath.Abs(configPath)
	if err != nil {
		return "", fmt.Errorf("resolve config path: %w", err)
	}
	if runtime.GOOS != "darwin" {
		if binaryPath != "" && strings.ContainsRune(binaryPath, os.PathSeparator) {
			binaryPath, err = filepath.Abs(binaryPath)
			if err != nil {
				return "", fmt.Errorf("resolve binary path: %w", err)
			}
		}
		return "systemd unit example (~/.config/systemd/user/agyquota-sync.service):\n" + systemdUnit(binaryPath, absConfigPath), nil
	}
	if binaryPath == "" {
		return "", errors.New("binary path is required to install LaunchAgent")
	}
	absBinaryPath, err := filepath.Abs(binaryPath)
	if err != nil {
		return "", fmt.Errorf("resolve binary path: %w", err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	plistPath := filepath.Join(home, "Library", "LaunchAgents", launchAgentLabel+".plist")
	plist := launchAgentPlist(absBinaryPath, absConfigPath)
	if err := atomicfile.WriteFile(plistPath, []byte(plist), 0o644); err != nil {
		return "", fmt.Errorf("write LaunchAgent plist: %w", err)
	}
	domainTarget := "gui/" + strconv.Itoa(os.Getuid())
	serviceTarget := domainTarget + "/" + launchAgentLabel
	_ = exec.Command("launchctl", "bootout", serviceTarget).Run()
	cmd := exec.Command("launchctl", "bootstrap", domainTarget, plistPath)
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return "", fmt.Errorf("launchctl bootstrap failed: %w: %s", err, msg)
		}
		return "", fmt.Errorf("launchctl bootstrap failed: %w", err)
	}
	return fmt.Sprintf("installed and bootstrapped LaunchAgent %s", plistPath), nil
}

func xmlEscape(s string) string {
	r := strings.NewReplacer(
		"&", "&amp;",
		"<", "&lt;",
		">", "&gt;",
		"\"", "&quot;",
		"'", "&apos;",
	)
	return r.Replace(s)
}

// Syncer keeps the local token file and optional keychain entry aligned with Mount.
type Syncer struct {
	Config          *Config
	Keychain        Keychain
	HTTPClient      *http.Client
	Logf            func(format string, args ...any)
	lastETag        string
	lastRemoteToken []byte
}

func (s *Syncer) readSourceToken(ctx context.Context) ([]byte, error) {
	if strings.TrimSpace(s.Config.Server) != "" {
		data, etag, notModified, err := FetchRemoteToken(ctx, s.HTTPClient, s.Config.Server, s.Config.APIKey, s.lastETag)
		if err != nil {
			return nil, err
		}
		if notModified {
			if len(s.lastRemoteToken) > 0 {
				return s.lastRemoteToken, nil
			}
			data, etag, _, err = FetchRemoteToken(ctx, s.HTTPClient, s.Config.Server, s.Config.APIKey, "")
			if err != nil {
				return nil, err
			}
		}
		if err := domain.ValidateToken(data); err != nil {
			return nil, fmt.Errorf("invalid server token: %w", err)
		}
		s.lastETag = etag
		s.lastRemoteToken = append([]byte(nil), data...)
		return data, nil
	}
	mountData, err := os.ReadFile(s.Config.Mount)
	if err != nil {
		return nil, fmt.Errorf("read mount token: %w", err)
	}
	if err := domain.ValidateToken(mountData); err != nil {
		return nil, fmt.Errorf("invalid mount token: %w", err)
	}
	return mountData, nil
}

// SyncOnce validates the mount token, merges it with valid local file and
// keychain candidates, atomically updates LocalToken when changed, and updates
// Keychain when configured.
//
// Merge rule: mount is the canonical base. A valid local or keychain candidate
// replaces the current canonical only when its token.refresh_token matches the
// current canonical's and it has a parseable expiry strictly after the current
// canonical's expiry (or any parseable expiry when the current canonical has
// none). A different refresh_token indicates account rotation, so mount wins.
// Equal expiry keeps mount; between non-mount candidates with equal expiry the
// lexicographically greater bytes win so the result does not depend on candidate
// order. A local symlink is replaced by a regular 0600 file on sync. ModeFile
// never reads or writes the keychain, even from a legacy config.
//
// On a non-ErrKeychainNotFound keychain read error, LocalToken is still updated
// from mount/local candidates before the read error is returned. A keychain
// write failure likewise returns an error after LocalToken has been updated.
// The returned boolean reports whether LocalToken was written.
func (s *Syncer) SyncOnce() (bool, error) {
	return s.SyncOnceContext(context.Background())
}

// SyncOnceContext behaves like SyncOnce and passes ctx to ContextKeychain
// implementations so cancellation interrupts blocking keychain calls.
func (s *Syncer) SyncOnceContext(ctx context.Context) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if s.Config == nil {
		return false, errors.New("sync config is nil")
	}
	useKeychain := s.Config.Mode != ModeFile && !s.Config.NoKeychain
	if useKeychain && s.Keychain == nil {
		return false, errors.New("keychain is nil")
	}
	mountData, err := s.readSourceToken(ctx)
	if err != nil {
		return false, err
	}

	localData, localReadErr := os.ReadFile(s.Config.LocalToken)
	if localReadErr != nil && !errors.Is(localReadErr, os.ErrNotExist) {
		return false, fmt.Errorf("read local token: %w", localReadErr)
	}
	localNeedsRewrite := false
	if info, statErr := os.Lstat(s.Config.LocalToken); statErr == nil {
		localNeedsRewrite = info.Mode()&os.ModeSymlink != 0 || (info.Mode().IsRegular() && info.Mode().Perm() != 0o600)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return false, fmt.Errorf("stat local token: %w", statErr)
	}

	var (
		kcData    []byte
		kcValid   bool
		kcReadErr error
	)
	if useKeychain {
		var rawKC string
		rawKC, kcReadErr = readKeychain(ctx, s.Keychain)
		if kcReadErr == nil {
			if decoded, decErr := domain.DecodeKeychainValue(rawKC); decErr == nil {
				if domain.ValidateToken(decoded) == nil {
					kcData = decoded
					kcValid = true
				}
			}
		} else if ctx.Err() != nil {
			return false, fmt.Errorf("read keychain: %w", kcReadErr)
		}
	}

	canonical := mergeCanonicalToken(mountData, localData, kcData)

	changed := false
	if localReadErr != nil || localNeedsRewrite || !bytes.Equal(localData, canonical) {
		if err := atomicfile.WriteFile(s.Config.LocalToken, canonical, 0o600); err != nil {
			return false, fmt.Errorf("write local token: %w", err)
		}
		changed = true
	}

	if useKeychain {
		if kcReadErr != nil && !errors.Is(kcReadErr, ErrKeychainNotFound) {
			return changed, fmt.Errorf("read keychain: %w", kcReadErr)
		}
		if !kcValid || !bytes.Equal(kcData, canonical) {
			if err := writeKeychain(ctx, s.Keychain, domain.EncodeKeychainValue(canonical)); err != nil {
				return changed, fmt.Errorf("write keychain: %w", err)
			}
		}
	}

	return changed, nil
}

// SyncLoop runs SyncOnce on every PollSeconds tick (minimum 1 second) until ctx is canceled.
func (s *Syncer) SyncLoop(ctx context.Context) error {
	if s.Config == nil {
		return errors.New("sync config is nil")
	}
	interval := time.Duration(s.Config.PollSeconds) * time.Second
	if interval < time.Second {
		interval = time.Second
	}
	return s.syncLoopWithInterval(ctx, interval)
}

func (s *Syncer) syncLoopWithInterval(ctx context.Context, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			changed, err := s.SyncOnceContext(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				if s.Logf != nil {
					s.Logf("sync error: %v", err)
				}
				continue
			}
			if changed && s.Logf != nil {
				if s.Config.Server != "" {
					s.Logf("synced local token from server")
				} else {
					s.Logf("synced local token from mount")
				}
			}
		}
	}
}

func hasSignedInPrefix(s string) bool {
	const prefix = "signed in as"
	if len(s) < len(prefix) || !strings.EqualFold(s[:len(prefix)], prefix) {
		return false
	}
	return len(s) == len(prefix) || s[len(prefix)] == ' ' || s[len(prefix)] == '\t'
}

func parseAgyStatusEmail(out string) string {
	const prefix = "signed in as"
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if !hasSignedInPrefix(trimmed) || len(trimmed) <= len(prefix) {
			continue
		}
		fields := strings.Fields(trimmed[len(prefix):])
		if len(fields) > 0 {
			return strings.Trim(fields[0], ".,;:()[]<>\"'")
		}
	}
	return ""
}

// CheckResult summarizes client health checks.
type CheckResult struct {
	OK      bool
	Details []string
}

// Check verifies mount validity, local token alignment, keychain alignment,
// and `agy login --status` output without exposing token values.
func Check(cfg *Config, kc Keychain, agyPath string) CheckResult {
	res := CheckResult{OK: true}
	if cfg == nil {
		res.OK = false
		res.Details = append(res.Details, "FAIL config: nil")
		return res
	}

	var (
		mountData []byte
		err       error
	)
	if strings.TrimSpace(cfg.Server) != "" {
		mountData, _, _, err = FetchRemoteToken(context.Background(), nil, cfg.Server, cfg.APIKey, "")
		if err != nil {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL server: %v", err))
			return res
		}
		if err := domain.ValidateToken(mountData); err != nil {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL server token invalid: %v", err))
			return res
		}
		res.Details = append(res.Details, fmt.Sprintf("OK server valid (%s)", cfg.Server))
	} else {
		mountData, err = os.ReadFile(cfg.Mount)
		if err != nil {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL mount: %v", err))
			return res
		}
		if err := domain.ValidateToken(mountData); err != nil {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL mount token invalid: %v", err))
			return res
		}
		res.Details = append(res.Details, fmt.Sprintf("OK mount valid (%s)", cfg.Mount))
	}

	switch cfg.Mode {
	case ModeFile, ModeSync:
		localData, readErr := os.ReadFile(cfg.LocalToken)
		if readErr != nil {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL local token: %v", readErr))
		} else if ok, reason := tokenMatchesOrNewer(localData, mountData); !ok {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL local token: %s", reason))
		} else {
			res.Details = append(res.Details, fmt.Sprintf("OK local token %s (%s)", reason, cfg.LocalToken))
		}
	default:
		res.OK = false
		res.Details = append(res.Details, fmt.Sprintf("FAIL unknown mode %q", cfg.Mode))
	}

	if cfg.Mode != ModeFile && !cfg.NoKeychain {
		if kc == nil {
			res.OK = false
			res.Details = append(res.Details, "FAIL keychain check: keychain is nil")
		} else {
			rawKC, kcErr := kc.Read()
			if kcErr != nil {
				res.OK = false
				res.Details = append(res.Details, fmt.Sprintf("FAIL keychain read: %v", kcErr))
			} else {
				decoded, decErr := domain.DecodeKeychainValue(rawKC)
				if decErr != nil {
					res.OK = false
					res.Details = append(res.Details, fmt.Sprintf("FAIL keychain decode: %v", decErr))
				} else if ok, reason := tokenMatchesOrNewer(decoded, mountData); !ok {
					res.OK = false
					res.Details = append(res.Details, fmt.Sprintf("FAIL keychain token: %s", reason))
				} else {
					res.Details = append(res.Details, fmt.Sprintf("OK keychain token %s", reason))
				}
			}
		}
	}

	if agyPath == "" {
		agyPath = "agy"
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkAgyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, agyPath, "login", "--status")
	out, cmdErr := cmd.CombinedOutput()
	outStr := strings.TrimSpace(string(out))
	if cmdErr != nil {
		res.OK = false
		if outStr != "" {
			res.Details = append(res.Details, fmt.Sprintf("FAIL agy login --status: %v (%s)", cmdErr, outStr))
		} else {
			res.Details = append(res.Details, fmt.Sprintf("FAIL agy login --status: %v", cmdErr))
		}
	} else if !hasSignedInPrefix(outStr) {
		res.OK = false
		res.Details = append(res.Details, fmt.Sprintf("FAIL agy login --status unexpected output: %q", outStr))
	} else {
		mountEmail := strings.TrimSpace(domain.TokenEmail(mountData))
		statusEmail := parseAgyStatusEmail(outStr)
		if mountEmail != "" && statusEmail != "" && !strings.EqualFold(statusEmail, mountEmail) {
			res.OK = false
			res.Details = append(res.Details, fmt.Sprintf("FAIL agy email mismatch: status=%s mount=%s", statusEmail, mountEmail))
		} else {
			res.Details = append(res.Details, fmt.Sprintf("OK agy status: %s", outStr))
		}
	}

	return res
}
