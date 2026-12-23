// Package probe executes agy in an isolated HOME to query quota and account identity.
package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"agyquota/internal/atomicfile"
	"agyquota/internal/domain"
	"agyquota/internal/usage"
)

// ErrInvalidToken indicates agy rejected the stored OAuth token.
var ErrInvalidToken = errors.New("invalid token")

// ErrUnreachable indicates agy failed to execute, timed out, or returned an unexpected error.
var ErrUnreachable = errors.New("agy unreachable")

const (
	defaultAgyPath = "agy"
	defaultTimeout = 15 * time.Second
)

var signedInEmailRe = regexp.MustCompile(`Signed in as (\S+) \(`)

// Result holds the outcome of a single account probe.
type Result struct {
	Quota     map[string]domain.QuotaGroup
	Email     string
	TokenJSON []byte
	Adopted   bool
}

// Runner invokes the agy CLI against an isolated probe HOME directory.
type Runner struct {
	AgyPath string
	Timeout time.Duration
}

// Probe writes tokenJSON under probeHome, runs "agy usage --json" and "agy login --status",
// and returns the parsed quota, detected email, and any updated token written back by agy.
func (r *Runner) Probe(probeHome string, tokenJSON []byte) (Result, error) {
	agyPath := r.AgyPath
	if agyPath == "" {
		agyPath = defaultAgyPath
	}
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	tokenDir := filepath.Join(probeHome, ".gemini", "antigravity-cli")
	if err := os.MkdirAll(tokenDir, 0o700); err != nil {
		return Result{}, err
	}
	tokenPath := filepath.Join(tokenDir, "antigravity-oauth-token")
	if err := atomicfile.WriteFile(tokenPath, tokenJSON, 0o600); err != nil {
		return Result{}, err
	}

	env := isolatedEnv(probeHome)

	stdout, stderr, ctxErr, err := runCommand(agyPath, env, timeout, "usage", "--json")
	if err != nil {
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			return Result{}, fmt.Errorf("%w: timeout after %s", ErrUnreachable, timeout)
		}
		combined := strings.ToLower(stderr + "\n" + stdout)
		if strings.Contains(combined, "sign in") {
			msg := strings.TrimSpace(stderr)
			if msg == "" {
				msg = strings.TrimSpace(stdout)
			}
			return Result{}, fmt.Errorf("%w: %s", ErrInvalidToken, msg)
		}
		msg := strings.TrimSpace(stderr)
		if msg != "" {
			return Result{}, fmt.Errorf("%w: %s", ErrUnreachable, msg)
		}
		return Result{}, fmt.Errorf("%w: %v", ErrUnreachable, err)
	}

	quota, err := usage.ParseOutput([]byte(stdout))
	if err != nil {
		return Result{}, err
	}

	res := Result{
		Quota:     quota,
		TokenJSON: tokenJSON,
	}

	statusTimeout := min(timeout, 5*time.Second)
	if sOut, sErr, _, err := runCommand(agyPath, env, statusTimeout, "login", "--status"); err == nil {
		if m := signedInEmailRe.FindStringSubmatch(sOut); len(m) == 2 {
			res.Email = m[1]
		} else if m := signedInEmailRe.FindStringSubmatch(sErr); len(m) == 2 {
			res.Email = m[1]
		}
	}

	if after, err := os.ReadFile(tokenPath); err == nil && !bytes.Equal(after, tokenJSON) {
		if domain.ValidateToken(after) == nil {
			res.TokenJSON = after
			res.Adopted = true
		}
	}
	return res, nil
}

func isolatedEnv(probeHome string) []string {
	env := []string{"HOME=" + probeHome}
	for _, key := range []string{"PATH", "TMPDIR", "USER"} {
		if val, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+val)
		}
	}
	return env
}

func runCommand(agyPath string, env []string, timeout time.Duration, args ...string) (stdout, stderr string, ctxErr, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, agyPath, args...)
	cmd.Env = env
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 100 * time.Millisecond

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err = cmd.Run()
	return outBuf.String(), errBuf.String(), ctx.Err(), err
}
