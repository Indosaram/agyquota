package probe

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agyquota/internal/domain"
)

func writeFakeAgy(t *testing.T, script string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agy")
	content := "#!/bin/sh\n" + script
	if err := os.WriteFile(path, []byte(content), 0o700); err != nil {
		t.Fatalf("write fake agy: %v", err)
	}
	return path
}

func TestProbeSuccessAndEnvIsolation(t *testing.T) {
	t.Setenv("SSH_CONNECTION", "1.2.3.4 22 5.6.7.8 22")
	t.Setenv("SSH_TTY", "/dev/ttys001")

	script := `
if [ -n "${SSH_CONNECTION:-}" ] || [ -n "${SSH_TTY:-}" ]; then
  echo "SSH env leaked" >&2
  exit 2
fi
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  [ -f "$HOME/.gemini/antigravity-cli/antigravity-oauth-token" ] || exit 3
  printf '{"status":"SUCCESS","response":"Gemini Models\\tWeekly Limit Remaining\\t40%%\\t2026-12-28T02:20:03Z\\nClaude and GPT models\\tFive Hour Limit Remaining\\t80%%\\t2026-12-23T02:36:40Z\\n"}\n'
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "--status" ]; then
  printf 'Signed in as user1@example.com (consumer)\n'
  exit 0
fi
exit 1
`
	agyPath := writeFakeAgy(t, script)
	probeHome := t.TempDir()
	token := []byte(`{"token":{"access_token":"a1","refresh_token":"r1"}}`)

	r := &Runner{AgyPath: agyPath, Timeout: 2 * time.Second}
	res, err := r.Probe(probeHome, token)
	if err != nil {
		t.Fatalf("Probe unexpected error: %v", err)
	}
	if res.Email != "user1@example.com" {
		t.Errorf("Email = %q, want user1@example.com", res.Email)
	}
	if res.Adopted {
		t.Errorf("Adopted = true, want false")
	}
	if !bytes.Equal(res.TokenJSON, token) {
		t.Errorf("TokenJSON = %q, want %q", res.TokenJSON, token)
	}
	gem, ok := res.Quota[domain.GroupGemini]
	if !ok || !gem.Enabled || gem.Weekly == nil || *gem.Weekly != 40 {
		t.Errorf("unexpected Gemini quota: %#v", gem)
	}
	claude, ok := res.Quota[domain.GroupClaude]
	if !ok || !claude.Enabled || claude.FiveHour == nil || *claude.FiveHour != 80 {
		t.Errorf("unexpected Claude quota: %#v", claude)
	}

	tokPath := filepath.Join(probeHome, ".gemini", "antigravity-cli", "antigravity-oauth-token")
	info, err := os.Stat(tokPath)
	if err != nil {
		t.Fatalf("Stat token file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 0600", perm)
	}
}

func TestProbeAdoptsRewrittenToken(t *testing.T) {
	script := `
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  printf '{"token":{"access_token":"new-a","refresh_token":"new-r"}}' > "$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
  printf '{"status":"SUCCESS","response":"Claude and GPT models\\tWeekly Limit Remaining\\t90%%\\t2026-12-28T02:20:03Z\\n"}\n'
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "--status" ]; then
  exit 1
fi
exit 1
`
	agyPath := writeFakeAgy(t, script)
	r := &Runner{AgyPath: agyPath, Timeout: 2 * time.Second}
	oldToken := []byte(`{"token":{"access_token":"old-a","refresh_token":"old-r"}}`)

	res, err := r.Probe(t.TempDir(), oldToken)
	if err != nil {
		t.Fatalf("Probe unexpected error: %v", err)
	}
	if !res.Adopted {
		t.Fatalf("Adopted = false, want true")
	}
	wantNew := []byte(`{"token":{"access_token":"new-a","refresh_token":"new-r"}}`)
	if !bytes.Equal(res.TokenJSON, wantNew) {
		t.Errorf("TokenJSON = %q, want %q", res.TokenJSON, wantNew)
	}
	if res.Email != "" {
		t.Errorf("Email = %q, want empty on non-fatal login --status failure", res.Email)
	}
}

func TestProbeInvalidToken(t *testing.T) {
	script := `
echo "Please sign in to view account usage." >&2
exit 1
`
	agyPath := writeFakeAgy(t, script)
	r := &Runner{AgyPath: agyPath, Timeout: 2 * time.Second}

	_, err := r.Probe(t.TempDir(), []byte(`{"token":{"access_token":"bad","refresh_token":"bad"}}`))
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want errors.Is ErrInvalidToken", err)
	}
}

func TestProbeIgnoresInvalidRewrittenToken(t *testing.T) {
	cases := []struct {
		name    string
		payload string
	}{
		{name: "malformed json", payload: `{not json`},
		{name: "missing refresh_token", payload: `{"token":{"access_token":"new-a"}}`},
		{name: "missing access_token", payload: `{"token":{"refresh_token":"new-r"}}`},
		{name: "empty file", payload: ``},
	}
	oldToken := []byte(`{"token":{"access_token":"old-a","refresh_token":"old-r"}}`)

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			payloadFile := filepath.Join(t.TempDir(), "bad-token")
			if err := os.WriteFile(payloadFile, []byte(tc.payload), 0o600); err != nil {
				t.Fatal(err)
			}
			script := `
if [ "$1" = "usage" ] && [ "$2" = "--json" ]; then
  cp "` + payloadFile + `" "$HOME/.gemini/antigravity-cli/antigravity-oauth-token"
  printf '{"status":"SUCCESS","response":"Claude and GPT models\\tWeekly Limit Remaining\\t90%%\\t2026-12-28T02:20:03Z\\n"}\n'
  exit 0
fi
if [ "$1" = "login" ] && [ "$2" = "--status" ]; then
  exit 1
fi
exit 1
`
			r := &Runner{AgyPath: writeFakeAgy(t, script), Timeout: 2 * time.Second}
			res, err := r.Probe(t.TempDir(), oldToken)
			if err != nil {
				t.Fatalf("Probe unexpected error: %v", err)
			}
			if res.Adopted {
				t.Fatalf("Adopted = true for %s, want false", tc.name)
			}
			if !bytes.Equal(res.TokenJSON, oldToken) {
				t.Fatalf("TokenJSON = %q, want original %q", res.TokenJSON, oldToken)
			}
		})
	}
}

func TestProbeTimeoutReturnsUnreachable(t *testing.T) {
	script := `
sleep 30 &
printf '%d\n' "$!" > "$HOME/grandchild.pid.tmp"
mv "$HOME/grandchild.pid.tmp" "$HOME/grandchild.pid"
wait
`
	agyPath := writeFakeAgy(t, script)
	probeHome := t.TempDir()
	r := &Runner{AgyPath: agyPath, Timeout: 500 * time.Millisecond}

	start := time.Now()
	_, err := r.Probe(probeHome, []byte(`{"token":{"access_token":"a","refresh_token":"r"}}`))
	elapsed := time.Since(start)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v, want errors.Is ErrUnreachable", err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("timeout took too long: %s", elapsed)
	}

	pidBytes, err := os.ReadFile(filepath.Join(probeHome, "grandchild.pid"))
	if err != nil {
		t.Fatalf("read grandchild pidfile: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidBytes)))
	if err != nil || pid <= 0 {
		t.Fatalf("invalid grandchild pid %q: %v", string(pidBytes), err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	})

	deadline := time.Now().Add(2 * time.Second)
	for {
		err := syscall.Kill(pid, 0)
		if errors.Is(err, syscall.ESRCH) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("grandchild pid %d still alive after timeout (kill(0) err=%v)", pid, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
