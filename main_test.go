package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agyquota/internal/domain"
	"agyquota/internal/store"
)

type cliEnv struct {
	t         *testing.T
	bin       string
	home      string
	fakeBin   string
	stateDir  string
	exportDir string
	fakeData  string
	agyLog    string
}

func buildTestBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "agyquota")
	cmd := exec.Command("go", "build", "-o", bin, ".")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go build failed: %v\n%s", err, out)
	}
	return bin
}

func newCLIEnv(t *testing.T, bin string) *cliEnv {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "home")
	fakeBin := filepath.Join(root, "bin")
	stateDir := filepath.Join(root, "state")
	exportDir := filepath.Join(root, "export")
	fakeData := filepath.Join(root, "fake")
	agyLog := filepath.Join(fakeData, "agy.log")
	for _, d := range []string{home, fakeBin, stateDir, exportDir, fakeData} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	agyScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$*\" >> \"" + agyLog + "\"\n" +
		"if [ -f \"" + fakeData + "/sleep\" ]; then\n" +
		"  sleep \"$(cat \"" + fakeData + "/sleep\")\"\n" +
		"fi\n" +
		"id=$(basename \"$HOME\")\n" +
		"if [ \"$1\" = \"usage\" ]; then\n" +
		"  if [ -f \"" + fakeData + "/$id.usage\" ]; then\n" +
		"    cat \"" + fakeData + "/$id.usage\"\n" +
		"    exit 0\n" +
		"  fi\n" +
		"  exit 1\n" +
		"fi\n" +
		"if [ \"$1\" = \"login\" ] && [ \"$2\" = \"--status\" ]; then\n" +
		"  echo \"Signed in as $id@example.com (Google OAuth).\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"login\" ]; then\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 2\n"
	if err := os.WriteFile(filepath.Join(fakeBin, "agy"), []byte(agyScript), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"security", "launchctl"} {
		stub := "#!/bin/sh\necho \"unexpected call to " + name + "\" >&2\nexit 99\n"
		if err := os.WriteFile(filepath.Join(fakeBin, name), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}

	return &cliEnv{
		t:         t,
		bin:       bin,
		home:      home,
		fakeBin:   fakeBin,
		stateDir:  stateDir,
		exportDir: exportDir,
		fakeData:  fakeData,
		agyLog:    agyLog,
	}
}

func (e *cliEnv) run(args ...string) (stdout, stderr string, exitCode int) {
	e.t.Helper()
	cmd := exec.Command(e.bin, args...)
	cmd.Env = []string{
		"HOME=" + e.home,
		"PATH=" + e.fakeBin + string(os.PathListSeparator) + os.Getenv("PATH"),
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			e.t.Fatalf("exec %v failed: %v", args, err)
		}
	}
	return outBuf.String(), errBuf.String(), exitCode
}

func (e *cliEnv) setUsage(id string, weekly, five int) {
	e.t.Helper()
	reset := "2030-01-01T00:00:00Z"
	tsv := "Gemini Models\tWeekly Limit Remaining\t" + jsonInt(weekly) + "%\t" + reset + "\n" +
		"Gemini Models\tFive Hour Limit Remaining\t" + jsonInt(five) + "%\t" + reset + "\n" +
		"Claude and GPT models\tWeekly Limit Remaining\t" + jsonInt(weekly) + "%\t" + reset + "\n" +
		"Claude and GPT models\tFive Hour Limit Remaining\t" + jsonInt(five) + "%\t" + reset + "\n"
	b, _ := json.Marshal(map[string]any{"status": "SUCCESS", "response": tsv})
	if err := os.WriteFile(filepath.Join(e.fakeData, id+".usage"), b, 0o644); err != nil {
		e.t.Fatal(err)
	}
}

func (e *cliEnv) saveAccount(id string, weekly, five int) *domain.Account {
	e.t.Helper()
	st := store.New(e.stateDir)
	w, f := weekly, five
	a := &domain.Account{
		ID:      id,
		Email:   id + "@example.com",
		Token:   testTokenJSON(id),
		AddedAt: "2026-12-23T00:00:00Z",
		Health:  domain.HealthOK,
		Quota: map[string]domain.QuotaGroup{
			domain.GroupClaude: {Weekly: &w, FiveHour: &f, Enabled: true},
			domain.GroupGemini: {Weekly: &w, FiveHour: &f, Enabled: true},
		},
	}
	if err := st.SaveAccount(a); err != nil {
		e.t.Fatal(err)
	}
	e.setUsage(id, weekly, five)
	return a
}

func testTokenJSON(id string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"token": map[string]any{
			"access_token":  "access-" + id,
			"token_type":    "Bearer",
			"refresh_token": "refresh-" + id,
			"expiry":        "2030-01-01T00:00:00Z",
			"expires_in":    3600,
		},
		"auth_method":    "consumer",
		"id_token_email": id + "@example.com",
	})
	return b
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestCLI(t *testing.T) {
	bin := buildTestBinary(t)

	t.Run("help exits 0 on stdout and unknown exits 2 on stderr", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		for _, arg := range []string{"help", "--help", "-h"} {
			stdout, stderr, code := e.run(arg)
			if code != 0 {
				t.Fatalf("%s exit=%d, want 0 (stderr=%q)", arg, code, stderr)
			}
			if !strings.Contains(stdout, "usage: agyquota") {
				t.Fatalf("%s stdout=%q, want usage", arg, stdout)
			}
			if stderr != "" {
				t.Fatalf("%s stderr=%q, want empty", arg, stderr)
			}
		}

		stdout, stderr, code := e.run("no-such-command")
		if code != 2 {
			t.Fatalf("unknown cmd exit=%d, want 2", code)
		}
		if stdout != "" {
			t.Fatalf("unknown cmd stdout=%q, want empty", stdout)
		}
		if !strings.Contains(stderr, "unknown command") || !strings.Contains(stderr, "usage: agyquota") {
			t.Fatalf("unknown cmd stderr=%q, want unknown command + usage", stderr)
		}

		stdout, stderr, code = e.run()
		if code != 2 || stdout != "" || !strings.Contains(stderr, "usage: agyquota") {
			t.Fatalf("no args: code=%d stdout=%q stderr=%q", code, stdout, stderr)
		}
	})

	t.Run("interspersed flags after positional work for probe use remove", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		e.saveAccount("acct-a", 80, 80)
		e.saveAccount("acct-b", 60, 60)

		stdout, stderr, code := e.run("probe", "acct-a", "--state-dir="+e.stateDir, "--export-dir", e.exportDir)
		if code != 0 {
			t.Fatalf("probe exit=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stdout, "acct-a health=ok") {
			t.Fatalf("probe stdout=%q", stdout)
		}

		stdout, stderr, code = e.run("use", "acct-b", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code != 0 {
			t.Fatalf("use exit=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stdout, "pinned acct-b") {
			t.Fatalf("use stdout=%q", stdout)
		}
		st := store.New(e.stateDir)
		stt, err := st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if stt.Current != "acct-b" || stt.Pin != "acct-b" {
			t.Fatalf("state after use = %+v", stt)
		}
		expBytes, err := os.ReadFile(filepath.Join(e.exportDir, "antigravity-oauth-token"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(expBytes), "access-acct-b") {
			t.Fatalf("export token = %s, want acct-b", expBytes)
		}

		stdout, stderr, code = e.run("remove", "acct-b", "--state-dir", e.stateDir, "--export-dir="+e.exportDir)
		if code != 0 {
			t.Fatalf("remove exit=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stdout, "removed acct-b (current=acct-a)") {
			t.Fatalf("remove stdout=%q", stdout)
		}

		_, stderr, code = e.run("remove", "--state-dir", e.stateDir, "--", "-bad")
		if code != 1 || !strings.Contains(stderr, "invalid account id") {
			t.Fatalf("remove -- -bad: code=%d stderr=%q", code, stderr)
		}

		_, stderr, code = e.run("remove", "acct-a", "--state-dir")
		if code != 2 || !strings.Contains(stderr, "flag needs an argument") {
			t.Fatalf("remove missing flag value: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("target-group and poll validation in set-policy serve export", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		st := store.New(e.stateDir)
		initState := &domain.State{Policy: domain.DefaultPolicy()}
		if err := st.SaveState(initState); err != nil {
			t.Fatal(err)
		}

		cases := [][]string{
			{"set-policy", "--state-dir", e.stateDir, "--target-group", "Bad Group"},
			{"set-policy", "--state-dir", e.stateDir, "--target-group", ""},
			{"set-policy", "--state-dir", e.stateDir, "--poll", "0"},
			{"set-policy", "--state-dir", e.stateDir, "--poll", "-3"},
			{"serve", "--once", "--state-dir", e.stateDir, "--target-group", "Bad Group"},
			{"serve", "--once", "--state-dir", e.stateDir, "--target-group", ""},
			{"serve", "--once", "--state-dir", e.stateDir, "--poll", "0"},
			{"serve", "--once", "--state-dir", e.stateDir, "--poll", "-1"},
			{"export", "--state-dir", e.stateDir, "--target-group", "Bad Group"},
			{"export", "--state-dir", e.stateDir, "--target-group", ""},
			{"export", "--state-dir", e.stateDir, "--poll", "0"},
			{"export", "--state-dir", e.stateDir, "--poll", "-2"},
			{"export", "--state-dir", e.stateDir, "--probe-timeout", "0s"},
			{"serve", "--once", "--state-dir", e.stateDir, "--probe-timeout", "-1s"},
		}
		for _, args := range cases {
			_, stderr, code := e.run(args...)
			if code == 0 {
				t.Fatalf("%v unexpectedly succeeded", args)
			}
			if stderr == "" {
				t.Fatalf("%v exited %d with empty stderr", args, code)
			}
		}

		stt, err := st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if stt.Policy != initState.Policy {
			t.Fatalf("policy mutated on invalid flags: got %+v want %+v", stt.Policy, initState.Policy)
		}

		_, stderr, code := e.run("export", "--state-dir", e.stateDir, "--export-dir", e.exportDir, "--target-group", domain.GroupGemini, "--poll", "12")
		if code != 0 {
			t.Fatalf("valid export exit=%d stderr=%q", code, stderr)
		}
		stt, err = st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if stt.Policy.TargetGroup != domain.GroupGemini || stt.Policy.PollSeconds != 12 {
			t.Fatalf("policy after export = %+v", stt.Policy)
		}
	})

	t.Run("probe-timeout duration validation and persisted seconds roundtrip", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		st := store.New(e.stateDir)

		for _, bad := range []string{"0s", "500ms", "999ms", "-2s"} {
			_, stderr, code := e.run("set-policy", "--state-dir", e.stateDir, "--probe-timeout", bad)
			if code == 0 {
				t.Fatalf("set-policy --probe-timeout %s succeeded, want error", bad)
			}
			if !strings.Contains(stderr, "at least 1s") {
				t.Fatalf("set-policy --probe-timeout %s stderr=%q", bad, stderr)
			}
		}
		if _, err := os.Stat(st.StatePath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("state.json should not be written on invalid probe-timeout, err=%v", err)
		}

		stdout, stderr, code := e.run("set-policy", "--state-dir", e.stateDir, "--probe-timeout", "2500ms")
		if code != 0 {
			t.Fatalf("set-policy 2500ms exit=%d stderr=%q", code, stderr)
		}
		var pol domain.Policy
		if err := json.Unmarshal([]byte(stdout), &pol); err != nil {
			t.Fatalf("unmarshal policy: %v\n%s", err, stdout)
		}
		if pol.ProbeTimeoutSeconds != 2 {
			t.Fatalf("ProbeTimeoutSeconds = %d, want 2", pol.ProbeTimeoutSeconds)
		}
		stt, err := st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if stt.Policy.ProbeTimeoutSeconds != 2 {
			t.Fatalf("persisted ProbeTimeoutSeconds = %d, want 2", stt.Policy.ProbeTimeoutSeconds)
		}

		e.saveAccount("slow", 50, 50)
		_, stderr, code = e.run("probe", "slow", "--state-dir", e.stateDir, "--probe-timeout", "0s")
		if code == 0 || !strings.Contains(stderr, "greater than 0") {
			t.Fatalf("probe --probe-timeout 0s: code=%d stderr=%q", code, stderr)
		}

		if err := os.WriteFile(filepath.Join(e.fakeData, "sleep"), []byte("10"), 0o644); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		stdout, stderr, code = e.run("probe", "slow", "--state-dir", e.stateDir)
		elapsed := time.Since(start)
		if code != 0 {
			t.Fatalf("probe slow exit=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stdout, "timeout after 2s") {
			t.Fatalf("probe stdout=%q, want timeout after 2s", stdout)
		}
		if elapsed > 6*time.Second {
			t.Fatalf("probe took %s, expected persisted 2s timeout", elapsed)
		}
	})

	t.Run("add validates name before login probe or file read", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		badName := filepath.Join("..", "..", "evil-probe-dir")
		outsidePath := filepath.Clean(filepath.Join(e.stateDir, "probe", badName))

		_, stderr, code := e.run("add", "--state-dir", e.stateDir, "--name", badName, "--login")
		if code == 0 || !strings.Contains(stderr, "invalid account id") {
			t.Fatalf("add invalid --login: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(outsidePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("probe dir created outside state dir: %s (err=%v)", outsidePath, err)
		}
		if _, err := os.Stat(e.agyLog); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("agy should not have run for invalid name")
		}

		e.saveAccount("dup", 50, 50)
		_, stderr, code = e.run("add", "--state-dir", e.stateDir, "--name", "dup", "--login")
		if code == 0 || !strings.Contains(stderr, "already exists") {
			t.Fatalf("add dup --login: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(e.agyLog); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("agy should not have run for duplicate account")
		}

		_, stderr, code = e.run("add", "--state-dir", e.stateDir, "--name", "../bad", "--from", "/nonexistent/token.json")
		if code == 0 || !strings.Contains(stderr, "invalid account id") {
			t.Fatalf("add invalid --from: code=%d stderr=%q", code, stderr)
		}
	})

	t.Run("remove errors on nonexistent account and clears export and probe dir when last current removed", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		st := store.New(e.stateDir)

		_, stderr, code := e.run("remove", "missing", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code == 0 || stderr == "" {
			t.Fatalf("remove missing: code=%d stderr=%q", code, stderr)
		}

		e.saveAccount("solo", 70, 70)
		e.saveAccount("other", 70, 70)
		otherProbe := st.ProbeDir("other")
		if err := os.MkdirAll(otherProbe, 0o700); err != nil {
			t.Fatal(err)
		}
		if _, stderr, code := e.run("use", "solo", "--state-dir", e.stateDir, "--export-dir", e.exportDir); code != 0 {
			t.Fatalf("use solo failed: code=%d stderr=%q", code, stderr)
		}
		if _, stderr, code := e.run("remove", "other", "--state-dir", e.stateDir, "--export-dir", e.exportDir); code != 0 {
			t.Fatalf("remove non-current failed: code=%d stderr=%q", code, stderr)
		}
		if _, err := os.Stat(otherProbe); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("non-current probe dir should be removed, err=%v", err)
		}

		probeDir := st.ProbeDir("solo")
		if err := os.MkdirAll(probeDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(probeDir, "marker"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		exportPath := filepath.Join(e.exportDir, "antigravity-oauth-token")
		origExport, err := os.ReadFile(exportPath)
		if err != nil {
			t.Fatalf("expected export file before remove: %v", err)
		}

		statePath := st.StatePath()
		stateBackup, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, stderr, code = e.run("remove", "solo", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code == 0 {
			t.Fatalf("remove solo should fail when SaveState fails (stderr=%q)", stderr)
		}
		gotExport, err := os.ReadFile(exportPath)
		if err != nil {
			t.Fatalf("export should be restored after remove SaveState failure: %v", err)
		}
		if !bytes.Equal(gotExport, origExport) {
			t.Fatalf("export mismatch after remove rollback: got %s want %s", gotExport, origExport)
		}
		if _, err := st.LoadAccount("solo"); err != nil {
			t.Fatalf("account should remain after remove SaveState failure: %v", err)
		}

		if err := os.RemoveAll(statePath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, stateBackup, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(st.AuditPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.MkdirAll(st.AuditPath(), 0o700); err != nil {
			t.Fatal(err)
		}
		stdout, stderr, code := e.run("remove", "solo", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code != 0 {
			t.Fatalf("remove solo failed with audit blocker: code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stderr, "warning: audit append failed") {
			t.Fatalf("expected audit warning on stderr, got %q", stderr)
		}
		if !strings.Contains(stdout, "removed solo (current=)") {
			t.Fatalf("remove solo stdout=%q", stdout)
		}
		stt, err := st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if stt.Current != "" || stt.Pin != "" {
			t.Fatalf("state after removing solo = %+v, want empty current/pin", stt)
		}
		if _, err := os.Stat(exportPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("export file should be removed, err=%v", err)
		}
		if _, err := os.Stat(probeDir); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("probe dir should be removed, err=%v", err)
		}
	})

	t.Run("use restores export on SaveState failure and warns on audit failure", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		st := store.New(e.stateDir)
		e.saveAccount("a", 50, 50)
		e.saveAccount("b", 50, 50)
		exportPath := filepath.Join(e.exportDir, "antigravity-oauth-token")

		statePath := st.StatePath()
		if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := e.run("use", "a", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code == 0 {
			t.Fatalf("use a should fail when SaveState fails (stderr=%q)", stderr)
		}
		if _, err := os.Stat(exportPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("newly created export should be removed after SaveState failure, err=%v", err)
		}
		if err := os.RemoveAll(statePath); err != nil {
			t.Fatal(err)
		}

		if _, stderr, code := e.run("use", "a", "--state-dir", e.stateDir, "--export-dir", e.exportDir); code != 0 {
			t.Fatalf("initial use a failed: code=%d stderr=%q", code, stderr)
		}

		origExport, err := os.ReadFile(exportPath)
		if err != nil {
			t.Fatal(err)
		}
		stateBackup, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(statePath); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(statePath, "blocker"), 0o700); err != nil {
			t.Fatal(err)
		}
		_, stderr, code = e.run("use", "b", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code == 0 {
			t.Fatalf("use b should fail when SaveState fails (stderr=%q)", stderr)
		}
		gotExport, err := os.ReadFile(exportPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gotExport, origExport) {
			t.Fatalf("export was not restored after SaveState failure: got %s want %s", gotExport, origExport)
		}

		if err := os.RemoveAll(statePath); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(statePath, stateBackup, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(st.AuditPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if err := os.MkdirAll(st.AuditPath(), 0o700); err != nil {
			t.Fatal(err)
		}
		_, stderr, code = e.run("use", "b", "--state-dir", e.stateDir, "--export-dir", e.exportDir)
		if code != 0 {
			t.Fatalf("use b should succeed with warning on audit failure: code=%d stderr=%q", code, stderr)
		}
		if !strings.Contains(stderr, "warning: audit append failed") {
			t.Fatalf("expected audit warning on stderr, got %q", stderr)
		}
		stt, err := st.LoadState()
		if err != nil {
			t.Fatal(err)
		}
		if stt.Current != "b" || stt.Pin != "b" {
			t.Fatalf("state after use b = %+v", stt)
		}
		gotExport, err = os.ReadFile(exportPath)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(gotExport), "access-b") {
			t.Fatalf("export after use b = %s", gotExport)
		}
	})

	t.Run("export and serve --once exit non-zero on tick error", func(t *testing.T) {
		e := newCLIEnv(t, bin)
		e.saveAccount("a", 80, 80)
		badExportDir := filepath.Join(e.t.TempDir(), "not-a-dir")
		if err := os.WriteFile(badExportDir, []byte("file"), 0o600); err != nil {
			t.Fatal(err)
		}

		for _, args := range [][]string{
			{"export", "--state-dir", e.stateDir, "--export-dir", badExportDir},
			{"serve", "--once", "--state-dir", e.stateDir, "--export-dir", badExportDir},
		} {
			stdout, stderr, code := e.run(args...)
			if code != 1 {
				t.Fatalf("%v exit=%d, want 1 (stdout=%q stderr=%q)", args, code, stdout, stderr)
			}
			if !strings.Contains(stdout, "probed=") {
				t.Fatalf("%v stdout=%q, want normal tick summary before exit", args, stdout)
			}
			if !strings.Contains(stderr, "warning: export:") {
				t.Fatalf("%v stderr=%q, want warning", args, stderr)
			}
		}
	})
}
