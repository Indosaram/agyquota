package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agyquota/internal/domain"
)

func TestNewAndPaths(t *testing.T) {
	s := New("")
	if want := DefaultDir(); s.Dir != want {
		t.Fatalf("New(\"\").Dir = %q, want %q", s.Dir, want)
	}
	if !strings.HasSuffix(s.Dir, filepath.Join(".local", "share", "agyquota")) {
		t.Fatalf("unexpected DefaultDir: %q", s.Dir)
	}

	dir := t.TempDir()
	s = New(dir)
	if s.ExportPath() != filepath.Join(dir, "export", "antigravity-oauth-token") {
		t.Errorf("ExportPath = %q", s.ExportPath())
	}
	if s.ProbeDir("acct-01") != filepath.Join(dir, "probe", "acct-01") {
		t.Errorf("ProbeDir = %q", s.ProbeDir("acct-01"))
	}
}

func TestAccountCRUDAndList(t *testing.T) {
	s := New(t.TempDir())

	accts, err := s.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts missing dir error: %v", err)
	}
	if len(accts) != 0 {
		t.Fatalf("expected 0 accounts, got %d", len(accts))
	}

	if _, err := s.LoadAccount("missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("LoadAccount missing err = %v, want ErrNotExist", err)
	}

	a2 := &domain.Account{ID: "acct-02", Email: "b@example.com", Token: json.RawMessage(`{"token":{"access_token":"a2","refresh_token":"r2"}}`)}
	a1 := &domain.Account{ID: "acct-01", Email: "a@example.com", Token: json.RawMessage(`{"token":{"access_token":"a1","refresh_token":"r1"}}`)}
	if err := s.SaveAccount(a2); err != nil {
		t.Fatalf("SaveAccount a2: %v", err)
	}
	if err := s.SaveAccount(a1); err != nil {
		t.Fatalf("SaveAccount a1: %v", err)
	}

	info, err := os.Stat(s.AccountPath("acct-01"))
	if err != nil {
		t.Fatalf("Stat account: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("account file mode = %o, want 0600", perm)
	}

	if err := os.WriteFile(filepath.Join(s.AccountsDir(), "README.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatalf("write non-json: %v", err)
	}
	if err := os.Mkdir(filepath.Join(s.AccountsDir(), "subdir.json"), 0o700); err != nil {
		t.Fatalf("mkdir subdir.json: %v", err)
	}

	loaded, err := s.LoadAccount("acct-01")
	if err != nil {
		t.Fatalf("LoadAccount: %v", err)
	}
	if loaded.Email != "a@example.com" {
		t.Errorf("loaded.Email = %q, want a@example.com", loaded.Email)
	}

	list, err := s.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts: %v", err)
	}
	if len(list) != 2 || list[0].ID != "acct-01" || list[1].ID != "acct-02" {
		t.Fatalf("unexpected ListAccounts result: %#v", list)
	}

	if err := s.DeleteAccount("acct-01"); err != nil {
		t.Fatalf("DeleteAccount: %v", err)
	}
	if err := s.DeleteAccount("acct-01"); err != nil {
		t.Fatalf("DeleteAccount nonexistent should return nil, got %v", err)
	}
	list, err = s.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts after delete: %v", err)
	}
	if len(list) != 1 || list[0].ID != "acct-02" {
		t.Fatalf("unexpected ListAccounts after delete: %#v", list)
	}
}

func TestInvalidAccountID(t *testing.T) {
	s := New(t.TempDir())
	for _, id := range []string{"acct-01", "a_b.c"} {
		if err := ValidateAccountID(id); err != nil {
			t.Errorf("ValidateAccountID(%q) unexpected error: %v", id, err)
		}
	}
	for _, id := range []string{"", "../escape", ".hidden", "-dash", "bad/id", "has space"} {
		if err := ValidateAccountID(id); err == nil {
			t.Errorf("ValidateAccountID(%q) expected error, got nil", id)
		}
		if err := s.SaveAccount(&domain.Account{ID: id}); err == nil {
			t.Errorf("SaveAccount(%q) expected error, got nil", id)
		}
		if _, err := s.LoadAccount(id); err == nil {
			t.Errorf("LoadAccount(%q) expected error, got nil", id)
		}
		if err := s.DeleteAccount(id); err == nil {
			t.Errorf("DeleteAccount(%q) expected error, got nil", id)
		}
	}
}

func TestListAccountsSkipsCorruptAndUnreadableFiles(t *testing.T) {
	s := New(t.TempDir())
	a1 := &domain.Account{ID: "acct-01", Email: "a@example.com", Token: json.RawMessage(`{"token":{"access_token":"a1","refresh_token":"r1"}}`)}
	a3 := &domain.Account{ID: "acct-03", Email: "c@example.com", Token: json.RawMessage(`{"token":{"access_token":"a3","refresh_token":"r3"}}`)}
	if err := s.SaveAccount(a3); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveAccount(a1); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.AccountsDir(), "broken.json"), []byte("{not valid json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s.AccountsDir(), "missing-target"), filepath.Join(s.AccountsDir(), "dangling.json")); err != nil {
		t.Fatal(err)
	}

	list, err := s.ListAccounts()
	if err != nil {
		t.Fatalf("ListAccounts with corrupt and unreadable files failed: %v", err)
	}
	if len(list) != 2 || list[0].ID != "acct-01" || list[1].ID != "acct-03" {
		t.Fatalf("unexpected ListAccounts result: %#v", list)
	}
}

func TestStateDefaultMergeAndSave(t *testing.T) {
	s := New(t.TempDir())
	def := domain.DefaultPolicy()

	st, err := s.LoadState()
	if err != nil {
		t.Fatalf("LoadState missing: %v", err)
	}
	if st.Policy != def {
		t.Fatalf("missing state policy = %#v, want %#v", st.Policy, def)
	}

	if err := os.WriteFile(s.StatePath(), []byte(`{"current":"acct-01"}`), 0o600); err != nil {
		t.Fatalf("write zero-policy state: %v", err)
	}
	st, err = s.LoadState()
	if err != nil {
		t.Fatalf("LoadState zero policy: %v", err)
	}
	if st.Current != "acct-01" || st.Policy != def {
		t.Fatalf("zero policy merge = %#v, want current=acct-01 and default policy %#v", st, def)
	}

	if err := os.WriteFile(s.StatePath(), []byte(`{"current":"acct-02","policy":{"poll_seconds":45,"margin":0}}`), 0o600); err != nil {
		t.Fatalf("write partial state: %v", err)
	}
	st, err = s.LoadState()
	if err != nil {
		t.Fatalf("LoadState partial: %v", err)
	}
	want := def
	want.PollSeconds = 45
	want.Margin = 0
	if st.Policy != want {
		t.Fatalf("partial policy merge = %#v, want %#v", st.Policy, want)
	}

	st.Pin = "acct-02"
	if err := s.SaveState(st); err != nil {
		t.Fatalf("SaveState: %v", err)
	}
	info, err := os.Stat(s.StatePath())
	if err != nil {
		t.Fatalf("Stat state: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("state file mode = %o, want 0600", perm)
	}
	reloaded, err := s.LoadState()
	if err != nil {
		t.Fatalf("LoadState reloaded: %v", err)
	}
	if reloaded.Pin != "acct-02" || reloaded.Policy.PollSeconds != 45 || reloaded.Policy.Margin != 0 {
		t.Fatalf("reloaded state mismatch: %#v", reloaded)
	}
}

func TestAppendAudit(t *testing.T) {
	s := New(t.TempDir())
	if err := s.AppendAudit(map[string]string{"event": "rotate", "to": "acct-01"}); err != nil {
		t.Fatalf("AppendAudit struct: %v", err)
	}
	if err := s.AppendAudit(`{"event":"string_raw"}`); err != nil {
		t.Fatalf("AppendAudit string: %v", err)
	}
	if err := s.AppendAudit([]byte("{\"event\":\"bytes_raw\"}\n")); err != nil {
		t.Fatalf("AppendAudit bytes: %v", err)
	}

	info, err := os.Stat(s.AuditPath())
	if err != nil {
		t.Fatalf("Stat audit: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("audit file mode = %o, want 0600", perm)
	}

	data, err := os.ReadFile(s.AuditPath())
	if err != nil {
		t.Fatalf("ReadFile audit: %v", err)
	}
	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 audit lines, got %d: %q", len(lines), string(data))
	}
	for i, line := range lines {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Errorf("line %d invalid JSON %q: %v", i, line, err)
		}
	}
}

func TestLockUnlock(t *testing.T) {
	s := New(t.TempDir())
	unlock, err := s.Lock()
	if err != nil {
		t.Fatalf("Lock: %v", err)
	}
	unlock()
	unlock()

	unlock2, err := s.Lock()
	if err != nil {
		t.Fatalf("second Lock after unlock: %v", err)
	}
	unlock2()
}

func TestStatePresenceBasedPolicyDefaults(t *testing.T) {
	s := New(t.TempDir())
	def := domain.DefaultPolicy()

	cases := []struct {
		name string
		raw  string
		want domain.Policy
	}{
		{
			name: "omitted margin fills default while present target_group is honored",
			raw:  `{"policy":{"target_group":"Gemini Models"}}`,
			want: func() domain.Policy { p := def; p.TargetGroup = domain.GroupGemini; return p }(),
		},
		{
			name: "explicit zero thresholds and margin are preserved",
			raw:  `{"policy":{"rotate_below":0,"sticky_above":0,"margin":0}}`,
			want: func() domain.Policy { p := def; p.RotateBelow = 0; p.StickyAbove = 0; p.Margin = 0; return p }(),
		},
		{
			name: "negative percentages fall back to defaults",
			raw:  `{"policy":{"rotate_below":-1,"margin":-2}}`,
			want: def,
		},
		{
			name: "null policy fields behave as missing",
			raw:  `{"policy":{"target_group":"Gemini Models","margin":null,"rotate_below":null}}`,
			want: func() domain.Policy { p := def; p.TargetGroup = domain.GroupGemini; return p }(),
		},
		{
			name: "out-of-range percentages fall back to defaults",
			raw:  `{"policy":{"rotate_below":150,"sticky_above":200}}`,
			want: def,
		},
		{
			name: "invalid target_group falls back to default",
			raw:  `{"policy":{"target_group":"bogus","margin":5}}`,
			want: func() domain.Policy { p := def; p.Margin = 5; return p }(),
		},
		{
			name: "empty target_group falls back to default",
			raw:  `{"policy":{"target_group":""}}`,
			want: def,
		},
		{
			name: "alias target_group falls back to default",
			raw:  `{"policy":{"target_group":"gemini"}}`,
			want: def,
		},
		{
			name: "earliest_reset prefer is honored",
			raw:  `{"policy":{"prefer":"earliest_reset"}}`,
			want: func() domain.Policy { p := def; p.Prefer = domain.PreferEarliestReset; return p }(),
		},
		{
			name: "unknown prefer falls back to default score",
			raw:  `{"policy":{"prefer":"bogus"}}`,
			want: def,
		},
		{
			name: "explicit Claude target_group is honored",
			raw:  `{"policy":{"target_group":"Claude and GPT models"}}`,
			want: func() domain.Policy { p := def; p.TargetGroup = domain.GroupClaude; return p }(),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(s.StatePath(), []byte(tc.raw), 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := s.LoadState()
			if err != nil {
				t.Fatalf("LoadState: %v", err)
			}
			if st.Policy != tc.want {
				t.Fatalf("policy = %#v, want %#v", st.Policy, tc.want)
			}
		})
	}
}
