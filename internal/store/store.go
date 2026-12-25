// Package store persists accounts, rotation state, audit logs, and locks on disk.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"

	"agyquota/internal/atomicfile"
	"agyquota/internal/domain"
)

var validAccountIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// DefaultDir returns ~/.local/share/agyquota.
func DefaultDir() string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".local", "share", "agyquota")
	}
	return filepath.Join(".", ".local", "share", "agyquota")
}

// Store manages the on-disk agyquota directory layout.
type Store struct {
	Dir string
}

// New creates a Store rooted at dir, or DefaultDir() when dir is empty.
func New(dir string) *Store {
	if dir == "" {
		dir = DefaultDir()
	}
	return &Store{Dir: dir}
}

// Lock acquires an exclusive flock on <Dir>/lock and returns an unlock function.
func (s *Store) Lock() (unlock func(), err error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(s.Dir, "lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			_ = f.Close()
			return nil, err
		}
		break
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
			_ = f.Close()
		})
	}, nil
}

func (s *Store) AccountsDir() string {
	return filepath.Join(s.Dir, "accounts")
}

func (s *Store) AccountPath(id string) string {
	return filepath.Join(s.AccountsDir(), id+".json")
}

func (s *Store) ExportPath() string {
	return filepath.Join(s.Dir, "export", "antigravity-oauth-token")
}

func (s *Store) ProbeDir(id string) string {
	return filepath.Join(s.Dir, "probe", id)
}

func (s *Store) StatePath() string {
	return filepath.Join(s.Dir, "state.json")
}

func (s *Store) AuditPath() string {
	return filepath.Join(s.Dir, "audit.jsonl")
}

func (s *Store) AuthKeysPath() string {
	return filepath.Join(s.Dir, "auth-keys.json")
}

// ValidateAccountID checks that id is safe to use as an account filename stem.
func ValidateAccountID(id string) error {
	if !validAccountIDRe.MatchString(id) {
		return fmt.Errorf("invalid account id %q", id)
	}
	return nil
}

// LoadAccount reads and unmarshals accounts/<id>.json. Missing files return the os error.
func (s *Store) LoadAccount(id string) (*domain.Account, error) {
	if err := ValidateAccountID(id); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(s.AccountPath(id))
	if err != nil {
		return nil, err
	}
	var acct domain.Account
	if err := json.Unmarshal(data, &acct); err != nil {
		return nil, fmt.Errorf("unmarshal account %q: %w", id, err)
	}
	return &acct, nil
}

// SaveAccount validates a.ID and atomically writes accounts/<id>.json with mode 0600.
func (s *Store) SaveAccount(a *domain.Account) error {
	if a == nil {
		return errors.New("account is nil")
	}
	if err := ValidateAccountID(a.ID); err != nil {
		return err
	}
	data, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal account %q: %w", a.ID, err)
	}
	data = append(data, '\n')
	return atomicfile.WriteFile(s.AccountPath(a.ID), data, 0o600)
}

// DeleteAccount is a no-op when accounts/<id>.json does not exist.
func (s *Store) DeleteAccount(id string) error {
	if err := ValidateAccountID(id); err != nil {
		return err
	}
	err := os.Remove(s.AccountPath(id))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// ListAccounts returns all valid accounts/*.json sorted by ID.
// A missing accounts directory returns an empty slice and nil error.
// Unreadable or malformed JSON account files are skipped so a single corrupt
// file cannot abort listing or probing the remaining accounts.
func (s *Store) ListAccounts() ([]*domain.Account, error) {
	entries, err := os.ReadDir(s.AccountsDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []*domain.Account{}, nil
		}
		return nil, err
	}
	accounts := make([]*domain.Account, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(s.AccountsDir(), entry.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		var acct domain.Account
		if err := json.Unmarshal(data, &acct); err != nil {
			continue
		}
		accounts = append(accounts, &acct)
	}
	sort.Slice(accounts, func(i, j int) bool {
		return accounts[i].ID < accounts[j].ID
	})
	return accounts, nil
}

// LoadState reads state.json. When missing, it returns a default State.
// For existing files, each policy field is checked for presence in the JSON:
// absent fields (or non-positive durations/counts and negative percentages) are
// filled from domain.DefaultPolicy(), while explicitly present zeros such as
// margin:0 or rotate_below:0 are preserved.
func (s *Store) LoadState() (*domain.State, error) {
	data, err := os.ReadFile(s.StatePath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &domain.State{Policy: domain.DefaultPolicy()}, nil
		}
		return nil, err
	}
	var st domain.State
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("unmarshal state: %w", err)
	}
	var raw struct {
		Policy map[string]json.RawMessage `json:"policy"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("unmarshal state policy keys: %w", err)
	}
	def := domain.DefaultPolicy()
	has := func(key string) bool {
		v, ok := raw.Policy[key]
		return ok && strings.TrimSpace(string(v)) != "null"
	}
	switch {
	case len(raw.Policy) == 0:
		st.Policy = def
	default:
		if !has("poll_seconds") || st.Policy.PollSeconds <= 0 {
			st.Policy.PollSeconds = def.PollSeconds
		}
		if !has("rotate_below") || st.Policy.RotateBelow < 0 || st.Policy.RotateBelow > 100 {
			st.Policy.RotateBelow = def.RotateBelow
		}
		if !has("sticky_above") || st.Policy.StickyAbove < 0 || st.Policy.StickyAbove > 100 {
			st.Policy.StickyAbove = def.StickyAbove
		}
		if !has("margin") || st.Policy.Margin < 0 {
			st.Policy.Margin = def.Margin
		}
		if !has("target_group") || (st.Policy.TargetGroup != domain.GroupGemini && st.Policy.TargetGroup != domain.GroupClaude) {
			st.Policy.TargetGroup = def.TargetGroup
		}
		if !has("probe_timeout_seconds") || st.Policy.ProbeTimeoutSeconds <= 0 {
			st.Policy.ProbeTimeoutSeconds = def.ProbeTimeoutSeconds
		}
		if !has("max_consecutive_failures") || st.Policy.MaxConsecutiveFailures <= 0 {
			st.Policy.MaxConsecutiveFailures = def.MaxConsecutiveFailures
		}
		if st.Policy.Prefer != domain.PreferEarliestReset {
			st.Policy.Prefer = def.Prefer
		}
	}
	return &st, nil
}

// SaveState atomically writes state.json with mode 0600.
func (s *Store) SaveState(st *domain.State) error {
	if st == nil {
		return errors.New("state is nil")
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	data = append(data, '\n')
	return atomicfile.WriteFile(s.StatePath(), data, 0o600)
}

// AppendAudit appends one JSON line to audit.jsonl (creating Dir and file with mode 0600).
// Values of type []byte or string are written verbatim plus a trailing newline if absent;
// other values are encoded with json.Marshal.
func (s *Store) AppendAudit(v any) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	var line []byte
	switch x := v.(type) {
	case []byte:
		line = append([]byte(nil), x...)
	case string:
		line = []byte(x)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		line = b
	}
	if len(line) == 0 || line[len(line)-1] != '\n' {
		line = append(line, '\n')
	}
	f, err := os.OpenFile(s.AuditPath(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}
