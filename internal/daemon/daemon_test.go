package daemon

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"agyquota/internal/domain"
	"agyquota/internal/export"
	"agyquota/internal/probe"
	"agyquota/internal/store"
)

type fixture struct {
	t        *testing.T
	dir      string
	stateDir string
	fakeDir  string
	agyPath  string
	store    *store.Store
	d        *Daemon
	now      time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	fakeDir := filepath.Join(dir, "fake")
	if err := os.MkdirAll(fakeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"id=$(basename \"$HOME\")\n" +
		"if [ \"$1\" = \"usage\" ]; then\n" +
		"  if [ -f \"" + fakeDir + "/$id.rewrite\" ]; then\n" +
		"    cp \"" + fakeDir + "/$id.rewrite\" \"$HOME/.gemini/antigravity-cli/antigravity-oauth-token\"\n" +
		"    rm -f \"" + fakeDir + "/$id.rewrite\"\n" +
		"  fi\n" +
		"  if [ -f \"" + fakeDir + "/$id.fail\" ]; then\n" +
		"    cat \"" + fakeDir + "/$id.fail\" >&2\n" +
		"    exit 1\n" +
		"  fi\n" +
		"  cat \"" + fakeDir + "/$id.usage\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"if [ \"$1\" = \"login\" ] && [ \"$2\" = \"--status\" ]; then\n" +
		"  if [ -f \"" + fakeDir + "/$id.status_fail\" ]; then\n" +
		"    exit 1\n" +
		"  fi\n" +
		"  if [ -f \"" + fakeDir + "/$id.status\" ]; then\n" +
		"    cat \"" + fakeDir + "/$id.status\"\n" +
		"    exit 0\n" +
		"  fi\n" +
		"  echo \"Signed in as $id@example.com (Google OAuth).\"\n" +
		"  exit 0\n" +
		"fi\n" +
		"exit 2\n"
	agyPath := filepath.Join(dir, "fakeagy")
	if err := os.WriteFile(agyPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(dir, "state")
	st := store.New(stateDir)
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	d := &Daemon{
		Store:      st,
		Runner:     &probe.Runner{AgyPath: agyPath, Timeout: 5 * time.Second},
		ExportPath: st.ExportPath(),
		Now:        func() time.Time { return now },
	}
	return &fixture{t: t, dir: dir, stateDir: stateDir, fakeDir: fakeDir, agyPath: agyPath, store: st, d: d, now: now}
}

func tokenFor(name string) json.RawMessage {
	return json.RawMessage("{\"token\":{\"access_token\":\"access-" + name + "\",\"token_type\":\"Bearer\",\"refresh_token\":\"refresh-" + name + "\",\"expiry\":\"2030-01-01T00:00:00Z\",\"expires_in\":3600},\"auth_method\":\"consumer\",\"id_token_email\":\"" + name + "@example.com\"}")
}

func usageFor(weekly, five int, reset string) string {
	tsv := "Gemini Models\tWeekly Limit Remaining\t" + itoa(weekly) + "%\t" + reset + "\n" +
		"Gemini Models\tFive Hour Limit Remaining\t" + itoa(five) + "%\t" + reset + "\n" +
		"Claude and GPT models\tWeekly Limit Remaining\t" + itoa(weekly) + "%\t" + reset + "\n" +
		"Claude and GPT models\tFive Hour Limit Remaining\t" + itoa(five) + "%\t" + reset + "\n"
	b, _ := json.Marshal(map[string]any{"status": "SUCCESS", "response": tsv})
	return string(b)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}

func sameToken(a, b []byte) bool {
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		return false
	}
	if err := json.Unmarshal(b, &y); err != nil {
		return false
	}
	return reflect.DeepEqual(x, y)
}

func (f *fixture) setUsage(id string, weekly, five int, reset string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.fakeDir, id+".usage"), []byte(usageFor(weekly, five, reset)), 0o644); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) addAccount(id string) {
	f.t.Helper()
	a := &domain.Account{
		ID:      id,
		Email:   id + "@example.com",
		Token:   tokenFor(id),
		AddedAt: f.now.Add(-time.Hour).Format(time.RFC3339),
		Health:  domain.HealthOK,
	}
	if err := f.store.SaveAccount(a); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) saveState(st *domain.State) {
	f.t.Helper()
	if st.Policy == (domain.Policy{}) {
		st.Policy = domain.DefaultPolicy()
	}
	if st.Policy.TargetGroup == "" {
		st.Policy.TargetGroup = domain.GroupClaude
	}
	if err := f.store.SaveState(st); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) exported() []byte {
	f.t.Helper()
	b, err := export.Read(f.d.ExportPath)
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func TestTickSelectsBestRotatesAndKeepsSticky(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.addAccount("b")
	f.setUsage("a", 30, 30, "2026-12-28T00:00:00Z")
	f.setUsage("b", 80, 80, "2026-12-28T00:00:00Z")
	f.saveState(&domain.State{})

	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.TargetID != "b" || !res.Exported || res.Rotation == nil || res.Rotation.To != "b" {
		t.Fatalf("first tick = %+v, want rotation to b", res)
	}
	if got := f.exported(); !sameToken(got, tokenFor("b")) {
		t.Fatalf("export content not b token: %s", got)
	}
	st, _ := f.store.LoadState()
	if st.Current != "b" || st.LastRotation == nil || st.LastRotation.To != "b" {
		t.Fatalf("state after first tick = %+v", st)
	}
	before := string(f.exported())

	res, err = f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.TargetID != "b" || res.Rotation != nil || res.Exported {
		t.Fatalf("sticky tick = %+v, want keep without export", res)
	}
	if string(f.exported()) != before {
		t.Fatal("export changed during sticky keep")
	}

	f.setUsage("b", 5, 5, "2026-12-28T00:00:00Z")
	f.setUsage("a", 50, 50, "2026-12-28T00:00:00Z")
	res, err = f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.TargetID != "a" || res.Rotation == nil || res.Rotation.From != "b" || res.Rotation.To != "a" {
		t.Fatalf("rotate tick = %+v, want rotate b->a", res)
	}
	if got := f.exported(); !sameToken(got, tokenFor("a")) {
		t.Fatalf("export content not a token: %s", got)
	}
}

func TestTickAdoptsRefreshedTokenAndReexports(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.setUsage("a", 60, 60, "2026-12-28T00:00:00Z")
	f.saveState(&domain.State{Current: "a"})
	if err := export.Token(f.d.ExportPath, tokenFor("a")); err != nil {
		t.Fatal(err)
	}
	refreshed := json.RawMessage(strings.Replace(string(tokenFor("a")), "access-a", "access-a-new", 1))
	if err := os.WriteFile(filepath.Join(f.fakeDir, "a.rewrite"), refreshed, 0o644); err != nil {
		t.Fatal(err)
	}
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Rotation != nil {
		t.Fatalf("unexpected rotation: %+v", res.Rotation)
	}
	if !res.Exported {
		t.Fatalf("expected re-export after token adoption: %+v", res)
	}
	if got := f.exported(); !sameToken(got, refreshed) {
		t.Fatalf("export = %s, want refreshed token", got)
	}
	a, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}
	if !sameToken(a.Token, refreshed) {
		t.Fatalf("stored token not adopted: %s", a.Token)
	}
}

func TestTickInvalidTokenMarksAndRotates(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.addAccount("b")
	f.setUsage("b", 60, 60, "2026-12-28T00:00:00Z")
	if err := os.WriteFile(filepath.Join(f.fakeDir, "a.fail"), []byte("Error: Please sign in to view account usage.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.saveState(&domain.State{Current: "a"})
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	a, _ := f.store.LoadAccount("a")
	if a.Health != domain.HealthInvalidToken || a.LastProbeOK {
		t.Fatalf("a health = %s probe_ok=%v, want invalid_token", a.Health, a.LastProbeOK)
	}
	if res.Decision.TargetID != "b" || res.Rotation == nil || res.Rotation.To != "b" {
		t.Fatalf("tick = %+v, want rotation to b", res)
	}
}

func TestTickAllExhaustedKeepsExportAndSchedulesEarliestReset(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.addAccount("b")
	resetA := f.now.Add(5 * time.Hour).Format(time.RFC3339)
	resetB := f.now.Add(1 * time.Hour).Format(time.RFC3339)
	f.setUsage("a", 0, 40, resetA)
	f.setUsage("b", 0, 40, resetB)
	f.saveState(&domain.State{Current: "a"})
	if err := export.Token(f.d.ExportPath, tokenFor("a")); err != nil {
		t.Fatal(err)
	}
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Decision.Exhausted || res.Decision.TargetID != "a" || res.Rotation != nil {
		t.Fatalf("exhausted tick = %+v, want keep current a exhausted", res)
	}
	if got := f.exported(); !sameToken(got, tokenFor("a")) {
		t.Fatalf("export changed while exhausted: %s", got)
	}
	wantNext := f.now.Add(1*time.Hour + 5*time.Second)
	gotNext, err := time.Parse(time.RFC3339, res.NextTick.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	if !gotNext.Equal(wantNext) {
		t.Fatalf("NextTick = %s, want %s", gotNext, wantNext)
	}
}

func TestTickPinOverridesHigherScore(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.addAccount("b")
	f.setUsage("a", 90, 90, "2026-12-28T00:00:00Z")
	f.setUsage("b", 25, 25, "2026-12-28T00:00:00Z")
	f.saveState(&domain.State{Current: "a", Pin: "b"})
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.TargetID != "b" || res.Rotation == nil || res.Rotation.To != "b" {
		t.Fatalf("pin tick = %+v, want pinned b", res)
	}
	res, err = f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Decision.TargetID != "b" || res.Rotation != nil {
		t.Fatalf("second pin tick = %+v, want keep pinned b", res)
	}
}

func TestTickSkipsProbeWhenFiveHourZeroUntilReset(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	reset := f.now.Add(2 * time.Hour).Format(time.RFC3339)
	zero := 0
	wd := 60
	a, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}
	a.Quota = map[string]domain.QuotaGroup{
		domain.GroupClaude: {Weekly: &wd, FiveHour: &zero, FiveHourReset: reset, Enabled: true},
	}
	if err := f.store.SaveAccount(a); err != nil {
		t.Fatal(err)
	}
	f.saveState(&domain.State{Current: "a"})
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Probed != 0 || res.Skipped != 1 {
		t.Fatalf("tick probed=%d skipped=%d, want probe skipped", res.Probed, res.Skipped)
	}
}

func TestProbeDue(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	intPtr := func(v int) *int { return &v }
	future1h := now.Add(1 * time.Hour).Format(time.RFC3339)
	future3h := now.Add(3 * time.Hour).Format(time.RFC3339)
	future3hNano := now.Add(3 * time.Hour).Format(time.RFC3339Nano)
	past10s := now.Add(-10 * time.Second).Format(time.RFC3339)

	tests := []struct {
		name  string
		acct  *domain.Account
		group string
		now   time.Time
		want  bool
	}{
		{
			name: "non-target group five_hour zero does not skip target group with quota",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(80), FiveHour: intPtr(50), Enabled: true},
				domain.GroupGemini: {Weekly: intPtr(80), FiveHour: intPtr(0), FiveHourReset: future3h, Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
		{
			name: "target group weekly zero with future reset skips before buffer end",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: future1h, FiveHour: intPtr(50), Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now.Add(1*time.Hour + 4*time.Second),
			want:  false,
		},
		{
			name: "target group weekly zero probes at reset plus buffer",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: future1h, FiveHour: intPtr(50), Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now.Add(1*time.Hour + 5*time.Second),
			want:  true,
		},
		{
			name: "both zero uses max reset and does not probe early after shorter reset",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {
					Weekly:        intPtr(0),
					WeeklyReset:   future3hNano,
					FiveHour:      intPtr(0),
					FiveHourReset: future1h,
					Enabled:       true,
				},
			}},
			group: domain.GroupClaude,
			now:   now.Add(1*time.Hour + 10*time.Second),
			want:  false,
		},
		{
			name: "both zero still skips just before max reset buffer",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {
					Weekly:        intPtr(0),
					WeeklyReset:   future3h,
					FiveHour:      intPtr(0),
					FiveHourReset: future1h,
					Enabled:       true,
				},
			}},
			group: domain.GroupClaude,
			now:   now.Add(3*time.Hour + 4*time.Second),
			want:  false,
		},
		{
			name: "both zero probes at max reset buffer",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {
					Weekly:        intPtr(0),
					WeeklyReset:   future3h,
					FiveHour:      intPtr(0),
					FiveHourReset: future1h,
					Enabled:       true,
				},
			}},
			group: domain.GroupClaude,
			now:   now.Add(3*time.Hour + 5*time.Second),
			want:  true,
		},
		{
			name: "both zero with five_hour reset later than weekly uses max reset",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {
					Weekly:        intPtr(0),
					WeeklyReset:   future1h,
					FiveHour:      intPtr(0),
					FiveHourReset: future3h,
					Enabled:       true,
				},
			}},
			group: domain.GroupClaude,
			now:   now.Add(2 * time.Hour),
			want:  false,
		},
		{
			name: "missing reset on zero weekly probes",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(0), FiveHour: intPtr(50), Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
		{
			name: "unparseable reset on zero five_hour probes",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(50), FiveHour: intPtr(0), FiveHourReset: "not-a-time", Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
		{
			name: "both zero with one missing reset probes even when other reset is future",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: future3h, FiveHour: intPtr(0), Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
		{
			name: "reset already passed probes",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: past10s, FiveHour: intPtr(50), Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
		{
			name: "disabled target group probes even with zero limits and future resets",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: future3h, FiveHour: intPtr(0), FiveHourReset: future3h, Enabled: false},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
		{
			name: "exhausted target still probes once non-target exhausted group has reset",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupGemini: {Weekly: intPtr(0), WeeklyReset: future3h, Enabled: true},
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: past10s, Enabled: true},
			}},
			group: domain.GroupGemini,
			now:   now,
			want:  true,
		},
		{
			name: "exhausted target skips while non-target reset is within buffer",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupGemini: {Weekly: intPtr(0), WeeklyReset: future3h, Enabled: true},
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: now.Add(-3 * time.Second).Format(time.RFC3339), Enabled: true},
			}},
			group: domain.GroupGemini,
			now:   now,
			want:  false,
		},
		{
			name: "exhausted target skips when non-target is usable, still exhausted, or has no reset",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupGemini: {Weekly: intPtr(0), WeeklyReset: future3h, Enabled: true},
				domain.GroupClaude: {Weekly: intPtr(0), WeeklyReset: future1h, Enabled: true},
				"Usable Models":    {Weekly: intPtr(90), FiveHour: intPtr(90), Enabled: true},
				"No Reset Models":  {Weekly: intPtr(0), Enabled: true},
				"Disabled Models":  {Weekly: intPtr(0), WeeklyReset: past10s, Enabled: false},
			}},
			group: domain.GroupGemini,
			now:   now,
			want:  false,
		},
		{
			name: "missing target group probes",
			acct: &domain.Account{Quota: map[string]domain.QuotaGroup{
				domain.GroupGemini: {Weekly: intPtr(0), WeeklyReset: future3h, FiveHour: intPtr(0), FiveHourReset: future3h, Enabled: true},
			}},
			group: domain.GroupClaude,
			now:   now,
			want:  true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := probeDue(tc.acct, tc.group, tc.now); got != tc.want {
				t.Fatalf("probeDue() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTickNonTargetZeroDoesNotSkip(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.setUsage("a", 70, 70, f.now.Add(24*time.Hour).Format(time.RFC3339))
	zero := 0
	fifty := 50
	eighty := 80
	a, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}
	a.Quota = map[string]domain.QuotaGroup{
		domain.GroupClaude: {Weekly: &eighty, FiveHour: &fifty, Enabled: true},
		domain.GroupGemini: {Weekly: &eighty, FiveHour: &zero, FiveHourReset: f.now.Add(2 * time.Hour).Format(time.RFC3339), Enabled: true},
	}
	if err := f.store.SaveAccount(a); err != nil {
		t.Fatal(err)
	}
	f.saveState(&domain.State{Current: "a"})

	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Probed != 1 || res.Skipped != 0 {
		t.Fatalf("tick probed=%d skipped=%d, want probed=1 skipped=0", res.Probed, res.Skipped)
	}
}

func TestTickBothZeroWaitsForMaxReset(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.setUsage("a", 60, 60, f.now.Add(24*time.Hour).Format(time.RFC3339))
	zero := 0
	shortReset := f.now.Add(1 * time.Hour)
	longReset := f.now.Add(3 * time.Hour)
	a, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}
	a.Quota = map[string]domain.QuotaGroup{
		domain.GroupClaude: {
			Weekly:        &zero,
			WeeklyReset:   longReset.Format(time.RFC3339),
			FiveHour:      &zero,
			FiveHourReset: shortReset.Format(time.RFC3339),
			Enabled:       true,
		},
	}
	if err := f.store.SaveAccount(a); err != nil {
		t.Fatal(err)
	}
	f.saveState(&domain.State{Current: "a"})

	clock := shortReset.Add(10 * time.Second)
	f.d.Now = func() time.Time { return clock }
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Probed != 0 || res.Skipped != 1 {
		t.Fatalf("between resets: probed=%d skipped=%d, want skipped", res.Probed, res.Skipped)
	}

	clock = longReset.Add(5 * time.Second)
	res, err = f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if res.Probed != 1 || res.Skipped != 0 {
		t.Fatalf("after max reset: probed=%d skipped=%d, want probed", res.Probed, res.Skipped)
	}
}

func TestTickProbeFailureKeepsHealthUntilMaxFailures(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	if err := os.WriteFile(filepath.Join(f.fakeDir, "a.fail"), []byte("network error\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.saveState(&domain.State{Current: "a"})
	for i := 1; i <= 3; i++ {
		if _, err := f.d.Tick(); err != nil {
			t.Fatal(err)
		}
		a, _ := f.store.LoadAccount("a")
		if !strings.Contains(a.LastError, "network error") {
			t.Fatalf("LastError = %q, want network error", a.LastError)
		}
		if i < 3 && a.Health == domain.HealthUnreachable {
			t.Fatalf("failures=%d health already unreachable", i)
		}
		if i == 3 && a.Health != domain.HealthUnreachable {
			t.Fatalf("failures=%d health=%s, want unreachable", i, a.Health)
		}
	}
}

func TestProbeDueNilAccount(t *testing.T) {
	if !probeDue(nil, domain.GroupClaude, time.Now()) {
		t.Fatal("probeDue(nil) = false, want true")
	}
}

func TestTickNonTargetResetDoesNotHijackNextTick(t *testing.T) {
	f := newFixture(t)
	zero := 0
	fiveHourReset := f.now.Add(5 * time.Hour).Format(time.RFC3339)
	geminiReset := f.now.Add(10 * time.Second).Format(time.RFC3339)
	a := &domain.Account{
		ID:      "a",
		Email:   "a@example.com",
		Token:   tokenFor("a"),
		AddedAt: f.now.Add(-time.Hour).Format(time.RFC3339),
		Health:  domain.HealthOK,
		Quota: map[string]domain.QuotaGroup{
			domain.GroupClaude: {
				Weekly:        &zero,
				WeeklyReset:   fiveHourReset,
				FiveHour:      &zero,
				FiveHourReset: fiveHourReset,
				Enabled:       true,
			},
			domain.GroupGemini: {
				Weekly:        &zero,
				WeeklyReset:   geminiReset,
				FiveHour:      &zero,
				FiveHourReset: geminiReset,
				Enabled:       true,
			},
		},
	}
	if err := f.store.SaveAccount(a); err != nil {
		t.Fatal(err)
	}
	f.saveState(&domain.State{Current: "a"})
	if err := export.Token(f.d.ExportPath, tokenFor("a")); err != nil {
		t.Fatal(err)
	}
	res, err := f.d.Tick()
	if err != nil {
		t.Fatal(err)
	}
	if !res.Decision.Exhausted {
		t.Fatalf("decision = %+v, want exhausted", res.Decision)
	}
	if want := f.now.Add(5*time.Hour + 5*time.Second); !res.NextTick.Equal(want) {
		t.Fatalf("NextTick = %v, want target reset + buffer %v (non-target reset must not schedule)", res.NextTick, want)
	}
}

func waitForExportToken(t *testing.T, path string, want []byte, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		if got, err := export.Read(path); err == nil && sameToken(got, want) {
			return
		}
		if time.Now().After(deadline) {
			got, err := export.Read(path)
			t.Fatalf("export at %s did not switch to expected token within %s (last err=%v body=%s)", path, timeout, err, got)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestServePicksUpNewAccountWithinPollSeconds(t *testing.T) {
	f := newFixture(t)
	f.d.Now = nil
	realNow := time.Now()
	f.addAccount("a")
	f.setUsage("a", 0, 0, realNow.Add(2*time.Hour).Format(time.RFC3339))

	pol := domain.DefaultPolicy()
	pol.PollSeconds = 1
	f.saveState(&domain.State{Current: "a", Policy: pol})

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	var serveErr error
	go func() {
		defer close(done)
		serveErr = f.d.Serve(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})

	waitForExportToken(t, f.d.ExportPath, tokenFor("a"), 5*time.Second)

	f.setUsage("b", 90, 90, realNow.Add(24*time.Hour).Format(time.RFC3339))
	unlock, err := f.store.Lock()
	if err != nil {
		t.Fatal(err)
	}
	b := &domain.Account{
		ID:      "b",
		Email:   "b@example.com",
		Token:   tokenFor("b"),
		AddedAt: time.Now().Format(time.RFC3339),
		Health:  domain.HealthOK,
	}
	saveErr := f.store.SaveAccount(b)
	unlock()
	if saveErr != nil {
		t.Fatal(saveErr)
	}

	waitForExportToken(t, f.d.ExportPath, tokenFor("b"), 5*time.Second)

	cancel()
	select {
	case <-done:
		if serveErr != nil {
			t.Fatalf("Serve returned error after cancel: %v", serveErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not exit promptly after context cancel")
	}
}

func TestProbeAccountPreservesStorageMismatchWhenEmailUnavailable(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.setUsage("a", 60, 60, f.now.Add(24*time.Hour).Format(time.RFC3339))
	statusPath := filepath.Join(f.fakeDir, "a.status")
	statusFailPath := filepath.Join(f.fakeDir, "a.status_fail")
	if err := os.WriteFile(statusPath, []byte("Signed in as wrong@example.com (Google OAuth).\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	a, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.d.ProbeAccount(a, 3, f.now); err != nil {
		t.Fatal(err)
	}
	if a.Health != domain.HealthStorageMismatch || a.LastProbeOK || !strings.Contains(a.LastError, "wrong@example.com") {
		t.Fatalf("after mismatch: health=%s probe_ok=%v last_error=%q", a.Health, a.LastProbeOK, a.LastError)
	}
	mismatchErr := a.LastError

	if err := os.Remove(statusPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statusFailPath, []byte("1"), 0o644); err != nil {
		t.Fatal(err)
	}
	f.setUsage("a", 45, 45, f.now.Add(24*time.Hour).Format(time.RFC3339))
	if err := f.d.ProbeAccount(a, 3, f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reloaded, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Health != domain.HealthStorageMismatch || reloaded.LastProbeOK || reloaded.LastError != mismatchErr {
		t.Fatalf("after empty email probe: health=%s probe_ok=%v last_error=%q, want preserved %q",
			reloaded.Health, reloaded.LastProbeOK, reloaded.LastError, mismatchErr)
	}
	q := reloaded.Quota[domain.GroupClaude]
	if q.Weekly == nil || *q.Weekly != 45 {
		t.Fatalf("expected quota update during usage-only probe, got %+v", q)
	}

	if err := os.Remove(statusFailPath); err != nil {
		t.Fatal(err)
	}
	if err := f.d.ProbeAccount(reloaded, 3, f.now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if reloaded.Health != domain.HealthOK || !reloaded.LastProbeOK || reloaded.LastError != "" {
		t.Fatalf("after matching email probe: health=%s probe_ok=%v last_error=%q, want ok",
			reloaded.Health, reloaded.LastProbeOK, reloaded.LastError)
	}
}

func TestProbeAccountAdoptsValidAndIgnoresInvalidToken(t *testing.T) {
	f := newFixture(t)
	f.addAccount("a")
	f.setUsage("a", 60, 60, f.now.Add(24*time.Hour).Format(time.RFC3339))
	a, err := f.store.LoadAccount("a")
	if err != nil {
		t.Fatal(err)
	}

	refreshed := json.RawMessage(strings.Replace(string(tokenFor("a")), "access-a", "access-a-new", 1))
	rewritePath := filepath.Join(f.fakeDir, "a.rewrite")
	if err := os.WriteFile(rewritePath, refreshed, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.d.ProbeAccount(a, 3, f.now); err != nil {
		t.Fatal(err)
	}
	if !sameToken(a.Token, refreshed) {
		t.Fatalf("expected valid rewritten token to be adopted, got %s", a.Token)
	}

	badToken := []byte(`{"token":{"access_token":"missing-refresh"}}`)
	if err := os.WriteFile(rewritePath, badToken, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := f.d.ProbeAccount(a, 3, f.now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !sameToken(a.Token, refreshed) {
		t.Fatalf("invalid rewritten token must not be adopted, got %s", a.Token)
	}

	auditData, err := os.ReadFile(f.store.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(string(auditData), `"event":"token_adopted"`); got != 1 {
		t.Fatalf("token_adopted audit count = %d, want 1; audit=%s", got, auditData)
	}
}
