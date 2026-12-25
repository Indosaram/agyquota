package policy

import (
	"strings"
	"testing"
	"time"

	"agyquota/internal/domain"
)

func intPtr(v int) *int { return &v }

func makeAccount(id, health string, weekly, fiveHour *int, enabled bool, weeklyReset, fiveHourReset string) *domain.Account {
	return &domain.Account{
		ID:     id,
		Health: health,
		Quota: map[string]domain.QuotaGroup{
			domain.GroupClaude: {
				Weekly:        weekly,
				WeeklyReset:   weeklyReset,
				FiveHour:      fiveHour,
				FiveHourReset: fiveHourReset,
				Enabled:       enabled,
			},
		},
	}
}

func defaultState(current, pin string) *domain.State {
	return &domain.State{
		Current: current,
		Pin:     pin,
		Policy:  domain.DefaultPolicy(),
	}
}

func TestScore(t *testing.T) {
	tests := []struct {
		name      string
		acct      *domain.Account
		group     string
		wantOK    bool
		wantScore int
		wantSub   string
	}{
		{
			name:    "nil account",
			acct:    nil,
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: "nil",
		},
		{
			name:      "empty health treated as ok",
			acct:      makeAccount("a", "", intPtr(60), intPtr(40), true, "", ""),
			group:     domain.GroupClaude,
			wantOK:    true,
			wantScore: 40,
			wantSub:   "score 40",
		},
		{
			name:      "ok health weekly lower than five hour",
			acct:      makeAccount("a", domain.HealthOK, intPtr(25), intPtr(80), true, "", ""),
			group:     domain.GroupClaude,
			wantOK:    true,
			wantScore: 25,
			wantSub:   "score 25",
		},
		{
			name:      "five hour nil uses weekly",
			acct:      makeAccount("a", domain.HealthOK, intPtr(55), nil, true, "", ""),
			group:     domain.GroupClaude,
			wantOK:    true,
			wantScore: 55,
			wantSub:   "weekly 55%",
		},
		{
			name:    "invalid health",
			acct:    makeAccount("a", domain.HealthInvalidToken, intPtr(80), intPtr(80), true, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: domain.HealthInvalidToken,
		},
		{
			name:    "unreachable health",
			acct:    makeAccount("a", domain.HealthUnreachable, intPtr(80), intPtr(80), true, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: domain.HealthUnreachable,
		},
		{
			name:    "storage mismatch health",
			acct:    makeAccount("a", domain.HealthStorageMismatch, intPtr(80), intPtr(80), true, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: domain.HealthStorageMismatch,
		},
		{
			name:    "missing group",
			acct:    makeAccount("a", domain.HealthOK, intPtr(80), intPtr(80), true, "", ""),
			group:   domain.GroupGemini,
			wantOK:  false,
			wantSub: "missing",
		},
		{
			name:    "disabled group",
			acct:    makeAccount("a", domain.HealthOK, intPtr(80), intPtr(80), false, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: "disabled",
		},
		{
			name:    "nil weekly",
			acct:    makeAccount("a", domain.HealthOK, nil, intPtr(80), true, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: "weekly",
		},
		{
			name:    "zero weekly",
			acct:    makeAccount("a", domain.HealthOK, intPtr(0), intPtr(80), true, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: "weekly",
		},
		{
			name:    "zero five hour",
			acct:    makeAccount("a", domain.HealthOK, intPtr(80), intPtr(0), true, "", ""),
			group:   domain.GroupClaude,
			wantOK:  false,
			wantSub: "five_hour",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, score, reason := Score(tc.acct, tc.group)
			if ok != tc.wantOK || score != tc.wantScore {
				t.Fatalf("Score() = (%v, %d, %q), want (%v, %d, contains %q)", ok, score, reason, tc.wantOK, tc.wantScore, tc.wantSub)
			}
			if tc.wantSub != "" && !strings.Contains(reason, tc.wantSub) {
				t.Fatalf("Score() reason %q does not contain %q", reason, tc.wantSub)
			}
		})
	}
}

func TestDecideNilState(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(30), intPtr(30), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(70), intPtr(70), true, "", ""),
	}
	d := Decide(nil, accounts, now)
	if d.TargetID != "b" || !d.Rotate || d.Exhausted {
		t.Fatalf("Decide(nil) = %+v, want target=b rotate=true exhausted=false", d)
	}
}

func TestDecidePinOverride(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(90), intPtr(90), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(5), intPtr(5), true, "", ""),
	}
	d := Decide(defaultState("a", "b"), accounts, now)
	if d.TargetID != "b" || !d.Rotate || d.Reason != "pinned" || d.Exhausted {
		t.Fatalf("Decide(pin b) = %+v, want target=b rotate=true reason=pinned exhausted=false", d)
	}
	dSame := Decide(defaultState("b", "b"), accounts, now)
	if dSame.TargetID != "b" || dSame.Rotate || dSame.Reason != "pinned" || dSame.Exhausted {
		t.Fatalf("Decide(pin b current b) = %+v, want target=b rotate=false reason=pinned exhausted=false", dSame)
	}
}

func TestDecidePinUnusableStillKept(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(90), intPtr(90), true, "", ""),
		makeAccount("b", domain.HealthInvalidToken, intPtr(0), intPtr(0), false, "", ""),
	}
	d := Decide(defaultState("b", "b"), accounts, now)
	if d.TargetID != "b" || d.Rotate || d.Reason != "pinned" || d.Exhausted {
		t.Fatalf("Decide(unusable pin) = %+v, want target=b rotate=false reason=pinned exhausted=false", d)
	}
	dSwitch := Decide(defaultState("a", "b"), accounts, now)
	if dSwitch.TargetID != "b" || !dSwitch.Rotate || dSwitch.Reason != "pinned" || dSwitch.Exhausted {
		t.Fatalf("Decide(switch to unusable pin) = %+v, want target=b rotate=true reason=pinned exhausted=false", dSwitch)
	}
}

func TestDecideCurrentMissingRotatesToBest(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(40), intPtr(40), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(80), intPtr(75), true, "", ""),
	}
	d := Decide(defaultState("", ""), accounts, now)
	if d.TargetID != "b" || !d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "no current") {
		t.Fatalf("Decide(empty current) = %+v, want target=b rotate=true exhausted=false", d)
	}
	dMissing := Decide(defaultState("removed", ""), accounts, now)
	if dMissing.TargetID != "b" || !dMissing.Rotate || dMissing.Exhausted {
		t.Fatalf("Decide(missing current) = %+v, want target=b rotate=true exhausted=false", dMissing)
	}
}

func TestDecideCurrentUnusableRotates(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthInvalidToken, intPtr(90), intPtr(90), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(12), intPtr(12), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.TargetID != "b" || !d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "current unusable") {
		t.Fatalf("Decide(unusable current) = %+v, want target=b rotate=true exhausted=false", d)
	}
}

func TestDefaultPolicy(t *testing.T) {
	got := domain.DefaultPolicy()
	want := domain.Policy{
		PollSeconds:            30,
		RotateBelow:            20,
		StickyAbove:            20,
		Margin:                 20,
		TargetGroup:            domain.GroupClaude,
		ProbeTimeoutSeconds:    15,
		MaxConsecutiveFailures: 3,
	}
	if got != want {
		t.Fatalf("DefaultPolicy() = %+v, want %+v", got, want)
	}
}

func TestDecideEarliestReset(t *testing.T) {
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.UTC)
	d26, d27, d29 := "2026-12-26T22:43:00Z", "2026-12-27T00:28:00Z", "2026-12-29T06:59:00Z"
	state := func(current string) *domain.State {
		st := defaultState(current, "")
		st.Policy.Prefer = domain.PreferEarliestReset
		return st
	}
	tests := []struct {
		name       string
		current    string
		accounts   []*domain.Account
		wantTarget string
		wantRotate bool
	}{
		{
			name:    "switches from a later reset to the earliest-reset account",
			current: "ag-4",
			accounts: []*domain.Account{
				makeAccount("ag-4", domain.HealthOK, intPtr(55), intPtr(58), true, d29, ""),
				makeAccount("ag-5", domain.HealthOK, intPtr(74), intPtr(75), true, d26, ""),
				makeAccount("ag-11", domain.HealthOK, intPtr(83), intPtr(97), true, d27, ""),
			},
			wantTarget: "ag-5", wantRotate: true,
		},
		{
			name:    "keeps current when it already resets first",
			current: "ag-5",
			accounts: []*domain.Account{
				makeAccount("ag-5", domain.HealthOK, intPtr(30), intPtr(30), true, d26, ""),
				makeAccount("ag-11", domain.HealthOK, intPtr(100), intPtr(100), true, d27, ""),
			},
			wantTarget: "ag-5",
		},
		{
			name:    "skips exhausted and unhealthy accounts even when they reset earlier",
			current: "ag-4",
			accounts: []*domain.Account{
				makeAccount("ag-4", domain.HealthOK, intPtr(55), intPtr(58), true, d29, ""),
				makeAccount("zero", domain.HealthOK, intPtr(0), nil, true, d26, ""),
				makeAccount("bad", domain.HealthInvalidToken, intPtr(90), intPtr(90), true, d26, ""),
				makeAccount("ag-11", domain.HealthOK, intPtr(83), intPtr(97), true, d27, ""),
			},
			wantTarget: "ag-11", wantRotate: true,
		},
		{
			name:    "does not switch to an earlier reset with less than rotate_below left",
			current: "ag-4",
			accounts: []*domain.Account{
				makeAccount("ag-4", domain.HealthOK, intPtr(55), intPtr(58), true, d29, ""),
				makeAccount("ag-2", domain.HealthOK, intPtr(4), intPtr(90), true, d26, ""),
			},
			wantTarget: "ag-4",
		},
		{
			name:    "below rotate_below moves to the earliest reset with headroom even if it resets later",
			current: "ag-5",
			accounts: []*domain.Account{
				makeAccount("ag-5", domain.HealthOK, intPtr(10), intPtr(10), true, d26, ""),
				makeAccount("ag-4", domain.HealthOK, intPtr(55), intPtr(58), true, d29, ""),
				makeAccount("ag-11", domain.HealthOK, intPtr(83), intPtr(97), true, d27, ""),
			},
			wantTarget: "ag-11", wantRotate: true,
		},
		{
			name:    "an unused account without a reset time sorts last",
			current: "",
			accounts: []*domain.Account{
				makeAccount("fresh", domain.HealthOK, intPtr(100), intPtr(100), true, "", ""),
				makeAccount("ag-4", domain.HealthOK, intPtr(55), intPtr(58), true, d29, ""),
			},
			wantTarget: "ag-4", wantRotate: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := Decide(state(tc.current), tc.accounts, now)
			if d.TargetID != tc.wantTarget || d.Rotate != tc.wantRotate || (tc.current != "" && !strings.Contains(d.Reason, "earliest reset first")) {
				t.Fatalf("Decide() = %+v, want target=%s rotate=%v", d, tc.wantTarget, tc.wantRotate)
			}
		})
	}
}

func TestDecideStickyKeep(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(20), intPtr(20), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(100), intPtr(100), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.TargetID != "a" || d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "sticky") {
		t.Fatalf("Decide(sticky at 20) = %+v, want target=a rotate=false sticky", d)
	}
}

func TestDecideRotateBelowMarginSatisfied(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(19), intPtr(19), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(39), intPtr(39), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.TargetID != "b" || !d.Rotate || d.Exhausted {
		t.Fatalf("Decide(margin exact at 19->39) = %+v, want target=b rotate=true", d)
	}
	if !strings.Contains(d.Reason, "19") || !strings.Contains(d.Reason, "39") {
		t.Fatalf("Decide(margin exact) reason %q missing scores", d.Reason)
	}
}

func TestDecideMarginNotSatisfied(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	t.Run("boundary 19 vs 38", func(t *testing.T) {
		accounts := []*domain.Account{
			makeAccount("a", domain.HealthOK, intPtr(19), intPtr(19), true, "", ""),
			makeAccount("b", domain.HealthOK, intPtr(38), intPtr(38), true, "", ""),
		}
		d := Decide(defaultState("a", ""), accounts, now)
		if d.TargetID != "a" || d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "no better candidate") {
			t.Fatalf("Decide(margin short at 19->38) = %+v, want target=a rotate=false no better candidate", d)
		}
	})
	t.Run("below 20 without margin", func(t *testing.T) {
		accounts := []*domain.Account{
			makeAccount("a", domain.HealthOK, intPtr(10), intPtr(10), true, "", ""),
			makeAccount("b", domain.HealthOK, intPtr(29), intPtr(29), true, "", ""),
		}
		d := Decide(defaultState("a", ""), accounts, now)
		if d.TargetID != "a" || d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "no better candidate") {
			t.Fatalf("Decide(margin short at 10->29) = %+v, want target=a rotate=false no better candidate", d)
		}
	})
}

func TestDecideBetweenRotateBelowAndStickyKeeps(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(12), intPtr(12), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(32), intPtr(32), true, "", ""),
	}
	st := defaultState("a", "")
	st.Policy.RotateBelow = 10
	st.Policy.StickyAbove = 15
	d := Decide(st, accounts, now)
	if d.TargetID != "a" || d.Rotate || d.Exhausted {
		t.Fatalf("Decide(score 12 >= rotate_below 10, below sticky 15) = %+v, want target=a rotate=false", d)
	}
}

func TestDecideExcludesUnusableCandidates(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("disabled", domain.HealthOK, intPtr(100), intPtr(100), false, "", ""),
		makeAccount("zero-weekly", domain.HealthOK, intPtr(0), intPtr(100), true, "", ""),
		makeAccount("zero-five", domain.HealthOK, intPtr(100), intPtr(0), true, "", ""),
		makeAccount("bad-health", domain.HealthUnreachable, intPtr(100), intPtr(100), true, "", ""),
		makeAccount("good", domain.HealthOK, intPtr(20), intPtr(20), true, "", ""),
	}
	d := Decide(defaultState("", ""), accounts, now)
	if d.TargetID != "good" || !d.Rotate || d.Exhausted {
		t.Fatalf("Decide(exclusions) = %+v, want target=good rotate=true", d)
	}
}

func TestDecideTieBreaks(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	early := "2026-12-25T00:00:00Z"
	late := "2026-12-28T00:00:00Z"

	t.Run("higher score wins", func(t *testing.T) {
		accounts := []*domain.Account{
			makeAccount("a", domain.HealthOK, intPtr(90), intPtr(50), true, late, ""),
			makeAccount("b", domain.HealthOK, intPtr(51), intPtr(51), true, early, ""),
		}
		d := Decide(defaultState("", ""), accounts, now)
		if d.TargetID != "b" {
			t.Fatalf("got %q, want b", d.TargetID)
		}
	})

	t.Run("same score higher weekly wins", func(t *testing.T) {
		accounts := []*domain.Account{
			makeAccount("a", domain.HealthOK, intPtr(60), intPtr(50), true, late, ""),
			makeAccount("b", domain.HealthOK, intPtr(80), intPtr(50), true, early, ""),
		}
		d := Decide(defaultState("", ""), accounts, now)
		if d.TargetID != "b" {
			t.Fatalf("got %q, want b", d.TargetID)
		}
	})

	t.Run("same score and weekly later reset wins", func(t *testing.T) {
		accounts := []*domain.Account{
			makeAccount("a", domain.HealthOK, intPtr(80), intPtr(50), true, early, ""),
			makeAccount("b", domain.HealthOK, intPtr(80), intPtr(50), true, late, ""),
			makeAccount("c", domain.HealthOK, intPtr(80), intPtr(50), true, "", ""),
		}
		d := Decide(defaultState("", ""), accounts, now)
		if d.TargetID != "b" {
			t.Fatalf("got %q, want b", d.TargetID)
		}
	})

	t.Run("full tie smaller ID wins", func(t *testing.T) {
		accounts := []*domain.Account{
			makeAccount("acct-02", domain.HealthOK, intPtr(80), intPtr(50), true, late, ""),
			makeAccount("acct-01", domain.HealthOK, intPtr(80), intPtr(50), true, late, ""),
		}
		d := Decide(defaultState("", ""), accounts, now)
		if d.TargetID != "acct-01" {
			t.Fatalf("got %q, want acct-01", d.TargetID)
		}
	})
}

func TestDecideAllExhaustedKeepsCurrentAndComputesNextReset(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	past := "2026-12-22T11:00:00Z"
	equal := "2026-12-22T12:00:00Z"
	soonFiveHour := "2026-12-22T13:30:00Z"
	laterWeekly := "2026-12-24T10:00:00Z"
	wantReset, _ := time.Parse(time.RFC3339, soonFiveHour)

	accounts := []*domain.Account{
		{
			ID:     "acct-01",
			Health: domain.HealthOK,
			Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {
					Weekly:        intPtr(0),
					WeeklyReset:   laterWeekly,
					FiveHour:      intPtr(0),
					FiveHourReset: past,
					Enabled:       true,
				},
				domain.GroupGemini: {
					Weekly:        intPtr(0),
					WeeklyReset:   "not-a-timestamp",
					FiveHour:      intPtr(0),
					FiveHourReset: equal,
					Enabled:       true,
				},
			},
		},
		{
			ID:     "acct-02",
			Health: domain.HealthOK,
			Quota: map[string]domain.QuotaGroup{
				domain.GroupClaude: {
					Weekly:        intPtr(50),
					WeeklyReset:   laterWeekly,
					FiveHour:      intPtr(0),
					FiveHourReset: soonFiveHour,
					Enabled:       true,
				},
			},
		},
	}

	d := Decide(defaultState("acct-01", ""), accounts, now)
	if d.TargetID != "acct-01" || d.Rotate || !d.Exhausted {
		t.Fatalf("Decide(exhausted with current) = %+v, want target=acct-01 rotate=false exhausted=true", d)
	}
	if !d.NextReset.Equal(wantReset) {
		t.Fatalf("NextReset = %v, want %v", d.NextReset, wantReset)
	}

	dNoCur := Decide(defaultState("", ""), accounts, now)
	if dNoCur.TargetID != "" || dNoCur.Rotate || !dNoCur.Exhausted {
		t.Fatalf("Decide(exhausted without current) = %+v, want target='' rotate=false exhausted=true", dNoCur)
	}
	if !dNoCur.NextReset.Equal(wantReset) {
		t.Fatalf("NextReset = %v, want %v", dNoCur.NextReset, wantReset)
	}

	dEmpty := Decide(defaultState("", ""), nil, now)
	if dEmpty.TargetID != "" || dEmpty.Rotate || !dEmpty.Exhausted || !dEmpty.NextReset.IsZero() {
		t.Fatalf("Decide(no accounts) = %+v, want empty exhausted with zero NextReset", dEmpty)
	}
}

func TestDecideSetsNextResetWhenUsable(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	soon := "2026-12-22T15:00:00Z"
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(50), intPtr(50), true, "2026-12-28T00:00:00Z", soon),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.Exhausted || !d.NextReset.IsZero() {
		t.Fatalf("Decide(usable non-zero-only) = %+v, want Exhausted=false NextReset=zero", d)
	}
}

func TestEarliestFutureReset(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	h1 := now.Add(1 * time.Hour).Format(time.RFC3339)
	h2 := now.Add(2 * time.Hour).Format(time.RFC3339)
	h4 := now.Add(4 * time.Hour).Format(time.RFC3339)
	h5 := now.Add(5 * time.Hour).Format(time.RFC3339)
	past := now.Add(-1 * time.Hour).Format(time.RFC3339)

	tests := []struct {
		name     string
		accounts []*domain.Account
		want     time.Time
	}{
		{
			name: "weekly zero +5h and fivehour 50 +1h returns +5h",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(50), true, h5, h1),
			},
			want: now.Add(5 * time.Hour),
		},
		{
			name: "weekly zero +5h and fivehour zero +1h returns +5h",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(0), true, h5, h1),
			},
			want: now.Add(5 * time.Hour),
		},
		{
			name: "multiple accounts returns earliest readiness",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(0), true, h5, h1),
				makeAccount("b", domain.HealthOK, intPtr(50), intPtr(0), true, h1, h2),
				makeAccount("c", domain.HealthOK, intPtr(0), intPtr(50), true, h4, h1),
			},
			want: now.Add(2 * time.Hour),
		},
		{
			name: "non-zero-only returns zero",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(50), intPtr(50), true, h5, h1),
				makeAccount("b", domain.HealthOK, intPtr(10), intPtr(20), true, h2, h4),
			},
			want: time.Time{},
		},
		{
			name: "zero limit missing reset skips account",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(0), true, "", h1),
				makeAccount("b", domain.HealthOK, intPtr(0), intPtr(50), true, h4, h1),
			},
			want: now.Add(4 * time.Hour),
		},
		{
			name: "zero limit unparseable reset skips account",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(50), true, "bad-time", h1),
			},
			want: time.Time{},
		},
		{
			name: "mixed past and future zero limits uses future reset",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(0), true, h5, past),
			},
			want: now.Add(5 * time.Hour),
		},
		{
			name: "all zero limits in the past returns zero",
			accounts: []*domain.Account{
				makeAccount("a", domain.HealthOK, intPtr(0), intPtr(0), true, past, past),
			},
			want: time.Time{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := EarliestFutureReset(tc.accounts, domain.GroupClaude, now)
			if !got.Equal(tc.want) {
				t.Fatalf("EarliestFutureReset() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDecideZeroPolicyDefaultsAndNextResetScope(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	zero, fifty := 0, 50
	healthy := &domain.Account{
		ID:     "healthy",
		Health: domain.HealthOK,
		Quota: map[string]domain.QuotaGroup{
			domain.GroupClaude: {
				Weekly:        &zero,
				WeeklyReset:   now.Add(4 * time.Hour).Format(time.RFC3339),
				FiveHour:      &zero,
				FiveHourReset: now.Add(3 * time.Hour).Format(time.RFC3339),
				Enabled:       true,
			},
			domain.GroupGemini: {
				Weekly:        &fifty,
				WeeklyReset:   now.Add(10 * time.Minute).Format(time.RFC3339),
				FiveHour:      &fifty,
				FiveHourReset: now.Add(10 * time.Minute).Format(time.RFC3339),
				Enabled:       true,
			},
		},
	}
	unhealthy := &domain.Account{
		ID:     "bad",
		Health: domain.HealthInvalidToken,
		Quota: map[string]domain.QuotaGroup{
			domain.GroupClaude: {
				Weekly:        &zero,
				WeeklyReset:   now.Add(13 * time.Minute).Format(time.RFC3339),
				FiveHour:      &zero,
				FiveHourReset: now.Add(13 * time.Minute).Format(time.RFC3339),
				Enabled:       true,
			},
		},
	}
	disabled := &domain.Account{
		ID:     "disabled",
		Health: domain.HealthOK,
		Quota: map[string]domain.QuotaGroup{
			domain.GroupClaude: {
				Weekly:        &zero,
				WeeklyReset:   now.Add(5 * time.Minute).Format(time.RFC3339),
				FiveHour:      &zero,
				FiveHourReset: now.Add(5 * time.Minute).Format(time.RFC3339),
				Enabled:       false,
			},
		},
	}
	// A non-nil state with a zero Policy must behave like the default policy.
	d := Decide(&domain.State{Current: "healthy"}, []*domain.Account{healthy, unhealthy, disabled}, now)
	wantTarget := domain.DefaultPolicy().TargetGroup
	if wantTarget != domain.GroupClaude {
		t.Fatalf("default target group = %q, want Claude group", wantTarget)
	}
	if d.TargetID != "healthy" || !d.Exhausted {
		t.Fatalf("Decide(zero policy) = %+v, want exhausted healthy account", d)
	}
	if want := now.Add(4 * time.Hour); !d.NextReset.Equal(want) {
		t.Fatalf("NextReset = %v, want %v (max zero-limit reset; Gemini, unhealthy, and disabled resets must not leak in)", d.NextReset, want)
	}
}
