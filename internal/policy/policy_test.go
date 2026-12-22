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

func TestDecideStickyKeep(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(15), intPtr(15), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(100), intPtr(100), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.TargetID != "a" || d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "sticky") {
		t.Fatalf("Decide(sticky at 15) = %+v, want target=a rotate=false sticky", d)
	}
}

func TestDecideRotateBelowMarginSatisfied(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(8), intPtr(8), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(28), intPtr(28), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.TargetID != "b" || !d.Rotate || d.Exhausted {
		t.Fatalf("Decide(margin exact) = %+v, want target=b rotate=true", d)
	}
	if !strings.Contains(d.Reason, "8") || !strings.Contains(d.Reason, "28") {
		t.Fatalf("Decide(margin exact) reason %q missing scores", d.Reason)
	}
}

func TestDecideMarginNotSatisfied(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(8), intPtr(8), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(27), intPtr(27), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.TargetID != "a" || d.Rotate || d.Exhausted || !strings.Contains(d.Reason, "no better candidate") {
		t.Fatalf("Decide(margin short) = %+v, want target=a rotate=false no better candidate", d)
	}
}

func TestDecideBetweenRotateBelowAndStickyKeeps(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(12), intPtr(12), true, "", ""),
		makeAccount("b", domain.HealthOK, intPtr(32), intPtr(32), true, "", ""),
	}
	d := Decide(defaultState("a", ""), accounts, now)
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
	wantReset, _ := time.Parse(time.RFC3339, soon)
	accounts := []*domain.Account{
		makeAccount("a", domain.HealthOK, intPtr(50), intPtr(50), true, "2026-12-28T00:00:00Z", soon),
	}
	d := Decide(defaultState("a", ""), accounts, now)
	if d.Exhausted || !d.NextReset.Equal(wantReset) {
		t.Fatalf("Decide(usable) = %+v, want Exhausted=false NextReset=%v", d, wantReset)
	}
}
