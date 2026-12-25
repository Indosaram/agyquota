package pool

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"agyquota/internal/domain"
)

func pct(v int) *int { return &v }

func testAccounts() []*domain.Account {
	return []*domain.Account{
		{
			ID: "ag-1", Email: "alice@example.com", Health: domain.HealthOK,
			Token: json.RawMessage(`{"token":{"access_token":"ya29.secret","refresh_token":"1//secret"}}`),
			Quota: map[string]domain.QuotaGroup{
				domain.GroupGemini: {Weekly: pct(76), WeeklyReset: "2026-12-29T06:59:00Z", FiveHour: pct(99), FiveHourReset: "2026-12-24T17:48:00Z", Enabled: true},
				domain.GroupClaude: {Weekly: pct(100), FiveHour: pct(100), Enabled: true},
			},
		},
		{
			ID: "ag-2", Email: "bo@example.com", Health: domain.HealthOK,
			Quota: map[string]domain.QuotaGroup{
				domain.GroupGemini: {Weekly: pct(0), WeeklyReset: "2026-12-26T22:00:00Z", Enabled: true},
				domain.GroupClaude: {Weekly: pct(0), WeeklyReset: "2026-12-25T04:00:00Z", Enabled: true},
			},
		},
		{ID: "ag-3", Health: domain.HealthInvalidToken},
	}
}

func TestBuildSummarizesAndRedacts(t *testing.T) {
	now := time.Date(2026, 12, 24, 13, 0, 0, 0, time.UTC)
	st := &domain.State{Current: "ag-1", Pin: "ag-1", Policy: domain.Policy{TargetGroup: domain.GroupGemini}}
	snap := Build(st, testAccounts(), now)

	body, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	for _, secret := range []string{"ya29.secret", "1//secret", "alice@example.com", "bo@example.com"} {
		if bytes.Contains(body, []byte(secret)) {
			t.Fatalf("snapshot leaks %q: %s", secret, body)
		}
	}
	if got := snap.Accounts[0].Email; got != "al***@example.com" {
		t.Fatalf("masked email = %q", got)
	}
	if got := snap.Accounts[1].Email; got != "b***@example.com" {
		t.Fatalf("short masked email = %q", got)
	}
	if !snap.Accounts[0].Current || !snap.Accounts[0].Pinned || snap.Accounts[1].Current {
		t.Fatalf("current/pinned flags wrong: %+v", snap.Accounts)
	}

	gem := snap.Groups[domain.GroupGemini]
	if gem.Usable != 1 || gem.Total != 3 || gem.Best != "ag-1" || gem.BestScore != 76 {
		t.Fatalf("gemini summary = %+v", gem)
	}
	if gem.NextReset == nil || *gem.NextReset != (Reset{At: "2026-12-24T17:48:00Z", Account: "ag-1", Limit: "five_hour"}) {
		t.Fatalf("gemini next reset = %+v", gem.NextReset)
	}
	if gem.NextRecovery != "2026-12-26T22:00:00Z" {
		t.Fatalf("gemini next recovery = %q", gem.NextRecovery)
	}
	cl := snap.Groups[domain.GroupClaude]
	if cl.Usable != 1 || cl.Best != "ag-1" || cl.BestScore != 100 || cl.NextReset == nil || cl.NextReset.Account != "ag-2" {
		t.Fatalf("claude summary = %+v next=%+v", cl, cl.NextReset)
	}
}

func TestRenderShowsResetsAndSummary(t *testing.T) {
	now := time.Date(2026, 12, 24, 13, 0, 0, 0, time.UTC)
	st := &domain.State{Current: "ag-1", Policy: domain.Policy{TargetGroup: domain.GroupGemini}}
	snap := Build(st, testAccounts(), now)
	var buf bytes.Buffer
	if err := Render(&buf, &snap, now); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"[Gemini Models]",
		"[Claude and GPT models]",
		"* ag-1",
		"12-29 06:59 (in 4d 17h)",
		"12-24 17:48 (in 4h 48m)",
		"usable 1/3; best ag-1 (76%); next reset ag-1 5h 12-24 17:48 (in 4h 48m); exhausted back 12-26 22:00 (in 2d 9h)",
		"exhausted",
		"unhealthy",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "@") {
		t.Fatalf("render output must not show emails:\n%s", out)
	}
}
