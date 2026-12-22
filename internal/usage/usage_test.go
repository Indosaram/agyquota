package usage

import (
	"testing"

	"agyquota/internal/domain"
)

func TestParseOutputRealSample(t *testing.T) {
	raw := []byte(`{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t10%\t2026-12-28T02:20:03Z\nGemini Models\tFive Hour Limit Remaining\t70%\t2026-12-23T02:36:40Z\nClaude and GPT models\tWeekly Limit Remaining\t0%\t2026-12-24T10:46:58Z\nClaude and GPT models\tFive Hour Limit Remaining\tdisabled\t\n"}`)

	got, err := ParseOutput(raw)
	if err != nil {
		t.Fatalf("ParseOutput unexpected error: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected 2 groups, got %d: %#v", len(got), got)
	}

	gem, ok := got[domain.GroupGemini]
	if !ok {
		t.Fatalf("missing group %q", domain.GroupGemini)
	}
	if !gem.Enabled {
		t.Errorf("Gemini Enabled = false, want true")
	}
	if gem.Weekly == nil || *gem.Weekly != 10 {
		t.Errorf("Gemini Weekly = %v, want 10", gem.Weekly)
	}
	if gem.WeeklyReset != "2026-12-28T02:20:03Z" {
		t.Errorf("Gemini WeeklyReset = %q", gem.WeeklyReset)
	}
	if gem.FiveHour == nil || *gem.FiveHour != 70 {
		t.Errorf("Gemini FiveHour = %v, want 70", gem.FiveHour)
	}
	if gem.FiveHourReset != "2026-12-23T02:36:40Z" {
		t.Errorf("Gemini FiveHourReset = %q", gem.FiveHourReset)
	}

	claude, ok := got[domain.GroupClaude]
	if !ok {
		t.Fatalf("missing group %q", domain.GroupClaude)
	}
	if !claude.Enabled {
		t.Errorf("Claude Enabled = false, want true")
	}
	if claude.Weekly == nil || *claude.Weekly != 0 {
		t.Errorf("Claude Weekly = %v, want 0", claude.Weekly)
	}
	if claude.WeeklyReset != "2026-12-24T10:46:58Z" {
		t.Errorf("Claude WeeklyReset = %q", claude.WeeklyReset)
	}
	if claude.FiveHour != nil {
		t.Errorf("Claude FiveHour = %v, want nil", *claude.FiveHour)
	}
	if claude.FiveHourReset != "" {
		t.Errorf("Claude FiveHourReset = %q, want empty", claude.FiveHourReset)
	}
}

func TestParseTSVAllDisabledAndIgnoresUnknown(t *testing.T) {
	tsv := "\n" +
		"Unknown Group\tWeekly Limit Remaining\tbogus\t\n" +
		"Gemini Models\tUnknown Metric\tbogus\t\n" +
		"Claude and GPT models\tWeekly Limit Remaining\tdisabled\t\n" +
		"Claude and GPT models\tFive Hour Limit Remaining\tdisabled\t\r\n" +
		"\n"

	got, err := ParseTSV(tsv)
	if err != nil {
		t.Fatalf("ParseTSV unexpected error: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 group, got %d: %#v", len(got), got)
	}
	if _, ok := got[domain.GroupGemini]; ok {
		t.Errorf("unexpected Gemini group when only unknown metric appeared")
	}
	claude, ok := got[domain.GroupClaude]
	if !ok {
		t.Fatalf("missing group %q", domain.GroupClaude)
	}
	if claude.Enabled {
		t.Errorf("Claude Enabled = true, want false")
	}
	if claude.Weekly != nil || claude.FiveHour != nil {
		t.Errorf("expected nil metrics for disabled group, got %#v", claude)
	}
}

func TestParseOutputErrors(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "bad json", raw: `{not json`},
		{name: "status error", raw: `{"status":"ERROR","response":""}`},
		{name: "empty status", raw: `{"response":""}`},
		{name: "bad field count", raw: `{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t10%"}`},
		{name: "missing percent sign", raw: `{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t10\t"}`},
		{name: "non-numeric percent", raw: `{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\tabc%\t"}`},
		{name: "negative percent", raw: `{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t-1%\t"}`},
		{name: "plus sign percent", raw: `{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t+5%\t"}`},
		{name: "over 100 percent", raw: `{"status":"SUCCESS","response":"Gemini Models\tWeekly Limit Remaining\t101%\t"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseOutput([]byte(tc.raw)); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}
}
