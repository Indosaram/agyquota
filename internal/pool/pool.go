// Package pool builds a redacted, read-only view of every account's quota for
// remote clients: no tokens, no full email addresses.
package pool

import (
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"agyquota/internal/domain"
	"agyquota/internal/policy"
)

// Groups lists the quota groups in display order.
var Groups = []string{domain.GroupGemini, domain.GroupClaude}

// Account is one account's quota as shown to remote clients.
type Account struct {
	ID          string                       `json:"id"`
	Email       string                       `json:"email,omitempty"` // masked
	Health      string                       `json:"health,omitempty"`
	Current     bool                         `json:"current,omitempty"`
	Pinned      bool                         `json:"pinned,omitempty"`
	LastProbeAt string                       `json:"last_probe_at,omitempty"`
	LastProbeOK bool                         `json:"last_probe_ok"`
	Quota       map[string]domain.QuotaGroup `json:"quota,omitempty"`
	Usable      map[string]bool              `json:"usable"`
}

// Reset is one upcoming quota reset.
type Reset struct {
	At      string `json:"at"`
	Account string `json:"account"`
	Limit   string `json:"limit"` // "weekly" or "five_hour"
}

// GroupSummary aggregates one quota group across the pool.
type GroupSummary struct {
	Usable    int    `json:"usable"`
	Total     int    `json:"total"`
	Best      string `json:"best,omitempty"`
	BestScore int    `json:"best_score"`
	// NextReset is the earliest future reset of any limit below 100%.
	NextReset *Reset `json:"next_reset,omitempty"`
	// NextRecovery is when the first exhausted account becomes usable again.
	NextRecovery string `json:"next_recovery,omitempty"`
}

// Snapshot is the /v1/pool response body.
type Snapshot struct {
	GeneratedAt string                  `json:"generated_at"`
	TargetGroup string                  `json:"target_group"`
	Current     string                  `json:"current,omitempty"`
	Pin         string                  `json:"pin,omitempty"`
	Accounts    []Account               `json:"accounts"`
	Groups      map[string]GroupSummary `json:"groups"`
}

// MaskEmail keeps the first two characters of the local part and the domain.
func MaskEmail(email string) string {
	local, domainPart, ok := strings.Cut(email, "@")
	if !ok || local == "" {
		return ""
	}
	keep := 2
	if len(local) <= keep {
		keep = 1
	}
	return local[:keep] + "***@" + domainPart
}

// Build creates a snapshot from the daemon state and stored accounts.
func Build(st *domain.State, accounts []*domain.Account, now time.Time) Snapshot {
	snap := Snapshot{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		TargetGroup: domain.DefaultPolicy().TargetGroup,
		Accounts:    make([]Account, 0, len(accounts)),
		Groups:      make(map[string]GroupSummary, len(Groups)),
	}
	if st != nil {
		snap.Current, snap.Pin = st.Current, st.Pin
		if st.Policy.TargetGroup != "" {
			snap.TargetGroup = st.Policy.TargetGroup
		}
	}
	for _, a := range accounts {
		snap.Accounts = append(snap.Accounts, Account{
			ID:          a.ID,
			Email:       MaskEmail(a.Email),
			Health:      a.Health,
			Current:     a.ID == snap.Current,
			Pinned:      a.ID == snap.Pin,
			LastProbeAt: a.LastProbeAt,
			LastProbeOK: a.LastProbeOK,
			Quota:       a.Quota,
			Usable:      make(map[string]bool, len(Groups)),
		})
	}
	for _, g := range Groups {
		sum := GroupSummary{Total: len(accounts)}
		for i, a := range accounts {
			usable, score, _ := policy.Score(a, g)
			snap.Accounts[i].Usable[g] = usable
			if usable {
				sum.Usable++
				if sum.Best == "" || score > sum.BestScore {
					sum.Best, sum.BestScore = a.ID, score
				}
			}
			if a.Health != "" && a.Health != domain.HealthOK {
				continue
			}
			q := a.Quota[g]
			considerReset(&sum, a.ID, "weekly", q.Weekly, q.WeeklyReset, now)
			considerReset(&sum, a.ID, "five_hour", q.FiveHour, q.FiveHourReset, now)
		}
		if t := policy.EarliestFutureReset(accounts, g, now); !t.IsZero() {
			sum.NextRecovery = t.UTC().Format(time.RFC3339)
		}
		snap.Groups[g] = sum
	}
	return snap
}

func considerReset(sum *GroupSummary, id, limit string, remaining *int, reset string, now time.Time) {
	if remaining == nil || *remaining >= 100 {
		return
	}
	t, err := time.Parse(time.RFC3339, reset)
	if err != nil || !t.After(now) {
		return
	}
	if sum.NextReset != nil {
		if cur, _ := time.Parse(time.RFC3339, sum.NextReset.At); !t.Before(cur) {
			return
		}
	}
	sum.NextReset = &Reset{At: t.UTC().Format(time.RFC3339), Account: id, Limit: limit}
}

// Render writes the snapshot as human-readable tables, one per quota group.
func Render(w io.Writer, s *Snapshot, now time.Time) error {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "agyquota pool  %s  (times UTC; rotation group: %s; * = current", fmtTime(s.GeneratedAt), s.TargetGroup)
	if s.Pin != "" {
		fmt.Fprintf(tw, ", pinned: %s", s.Pin)
	}
	fmt.Fprintln(tw, ")")
	for _, g := range Groups {
		fmt.Fprintf(tw, "\n[%s]\n", g)
		fmt.Fprintln(tw, "  ID\tHEALTH\tWEEKLY\tWEEKLY RESET\t5H\t5H RESET\tSTATE\tPROBED")
		for _, a := range s.Accounts {
			mark := " "
			if a.Current {
				mark = "*"
			}
			q, ok := a.Quota[g]
			fmt.Fprintf(tw, "%s %s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n", mark, a.ID, orDash(a.Health),
				fmtPercent(q.Weekly), fmtReset(q.WeeklyReset, now),
				fmtPercent(q.FiveHour), fmtReset(q.FiveHourReset, now),
				accountState(a, g, q, ok), fmtAgo(a.LastProbeAt, now))
		}
		fmt.Fprintln(tw, "  "+summaryLine(s.Groups[g], now))
	}
	return tw.Flush()
}

func summaryLine(sum GroupSummary, now time.Time) string {
	parts := []string{fmt.Sprintf("usable %d/%d", sum.Usable, sum.Total)}
	if sum.Best != "" {
		parts = append(parts, fmt.Sprintf("best %s (%d%%)", sum.Best, sum.BestScore))
	} else {
		parts = append(parts, "best -")
	}
	if r := sum.NextReset; r != nil {
		limit := "weekly"
		if r.Limit == "five_hour" {
			limit = "5h"
		}
		parts = append(parts, fmt.Sprintf("next reset %s %s %s", r.Account, limit, fmtReset(r.At, now)))
	} else {
		parts = append(parts, "next reset -")
	}
	if sum.NextRecovery != "" {
		parts = append(parts, "exhausted back "+fmtReset(sum.NextRecovery, now))
	}
	return strings.Join(parts, "; ")
}

func accountState(a Account, g string, q domain.QuotaGroup, ok bool) string {
	switch {
	case a.Usable[g]:
		return "usable"
	case a.Health != "" && a.Health != domain.HealthOK:
		return "unhealthy"
	case !ok:
		return "unknown"
	case !q.Enabled:
		return "disabled"
	default:
		return "exhausted"
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func fmtPercent(v *int) string {
	if v == nil {
		return "-"
	}
	return fmt.Sprintf("%d%%", *v)
}

func fmtTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return orDash(s)
	}
	return t.UTC().Format("2006-01-02 15:04")
}

func fmtReset(s string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return orDash(s)
	}
	rel := "passed"
	if d := t.Sub(now); d > 0 {
		rel = "in " + humanDuration(d)
	}
	return t.UTC().Format("01-02 15:04") + " (" + rel + ")"
}

func fmtAgo(s string, now time.Time) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return orDash(s)
	}
	d := now.Sub(t)
	if d < time.Minute {
		return "just now"
	}
	return humanDuration(d) + " ago"
}

func humanDuration(d time.Duration) string {
	m := int(d / time.Minute)
	days, hours, mins := m/(24*60), m/60%24, m%60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm", hours, mins)
	default:
		return fmt.Sprintf("%dm", mins)
	}
}
