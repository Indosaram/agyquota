// Package policy scores agy accounts and decides rotation targets.
package policy

import (
	"fmt"
	"time"

	"agyquota/internal/domain"
)

// Decision is the outcome of one rotation evaluation.
type Decision struct {
	TargetID  string
	Rotate    bool
	Reason    string
	Exhausted bool
	NextReset time.Time
}

type scoredAccount struct {
	acct        *domain.Account
	score       int
	reason      string
	weekly      int
	weeklyReset time.Time
}

// Score evaluates whether an account is usable for group and computes its quota score.
func Score(a *domain.Account, group string) (usable bool, score int, reason string) {
	if a == nil {
		return false, 0, "account is nil"
	}
	if a.Health != "" && a.Health != domain.HealthOK {
		return false, 0, fmt.Sprintf("unhealthy: %s", a.Health)
	}
	q, ok := a.Quota[group]
	if !ok {
		return false, 0, fmt.Sprintf("group %q missing", group)
	}
	if !q.Enabled {
		return false, 0, fmt.Sprintf("group %q disabled", group)
	}
	if q.Weekly == nil {
		return false, 0, "weekly quota missing"
	}
	if *q.Weekly == 0 {
		return false, 0, "weekly quota exhausted"
	}
	if q.FiveHour != nil && *q.FiveHour == 0 {
		return false, 0, "five_hour quota exhausted"
	}
	if q.FiveHour == nil {
		score = *q.Weekly
		return true, score, fmt.Sprintf("score %d (weekly %d%%)", score, *q.Weekly)
	}
	score = min(*q.Weekly, *q.FiveHour)
	return true, score, fmt.Sprintf("score %d (weekly %d%%, five_hour %d%%)", score, *q.Weekly, *q.FiveHour)
}

// Decide chooses the target account and whether to rotate according to state and policy.
func Decide(state *domain.State, accounts []*domain.Account, now time.Time) Decision {
	pol := domain.DefaultPolicy()
	var curID, pinID string
	if state != nil {
		pol = state.Policy
		if pol == (domain.Policy{}) {
			pol = domain.DefaultPolicy()
		} else if pol.TargetGroup == "" {
			pol.TargetGroup = domain.DefaultPolicy().TargetGroup
		}
		curID = state.Current
		pinID = state.Pin
	}

	nextReset := EarliestFutureReset(accounts, pol.TargetGroup, now)
	earliest := pol.Prefer == domain.PreferEarliestReset
	better := isBetter
	if earliest {
		better = func(a, b scoredAccount) bool { return isEarlierReset(a, b, pol.RotateBelow) }
	}

	var (
		hasAny   bool
		pinAcct  *domain.Account
		curAcct  *domain.Account
		best     scoredAccount
		hasBest  bool
		curScore int
		curUsbl  bool
		curRsn   string
	)

	for _, a := range accounts {
		if a == nil {
			continue
		}
		hasAny = true
		if pinID != "" && a.ID == pinID {
			pinAcct = a
		}
		usable, score, reason := Score(a, pol.TargetGroup)
		if curID != "" && a.ID == curID {
			curAcct = a
			curUsbl = usable
			curScore = score
			curRsn = reason
		}
		if !usable {
			continue
		}
		cand := scoredAccount{
			acct:        a,
			score:       score,
			reason:      reason,
			weekly:      weeklyRemaining(a.Quota[pol.TargetGroup]),
			weeklyReset: parseReset(a.Quota[pol.TargetGroup].WeeklyReset),
		}
		if !hasBest || better(cand, best) {
			best = cand
			hasBest = true
		}
	}

	if pinAcct != nil {
		return Decision{
			TargetID:  pinAcct.ID,
			Rotate:    pinAcct.ID != curID,
			Reason:    "pinned",
			Exhausted: false,
			NextReset: nextReset,
		}
	}

	if !hasBest {
		if curAcct != nil {
			return Decision{
				TargetID:  curAcct.ID,
				Rotate:    false,
				Reason:    "all accounts exhausted",
				Exhausted: true,
				NextReset: nextReset,
			}
		}
		reason := "no accounts"
		if hasAny {
			reason = "all accounts exhausted"
		}
		return Decision{
			TargetID:  "",
			Rotate:    false,
			Reason:    reason,
			Exhausted: true,
			NextReset: nextReset,
		}
	}

	if curAcct == nil {
		return Decision{
			TargetID:  best.acct.ID,
			Rotate:    best.acct.ID != curID,
			Reason:    fmt.Sprintf("no current; selecting %s (%s)", best.acct.ID, best.reason),
			NextReset: nextReset,
		}
	}

	if !curUsbl {
		return Decision{
			TargetID:  best.acct.ID,
			Rotate:    best.acct.ID != curID,
			Reason:    fmt.Sprintf("current unusable: %s; selecting %s (%s)", curRsn, best.acct.ID, best.reason),
			NextReset: nextReset,
		}
	}

	if earliest {
		cur := scoredAccount{acct: curAcct, score: curScore, weeklyReset: parseReset(curAcct.Quota[pol.TargetGroup].WeeklyReset)}
		return decideEarliestReset(cur, best, pol.RotateBelow, nextReset)
	}

	if curScore >= pol.StickyAbove {
		return Decision{
			TargetID:  curAcct.ID,
			Rotate:    false,
			Reason:    fmt.Sprintf("sticky (score %d >= %d)", curScore, pol.StickyAbove),
			NextReset: nextReset,
		}
	}

	if curScore < pol.RotateBelow && best.acct.ID != curAcct.ID && best.score >= curScore+pol.Margin {
		return Decision{
			TargetID:  best.acct.ID,
			Rotate:    true,
			Reason:    fmt.Sprintf("rotate %s (%d) -> %s (%d), margin %d", curAcct.ID, curScore, best.acct.ID, best.score, pol.Margin),
			NextReset: nextReset,
		}
	}

	return Decision{
		TargetID:  curAcct.ID,
		Rotate:    false,
		Reason:    fmt.Sprintf("no better candidate (current %d, best %d, rotate below %d, margin %d)", curScore, best.score, pol.RotateBelow, pol.Margin),
		NextReset: nextReset,
	}
}

// decideEarliestReset keeps a usable current account unless best resets earlier
// (and still has at least rotateBelow headroom), or current fell below
// rotateBelow and best has that headroom.
func decideEarliestReset(cur, best scoredAccount, rotateBelow int, nextReset time.Time) Decision {
	keep := func(why string) Decision {
		return Decision{TargetID: cur.acct.ID, Reason: why, NextReset: nextReset}
	}
	if best.acct.ID == cur.acct.ID {
		return keep(fmt.Sprintf("earliest reset first: current %s resets first (score %d)", cur.acct.ID, cur.score))
	}
	if best.score < rotateBelow {
		return keep(fmt.Sprintf("earliest reset first: no candidate with >= %d left", rotateBelow))
	}
	switch {
	case cur.score < rotateBelow:
		return Decision{TargetID: best.acct.ID, Rotate: true, NextReset: nextReset,
			Reason: fmt.Sprintf("earliest reset first: %s (%d) below %d -> %s (%d, weekly reset %s)", cur.acct.ID, cur.score, rotateBelow, best.acct.ID, best.score, fmtReset(best.weeklyReset))}
	case resetsBefore(best.weeklyReset, cur.weeklyReset):
		return Decision{TargetID: best.acct.ID, Rotate: true, NextReset: nextReset,
			Reason: fmt.Sprintf("earliest reset first: %s resets %s before %s (%s)", best.acct.ID, fmtReset(best.weeklyReset), cur.acct.ID, fmtReset(cur.weeklyReset))}
	default:
		return keep(fmt.Sprintf("earliest reset first: no candidate resets before %s (%s)", cur.acct.ID, fmtReset(cur.weeklyReset)))
	}
}

// isEarlierReset orders candidates for PreferEarliestReset: accounts with at
// least rotateBelow left come first, then the earliest weekly reset (a missing
// reset sorts last because nothing is lost by waiting), then higher score, then ID.
func isEarlierReset(a, b scoredAccount, rotateBelow int) bool {
	if ah, bh := a.score >= rotateBelow, b.score >= rotateBelow; ah != bh {
		return ah
	}
	if !a.weeklyReset.Equal(b.weeklyReset) {
		return resetsBefore(a.weeklyReset, b.weeklyReset)
	}
	if a.score != b.score {
		return a.score > b.score
	}
	return a.acct.ID < b.acct.ID
}

// resetsBefore reports whether reset a comes strictly before b; a zero time means no reset (latest).
func resetsBefore(a, b time.Time) bool {
	switch {
	case a.IsZero():
		return false
	case b.IsZero():
		return true
	default:
		return a.Before(b)
	}
}

func fmtReset(t time.Time) string {
	if t.IsZero() {
		return "none"
	}
	return t.UTC().Format(time.RFC3339)
}

func weeklyRemaining(q domain.QuotaGroup) int {
	if q.Weekly == nil {
		return -1
	}
	return *q.Weekly
}

func isBetter(a, b scoredAccount) bool {
	if a.score != b.score {
		return a.score > b.score
	}
	if a.weekly != b.weekly {
		return a.weekly > b.weekly
	}
	if !a.weeklyReset.Equal(b.weeklyReset) {
		return a.weeklyReset.After(b.weeklyReset)
	}
	return a.acct.ID < b.acct.ID
}

func parseReset(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

// EarliestFutureReset returns when the first exhausted healthy account in
// targetGroup becomes usable again (zero when none is waiting on a reset).
func EarliestFutureReset(accounts []*domain.Account, targetGroup string, now time.Time) time.Time {
	var earliest time.Time
	for _, a := range accounts {
		if a == nil {
			continue
		}
		if a.Health != "" && a.Health != domain.HealthOK {
			continue
		}
		q, ok := a.Quota[targetGroup]
		if !ok || !q.Enabled {
			continue
		}
		var resets []string
		if q.Weekly != nil && *q.Weekly == 0 {
			resets = append(resets, q.WeeklyReset)
		}
		if q.FiveHour != nil && *q.FiveHour == 0 {
			resets = append(resets, q.FiveHourReset)
		}
		if len(resets) == 0 {
			continue
		}
		var ready time.Time
		valid := true
		for _, raw := range resets {
			t := parseReset(raw)
			if t.IsZero() {
				valid = false
				break
			}
			if ready.IsZero() || t.After(ready) {
				ready = t
			}
		}
		if !valid || !ready.After(now) {
			continue
		}
		if earliest.IsZero() || ready.Before(earliest) {
			earliest = ready
		}
	}
	return earliest
}
