// Package daemon implements the rotation tick loop.
package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"agyquota/internal/domain"
	"agyquota/internal/export"
	"agyquota/internal/policy"
	"agyquota/internal/probe"
	"agyquota/internal/store"
)

// Daemon probes accounts, selects one and updates the shared export file.
type Daemon struct {
	Store      *store.Store
	Runner     *probe.Runner
	ExportPath string
	Logf       func(format string, args ...any)
	Now        func() time.Time
}

// TickResult summarizes one tick.
type TickResult struct {
	Probed   int
	Skipped  int
	Exported bool
	Rotation *domain.LastRotation
	Decision policy.Decision
	NextTick time.Time
	Errors   []string
}

func (d *Daemon) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

func (d *Daemon) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

func (d *Daemon) exportPath() string {
	if d.ExportPath != "" {
		return d.ExportPath
	}
	return d.Store.ExportPath()
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}
	}
	return t
}

const resetProbeBuffer = 5 * time.Second

// exhaustedUntil returns max(reset)+5s over the zero limits of q. ok is false
// when q has no zero limit or a zero limit has a missing or unparseable reset.
func exhaustedUntil(q domain.QuotaGroup) (until time.Time, ok bool) {
	var resets []string
	if q.Weekly != nil && *q.Weekly == 0 {
		resets = append(resets, q.WeeklyReset)
	}
	if q.FiveHour != nil && *q.FiveHour == 0 {
		resets = append(resets, q.FiveHourReset)
	}
	if len(resets) == 0 {
		return time.Time{}, false
	}
	var maxReset time.Time
	for _, raw := range resets {
		t := parseTime(raw)
		if t.IsZero() {
			return time.Time{}, false
		}
		if maxReset.IsZero() || t.After(maxReset) {
			maxReset = t
		}
	}
	return maxReset.Add(resetProbeBuffer), true
}

// probeDue reports whether an account should be probed now for targetGroup.
// If the account is nil, the target group is missing or disabled, it has no
// zero limits, or any zero limit has a missing or unparseable reset timestamp,
// the account is due immediately. When all zero limits of the target group have
// valid reset timestamps, the account stays unusable until every one resets, so
// probing is skipped until max(reset)+5s (no early probe when an earlier limit
// resets before a later one). While skipped, the account is still due as soon
// as another enabled group's zero limits have all passed max(reset)+5s, so that
// group's stored quota does not stay at 0% until the target group resets.
func probeDue(a *domain.Account, targetGroup string, now time.Time) bool {
	if a == nil {
		return true
	}
	q, ok := a.Quota[targetGroup]
	if !ok || !q.Enabled {
		return true
	}
	until, ok := exhaustedUntil(q)
	if !ok || !until.After(now) {
		return true
	}
	for group, other := range a.Quota {
		if group == targetGroup || !other.Enabled {
			continue
		}
		if otherUntil, ok := exhaustedUntil(other); ok && !otherUntil.After(now) {
			return true
		}
	}
	return false
}

func (d *Daemon) audit(v any) {
	if err := d.Store.AppendAudit(v); err != nil {
		d.logf("audit append failed: %v", err)
	}
}

// ProbeAccount probes one account, updates its quota/health/token and saves it.
// The caller must hold the store lock.
func (d *Daemon) ProbeAccount(a *domain.Account, maxFailures int, now time.Time) error {
	prevHealth := a.Health
	prevFailures := a.ConsecutiveFailures
	prevEmail := a.Email
	prevLastError := a.LastError
	r, perr := d.Runner.Probe(d.Store.ProbeDir(a.ID), a.Token)
	a.LastProbeAt = now.UTC().Format(time.RFC3339)
	if perr == nil {
		a.Quota = r.Quota
		a.LastProbeOK = true
		a.LastError = ""
		a.ConsecutiveFailures = 0
		a.Health = domain.HealthOK
		if r.Adopted {
			a.Token = r.TokenJSON
			d.audit(map[string]any{"at": a.LastProbeAt, "event": "token_adopted", "account": a.ID})
		}
		if r.Email != "" {
			switch {
			case a.Email == "":
				a.Email = r.Email
			case !strings.EqualFold(a.Email, r.Email):
				a.Health = domain.HealthStorageMismatch
				a.LastProbeOK = false
				a.LastError = fmt.Sprintf("probe email %s does not match stored %s", r.Email, a.Email)
			}
		} else if prevHealth == domain.HealthStorageMismatch {
			a.Health = domain.HealthStorageMismatch
			a.LastProbeOK = false
			a.LastError = prevLastError
		}
	} else {
		a.LastProbeOK = false
		a.ConsecutiveFailures++
		a.LastError = perr.Error()
		if errors.Is(perr, probe.ErrInvalidToken) {
			a.Health = domain.HealthInvalidToken
		} else if a.ConsecutiveFailures >= maxFailures {
			a.Health = domain.HealthUnreachable
		} else if a.Health == "" {
			a.Health = domain.HealthOK
		}
		d.logf("probe %s failed: %v", a.ID, perr)
	}
	if a.Health != prevHealth || a.Email != prevEmail || (a.ConsecutiveFailures == maxFailures && prevFailures != a.ConsecutiveFailures) {
		d.audit(map[string]any{
			"at":         a.LastProbeAt,
			"event":      "probe",
			"account":    a.ID,
			"health":     a.Health,
			"last_error": a.LastError,
		})
	}
	return d.Store.SaveAccount(a)
}

// Tick runs one probe/select/export cycle under the store lock.
func (d *Daemon) Tick() (TickResult, error) {
	var res TickResult
	unlock, err := d.Store.Lock()
	if err != nil {
		return res, err
	}
	defer unlock()

	st, err := d.Store.LoadState()
	if err != nil {
		return res, err
	}
	accounts, err := d.Store.ListAccounts()
	if err != nil {
		return res, err
	}
	now := d.now()

	for _, a := range accounts {
		if !probeDue(a, st.Policy.TargetGroup, now) {
			res.Skipped++
			continue
		}
		res.Probed++
		if err := d.ProbeAccount(a, st.Policy.MaxConsecutiveFailures, now); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("save %s: %v", a.ID, err))
		}
	}

	dec := policy.Decide(st, accounts, now)
	res.Decision = dec

	var target *domain.Account
	if dec.TargetID != "" {
		for _, a := range accounts {
			if a.ID == dec.TargetID {
				target = a
				break
			}
		}
	}

	if target != nil {
		curBytes, _ := export.Read(d.exportPath())
		needWrite := !bytes.Equal(curBytes, target.Token) || target.ID != st.Current
		if needWrite {
			if err := export.Token(d.exportPath(), target.Token); err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("export: %v", err))
				d.logf("export failed: %v", err)
			} else {
				res.Exported = true
				if target.ID != st.Current {
					lr := &domain.LastRotation{
						At:     now.UTC().Format(time.RFC3339),
						From:   st.Current,
						To:     target.ID,
						Reason: dec.Reason,
					}
					st.Current = target.ID
					st.LastRotation = lr
					res.Rotation = lr
					d.audit(map[string]any{
						"at":     lr.At,
						"event":  "rotate",
						"from":   lr.From,
						"to":     lr.To,
						"reason": lr.Reason,
					})
				} else {
					d.audit(map[string]any{
						"at":      now.UTC().Format(time.RFC3339),
						"event":   "export",
						"account": target.ID,
						"reason":  "token content changed",
					})
				}
			}
		}
	} else if dec.Exhausted && st.Current == "" {
		res.Exported = false
	}

	base := now.Add(time.Duration(st.Policy.PollSeconds) * time.Second)
	next := base
	if !dec.NextReset.IsZero() && dec.NextReset.After(now) {
		resetNext := dec.NextReset.Add(resetProbeBuffer)
		if dec.Exhausted || resetNext.Before(next) {
			next = resetNext
		}
	}
	st.NextTick = next.UTC().Format(time.RFC3339)
	if err := d.Store.SaveState(st); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("save state: %v", err))
	}
	res.NextTick = next
	return res, nil
}

// Serve runs Tick forever, sleeping until NextTick or the current poll_seconds
// (whichever is earlier), or ctx cancellation.
func (d *Daemon) Serve(ctx context.Context) error {
	for {
		res, err := d.Tick()
		pollWait := 30 * time.Second
		if d.Store != nil {
			if st, lerr := d.Store.LoadState(); lerr == nil && st.Policy.PollSeconds > 0 {
				pollWait = time.Duration(st.Policy.PollSeconds) * time.Second
			}
		}
		wait := pollWait
		if err != nil {
			d.logf("tick error: %v", err)
		} else {
			d.logf("tick: probed=%d skipped=%d exported=%v current=%s next=%s",
				res.Probed, res.Skipped, res.Exported, res.Decision.TargetID, res.NextTick.Format(time.RFC3339))
			if res.Rotation != nil {
				d.logf("rotated: %s -> %s (%s)", res.Rotation.From, res.Rotation.To, res.Rotation.Reason)
			}
			for _, e := range res.Errors {
				d.logf("tick error: %s", e)
			}
			if !res.NextTick.IsZero() {
				if until := time.Until(res.NextTick); until < wait {
					wait = until
				}
			}
		}
		if wait < time.Second {
			wait = time.Second
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}
