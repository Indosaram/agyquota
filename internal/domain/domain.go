// Package domain holds the shared data model for agyquota.
package domain

import "encoding/json"

// Quota group names as emitted by "agy usage --json".
const (
	GroupGemini = "Gemini Models"
	GroupClaude = "Claude and GPT models"
)

// Account health values.
const (
	HealthOK              = "ok"
	HealthInvalidToken    = "invalid_token"
	HealthUnreachable     = "unreachable"
	HealthStorageMismatch = "storage_mismatch"
)

// QuotaGroup is one model group's remaining quota, in percent (0-100).
type QuotaGroup struct {
	Weekly        *int   `json:"weekly"`
	WeeklyReset   string `json:"weekly_reset,omitempty"`
	FiveHour      *int   `json:"five_hour"`
	FiveHourReset string `json:"five_hour_reset,omitempty"`
	Enabled       bool   `json:"enabled"`
}

// Account is one stored agy login.
type Account struct {
	ID                  string                `json:"id"`
	Email               string                `json:"email,omitempty"`
	Token               json.RawMessage       `json:"token"`
	AddedAt             string                `json:"added_at,omitempty"`
	LastProbeAt         string                `json:"last_probe_at,omitempty"`
	LastProbeOK         bool                  `json:"last_probe_ok"`
	LastError           string                `json:"last_error,omitempty"`
	Quota               map[string]QuotaGroup `json:"quota,omitempty"`
	Health              string                `json:"health,omitempty"`
	ConsecutiveFailures int                   `json:"consecutive_failures,omitempty"`
}

// Rotation preference values for Policy.Prefer.
const (
	// PreferScore picks the account with the most remaining quota (default; "" means the same).
	PreferScore = "score"
	// PreferEarliestReset picks the usable account whose weekly quota resets first,
	// so quota that is about to reset is used up before it is lost.
	PreferEarliestReset = "earliest_reset"
)

// Policy controls rotation. Defaults follow the implementation plan.
type Policy struct {
	PollSeconds            int    `json:"poll_seconds"`
	RotateBelow            int    `json:"rotate_below"`
	StickyAbove            int    `json:"sticky_above"`
	Margin                 int    `json:"margin"`
	TargetGroup            string `json:"target_group"`
	ProbeTimeoutSeconds    int    `json:"probe_timeout_seconds"`
	MaxConsecutiveFailures int    `json:"max_consecutive_failures"`
	Prefer                 string `json:"prefer,omitempty"`
}

// DefaultPolicy returns the default rotation policy for multi-client headroom.
func DefaultPolicy() Policy {
	return Policy{
		PollSeconds:            30,
		RotateBelow:            20,
		StickyAbove:            20,
		Margin:                 20,
		TargetGroup:            GroupClaude,
		ProbeTimeoutSeconds:    15,
		MaxConsecutiveFailures: 3,
	}
}

// LastRotation records the most recent account switch.
type LastRotation struct {
	At     string `json:"at"`
	From   string `json:"from"`
	To     string `json:"to"`
	Reason string `json:"reason"`
}

// State is persisted in state.json.
type State struct {
	Current      string        `json:"current,omitempty"`
	Pin          string        `json:"pin,omitempty"`
	LastRotation *LastRotation `json:"last_rotation,omitempty"`
	Policy       Policy        `json:"policy"`
	NextTick     string        `json:"next_tick,omitempty"`
}
