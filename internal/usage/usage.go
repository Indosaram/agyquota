// Package usage parses output from "agy usage --json".
package usage

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"agyquota/internal/domain"
)

const (
	metricWeekly   = "Weekly Limit Remaining"
	metricFiveHour = "Five Hour Limit Remaining"
)

type commandOutput struct {
	Status   string `json:"status"`
	Response string `json:"response"`
}

// ParseOutput parses the JSON envelope emitted by "agy usage --json".
func ParseOutput(rawJSON []byte) (map[string]domain.QuotaGroup, error) {
	var out commandOutput
	if err := json.Unmarshal(rawJSON, &out); err != nil {
		return nil, fmt.Errorf("parse agy usage JSON: %w", err)
	}
	if out.Status != "SUCCESS" {
		return nil, fmt.Errorf("agy usage returned status %q", out.Status)
	}
	return ParseTSV(out.Response)
}

// ParseTSV parses the 4-column TSV payload inside the agy usage response field.
func ParseTSV(text string) (map[string]domain.QuotaGroup, error) {
	groups := make(map[string]domain.QuotaGroup)
	lines := strings.Split(text, "\n")
	for i, rawLine := range lines {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) != 4 {
			return nil, fmt.Errorf("line %d: expected 4 tab-separated fields, got %d", i+1, len(fields))
		}
		groupName := strings.TrimSpace(fields[0])
		if groupName != domain.GroupGemini && groupName != domain.GroupClaude {
			continue
		}
		metric := strings.TrimSpace(fields[1])
		if metric != metricWeekly && metric != metricFiveHour {
			continue
		}
		val, err := parsePercent(strings.TrimSpace(fields[2]))
		if err != nil {
			return nil, fmt.Errorf("line %d (%s / %s): %w", i+1, groupName, metric, err)
		}
		reset := strings.TrimSpace(fields[3])

		g := groups[groupName]
		switch metric {
		case metricWeekly:
			g.Weekly = val
			g.WeeklyReset = reset
		case metricFiveHour:
			g.FiveHour = val
			g.FiveHourReset = reset
		}
		if val != nil {
			g.Enabled = true
		}
		groups[groupName] = g
	}
	return groups, nil
}

func parsePercent(raw string) (*int, error) {
	if raw == "disabled" {
		return nil, nil
	}
	numStr, ok := strings.CutSuffix(raw, "%")
	if !ok || numStr == "" {
		return nil, fmt.Errorf("invalid quota value %q", raw)
	}
	for i := 0; i < len(numStr); i++ {
		if numStr[i] < '0' || numStr[i] > '9' {
			return nil, fmt.Errorf("invalid quota percent %q", raw)
		}
	}
	n, err := strconv.Atoi(numStr)
	if err != nil || n < 0 || n > 100 {
		return nil, fmt.Errorf("quota percent out of range: %q", raw)
	}
	return &n, nil
}
