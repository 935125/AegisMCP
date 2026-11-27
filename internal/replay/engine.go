// Package replay implements side-effect free historical authorization policy replay.
//
// SECURITY INVARIANTS:
// 1. Replay evaluates proposed policies strictly against historical decision inputs.
// 2. Replay NEVER retrieves provider credentials from the vault.
// 3. Replay NEVER dispatches network requests to upstream APIs.
// 4. Replay NEVER executes tools, consumes approvals, or mutates active policy state.
// 5. When input redaction prevents faithful evaluation, the result is marked INDETERMINATE.
package replay

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

// ReplayDiff records a decision change between historical and proposed policies.
type ReplayDiff struct {
	EventID        int64               `json:"event_id"`
	Timestamp      time.Time           `json:"timestamp"`
	Tool           string              `json:"tool"`
	Action         string              `json:"action"`
	Resource       string              `json:"resource"`
	Principal      string              `json:"principal"`
	OriginalCode   string              `json:"original_code"`
	OriginalAllow  bool                `json:"original_allow"`
	ProposedCode   policy.DecisionCode `json:"proposed_code"`
	ProposedAllow  bool                `json:"proposed_allow"`
	Classification string              `json:"classification"` // "ALLOWED_TO_DENIED" | "DENIED_TO_ALLOWED"
}

// Report aggregates counterfactual comparison outcomes.
type Report struct {
	Scope           string       `json:"scope"`
	TotalEvents     int          `json:"total_events"`
	Unchanged       int          `json:"unchanged"`
	DeniedToAllowed int          `json:"denied_to_allowed"`
	AllowedToDenied int          `json:"allowed_to_denied"`
	Indeterminate   int          `json:"indeterminate"`
	Diffs           []ReplayDiff `json:"diffs"`
	ProposedVersion int          `json:"proposed_version"`
	EvaluatedAt     time.Time    `json:"evaluated_at"`
}

// Engine performs counterfactual policy replay against durable audit events.
type Engine struct {
	audit *telemetry.Store
}

// New creates a Replay Engine backed by the durable audit store.
func New(audit *telemetry.Store) *Engine {
	return &Engine{audit: audit}
}

// Simulate evaluates a candidate policy against historical audit decisions
// completely side-effect free.
func (e *Engine) Simulate(ctx context.Context, candidate *policy.PolicyFile) (*Report, error) {
	if candidate == nil {
		return nil, fmt.Errorf("replay: candidate policy is nil")
	}
	if e == nil || e.audit == nil {
		return nil, fmt.Errorf("replay: audit unavailable")
	}

	// Compile candidate policy snapshot.
	candEngine, err := policy.NewEngine(candidate)
	if err != nil {
		return nil, fmt.Errorf("replay: invalid candidate policy: %w", err)
	}

	// Fetch historical authorization decisions from audit storage.
	events, err := e.audit.Query(ctx, 1000, 0, string(telemetry.EventAuthDecision), "")
	if err != nil {
		return nil, fmt.Errorf("replay: query audit events: %w", err)
	}

	report := &Report{
		Scope:           "capability-only; execution authorization cannot be reconstructed from incomplete history",
		TotalEvents:     len(events),
		ProposedVersion: candidate.Version,
		EvaluatedAt:     time.Now().UTC(),
		Diffs:           make([]ReplayDiff, 0),
	}

	for _, ev := range events {
		// If essential resource or action was redacted or empty, mark indeterminate
		if ev.Action == "" || ev.Resource == "" || ev.Principal == "" || ev.Provider == "" ||
			(ev.DecisionCode != "ALLOWED" && ev.DecisionCode != "DEFAULT_DENY" && ev.DecisionCode != "ACTION_NOT_ALLOWED") ||
			ev.ProvenanceRef != "" || ev.ApprovalRef != "" || hasHistoricalConstraints(candidate, ev) {
			report.Indeterminate++
			continue
		}

		req := &policy.Request{
			Principal: ev.Principal,
			ContextID: ev.ContextID,
			Tool:      ev.Tool,
			Provider:  ev.Provider,
			Action:    ev.Action,
			Resource:  ev.Resource,
		}

		// Re-evaluate deterministically against candidate policy snapshot.
		// Note: Zero credentials retrieved, zero provider requests, zero approval consumption.
		candDecision := candEngine.Evaluate(req)

		origAllowed := ev.Allowed
		candAllowed := candDecision.Allowed

		if origAllowed == candAllowed {
			report.Unchanged++
		} else if !origAllowed && candAllowed {
			report.DeniedToAllowed++
			report.Diffs = append(report.Diffs, ReplayDiff{
				EventID:        ev.ID,
				Timestamp:      ev.Timestamp,
				Tool:           ev.Tool,
				Action:         ev.Action,
				Resource:       ev.Resource,
				Principal:      ev.Principal,
				OriginalCode:   ev.DecisionCode,
				OriginalAllow:  origAllowed,
				ProposedCode:   candDecision.Code,
				ProposedAllow:  candAllowed,
				Classification: "DENIED_TO_ALLOWED",
			})
		} else if origAllowed && !candAllowed {
			report.AllowedToDenied++
			report.Diffs = append(report.Diffs, ReplayDiff{
				EventID:        ev.ID,
				Timestamp:      ev.Timestamp,
				Tool:           ev.Tool,
				Action:         ev.Action,
				Resource:       ev.Resource,
				Principal:      ev.Principal,
				OriginalCode:   ev.DecisionCode,
				OriginalAllow:  origAllowed,
				ProposedCode:   candDecision.Code,
				ProposedAllow:  candAllowed,
				Classification: "ALLOWED_TO_DENIED",
			})
		}
	}

	return report, nil
}

func hasHistoricalConstraints(candidate *policy.PolicyFile, ev *telemetry.Event) bool {
	for _, cap := range candidate.Capabilities {
		if (cap.Principal == "*" || strings.EqualFold(cap.Principal, ev.Principal)) && (cap.Provider == "*" || strings.EqualFold(cap.Provider, ev.Provider)) &&
			(cap.RequestsPerMinute > 0 || cap.ValidFrom != "" || cap.ValidUntil != "" || cap.RequiresApproval || cap.Classification != "") {
			return true
		}
	}
	return false
}
