// Package policy implements the deterministic, default-deny capability
// authorization engine for AegisMCP.
package policy

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"gopkg.in/yaml.v3"
)

// ---- Decision Codes --------------------------------------------------------

// DecisionCode is a machine-readable authorization outcome token.
type DecisionCode string

const (
	DecisionAllowed              DecisionCode = "ALLOWED"
	DecisionDefaultDeny          DecisionCode = "DEFAULT_DENY"
	DecisionPrincipalUnverified  DecisionCode = "PRINCIPAL_UNVERIFIED"
	DecisionActionNotAllowed     DecisionCode = "ACTION_NOT_ALLOWED"
	DecisionResourceNotAllowed   DecisionCode = "RESOURCE_NOT_ALLOWED"
	DecisionCapabilityExpired    DecisionCode = "CAPABILITY_EXPIRED"
	DecisionDataFlowDenied       DecisionCode = "DATA_FLOW_DENIED"
	DecisionApprovalRequired     DecisionCode = "APPROVAL_REQUIRED"
	DecisionApprovalInvalid      DecisionCode = "APPROVAL_INVALID"
	DecisionCredentialScopeDenied DecisionCode = "CREDENTIAL_SCOPE_DENIED"
	DecisionRateLimitExceeded    DecisionCode = "RATE_LIMIT_EXCEEDED"
	DecisionPayloadLimitExceeded DecisionCode = "PAYLOAD_LIMIT_EXCEEDED"
	DecisionAuditUnavailable     DecisionCode = "AUDIT_UNAVAILABLE"
	DecisionIsolationUnavailable DecisionCode = "ISOLATION_UNAVAILABLE"
)

// ---- Policy YAML Schema ---------------------------------------------------

// PolicyFile is the top-level YAML structure for a capability policy file.
type PolicyFile struct {
	Version       int            `yaml:"version"`
	Default       string         `yaml:"default"` // must be "deny"
	Capabilities  []Capability   `yaml:"capabilities"`
	ExplicitDenies []ExplicitDeny `yaml:"explicit_denies,omitempty"`
	FlowRules     []FlowRule     `yaml:"flow_rules,omitempty"`
}

// Capability defines a named permission grant.
type Capability struct {
	ID               string   `yaml:"id"`
	Principal        string   `yaml:"principal"`
	Provider         string   `yaml:"provider"`
	Actions          []string `yaml:"actions"`
	Resources        []string `yaml:"resources"`
	Classification   string   `yaml:"classification,omitempty"`
	ValidFrom        string   `yaml:"valid_from,omitempty"`
	ValidUntil       string   `yaml:"valid_until,omitempty"`
	RequestsPerMinute int     `yaml:"requests_per_minute,omitempty"`
	RequiresApproval bool     `yaml:"requires_approval,omitempty"`
}

// ExplicitDeny defines a rule that takes precedence over capability grants.
type ExplicitDeny struct {
	Principal string   `yaml:"principal"`
	Provider  string   `yaml:"provider"`
	Actions   []string `yaml:"actions"`
	Resources []string `yaml:"resources"`
	Reason    string   `yaml:"reason,omitempty"`
}

// FlowRule restricts information flow from a source classification to a
// destination classification when exporting data to an external sink.
type FlowRule struct {
	SourceClassification      string `yaml:"source_classification"`
	DestinationClassification string `yaml:"destination_classification"`
	Allowed                   bool   `yaml:"allowed"`
	RequiresApproval          bool   `yaml:"requires_approval,omitempty"`
}

// ---- Immutable Policy Snapshot --------------------------------------------

// Snapshot is an immutable compiled representation of a PolicyFile.
type Snapshot struct {
	Version      int
	DefaultDeny  bool
	Caps         []Capability
	Denies       []ExplicitDeny
	FlowRules    []FlowRule
	LoadedAt     time.Time
}

// ---- Rate Limiter (token bucket) -----------------------------------------

type rateLimiter struct {
	mu       sync.Mutex
	tokens   float64
	maxRate  float64 // tokens per minute
	lastTick time.Time
}

func newRateLimiter(rpm int) *rateLimiter {
	return &rateLimiter{
		tokens:   float64(rpm),
		maxRate:  float64(rpm),
		lastTick: time.Now(),
	}
}

func (r *rateLimiter) Allow() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	elapsed := now.Sub(r.lastTick).Minutes()
	r.lastTick = now
	r.tokens = min(r.maxRate, r.tokens+elapsed*r.maxRate)
	if r.tokens >= 1.0 {
		r.tokens--
		return true
	}
	return false
}

func min(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

// ---- Engine ---------------------------------------------------------------

// Engine is the thread-safe, default-deny authorization engine.
type Engine struct {
	snapshot unsafe.Pointer // *Snapshot — atomically swapped
	limiters sync.Map       // capability ID -> *rateLimiter
}

// NewEngine creates an Engine from the given PolicyFile.
func NewEngine(pf *PolicyFile) (*Engine, error) {
	snap, err := compile(pf)
	if err != nil {
		return nil, err
	}
	e := &Engine{}
	atomic.StorePointer(&e.snapshot, unsafe.Pointer(snap))
	return e, nil
}

// ActiveSnapshot returns the currently loaded policy snapshot.
func (e *Engine) ActiveSnapshot() *Snapshot {
	return (*Snapshot)(atomic.LoadPointer(&e.snapshot))
}

// Reload atomically replaces the active policy with a newly compiled snapshot.
func (e *Engine) Reload(pf *PolicyFile) error {
	snap, err := compile(pf)
	if err != nil {
		return err
	}
	atomic.StorePointer(&e.snapshot, unsafe.Pointer(snap))
	return nil
}

// Request carries the inputs for an authorization decision.
type Request struct {
	Principal      string
	ContextID      string
	Tool           string
	Provider       string
	Action         string
	Resource       string
	Classification string // classification of the outbound data, if applicable
}

// Decision is the result of a single authorization evaluation.
type Decision struct {
	Allowed         bool
	Code            DecisionCode
	RedactedReason  string
	PolicyVersion   int
	RequiresApproval bool
	CapabilityID    string
}

// Evaluate makes a deterministic default-deny authorization decision.
func (e *Engine) Evaluate(req *Request) Decision {
	snap := e.ActiveSnapshot()
	base := Decision{
		Allowed:       false,
		Code:          DecisionDefaultDeny,
		RedactedReason: "No matching capability grant found (default deny).",
		PolicyVersion: snap.Version,
	}

	// 1. Explicit deny check — takes precedence over any capability grant.
	for _, deny := range snap.Denies {
		if matchesPrincipal(deny.Principal, req.Principal) &&
			matchesProvider(deny.Provider, req.Provider) &&
			matchesAction(deny.Actions, req.Action) &&
			matchesResource(deny.Resources, req.Resource) {
			return Decision{
				Allowed:        false,
				Code:           DecisionActionNotAllowed,
				RedactedReason: "Operation matches an explicit deny rule.",
				PolicyVersion:  snap.Version,
			}
		}
	}

	// 2. Find a matching capability grant.
	for _, cap := range snap.Caps {
		if !matchesPrincipal(cap.Principal, req.Principal) {
			continue
		}
		if !matchesProvider(cap.Provider, req.Provider) {
			continue
		}
		if !matchesAction(cap.Actions, req.Action) {
			continue
		}
		if !matchesResource(cap.Resources, req.Resource) {
			continue
		}

		// Time validity window.
		if cap.ValidFrom != "" {
			t, err := time.Parse(time.RFC3339, cap.ValidFrom)
			if err == nil && time.Now().Before(t) {
				return Decision{Allowed: false, Code: DecisionCapabilityExpired,
					RedactedReason: "Capability not yet valid.", PolicyVersion: snap.Version}
			}
		}
		if cap.ValidUntil != "" {
			t, err := time.Parse(time.RFC3339, cap.ValidUntil)
			if err == nil && time.Now().After(t) {
				return Decision{Allowed: false, Code: DecisionCapabilityExpired,
					RedactedReason: "Capability has expired.", PolicyVersion: snap.Version}
			}
		}

		// Rate limit check.
		if cap.RequestsPerMinute > 0 {
			lv, _ := e.limiters.LoadOrStore(cap.ID, newRateLimiter(cap.RequestsPerMinute))
			if !lv.(*rateLimiter).Allow() {
				return Decision{Allowed: false, Code: DecisionRateLimitExceeded,
					RedactedReason: "Capability rate limit exceeded.", PolicyVersion: snap.Version}
			}
		}

		// Matched — check if approval is required.
		if cap.RequiresApproval {
			return Decision{
				Allowed:          false,
				Code:             DecisionApprovalRequired,
				RedactedReason:   "Operation requires independent human approval.",
				PolicyVersion:    snap.Version,
				RequiresApproval: true,
				CapabilityID:     cap.ID,
			}
		}

		return Decision{
			Allowed:       true,
			Code:          DecisionAllowed,
			RedactedReason: "Capability grant matched.",
			PolicyVersion: snap.Version,
			CapabilityID:  cap.ID,
		}
	}

	return base
}

// EvaluateFlow evaluates an information-flow rule between a source
// classification and a destination sink classification.
func (e *Engine) EvaluateFlow(srcClass, dstClass string) Decision {
	snap := e.ActiveSnapshot()
	for _, fr := range snap.FlowRules {
		if strings.EqualFold(fr.SourceClassification, srcClass) &&
			strings.EqualFold(fr.DestinationClassification, dstClass) {
			if fr.Allowed {
				if fr.RequiresApproval {
					return Decision{Allowed: false, Code: DecisionApprovalRequired,
						RedactedReason:   "Information flow requires human approval.",
						PolicyVersion:    snap.Version,
						RequiresApproval: true}
				}
				return Decision{Allowed: true, Code: DecisionAllowed,
					RedactedReason: "Flow rule permits this classification transfer.",
					PolicyVersion:  snap.Version}
			}
			return Decision{Allowed: false, Code: DecisionDataFlowDenied,
				RedactedReason: fmt.Sprintf("Information flow from %q to %q is explicitly denied.", srcClass, dstClass),
				PolicyVersion:  snap.Version}
		}
	}
	// Default: deny all flows involving confidential or above.
	return Decision{Allowed: false, Code: DecisionDataFlowDenied,
		RedactedReason: fmt.Sprintf("No flow rule permits transfer from %q to %q (default deny).", srcClass, dstClass),
		PolicyVersion:  snap.Version}
}

// ---- Matching helpers -----------------------------------------------------

func matchesPrincipal(pattern, value string) bool {
	return pattern == "*" || strings.EqualFold(pattern, value)
}
func matchesProvider(pattern, value string) bool {
	return pattern == "*" || strings.EqualFold(pattern, value)
}
func matchesAction(patterns []string, value string) bool {
	for _, p := range patterns {
		if p == "*" || strings.EqualFold(p, value) {
			return true
		}
	}
	return false
}
func matchesResource(patterns []string, value string) bool {
	value = normalizeResource(value)
	if value == "" {
		return false
	}
	for _, p := range patterns {
		if p == "*" {
			return true
		}
		normP := normalizeResource(p)
		if strings.EqualFold(normP, value) {
			return true
		}
		if matched, err := filepath.Match(normP, value); err == nil && matched {
			return true
		}
	}
	return false
}

// normalizeResource performs canonical resource normalization to prevent
// case, slash, and dot-traversal bypasses.
func normalizeResource(r string) string {
	r = filepath.ToSlash(r)
	r = strings.ToLower(r)
	// Reject traversal patterns.
	if strings.Contains(r, "..") {
		return ""
	}
	r = strings.TrimPrefix(r, "/")
	return r
}

// ---- Compilation ----------------------------------------------------------

func compile(pf *PolicyFile) (*Snapshot, error) {
	if pf.Default != "deny" {
		return nil, fmt.Errorf("policy: 'default' must be 'deny', got %q (fail-closed)", pf.Default)
	}
	if pf.Version < 1 {
		return nil, fmt.Errorf("policy: 'version' must be >= 1")
	}
	// Validate capability IDs are unique.
	seen := make(map[string]bool)
	for _, cap := range pf.Capabilities {
		if cap.ID == "" {
			return nil, fmt.Errorf("policy: capability missing 'id' field")
		}
		if seen[cap.ID] {
			return nil, fmt.Errorf("policy: duplicate capability id %q", cap.ID)
		}
		seen[cap.ID] = true
		if len(cap.Actions) == 0 {
			return nil, fmt.Errorf("policy: capability %q has no actions", cap.ID)
		}
	}
	return &Snapshot{
		Version:     pf.Version,
		DefaultDeny: true,
		Caps:        pf.Capabilities,
		Denies:      pf.ExplicitDenies,
		FlowRules:   pf.FlowRules,
		LoadedAt:    time.Now(),
	}, nil
}

// ParseFile reads and validates a policy YAML file.
func ParseFile(path string) (*PolicyFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("policy: read %q: %w", path, err)
	}
	return Parse(data)
}

// Parse validates and unmarshals policy YAML bytes.
func Parse(data []byte) (*PolicyFile, error) {
	var pf PolicyFile
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&pf); err != nil {
		return nil, fmt.Errorf("policy: parse error: %w", err)
	}
	// Minimal sanity check before compilation.
	if pf.Default != "deny" {
		return nil, fmt.Errorf("policy: 'default' must be 'deny'")
	}
	return &pf, nil
}
