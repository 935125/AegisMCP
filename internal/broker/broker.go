// Package broker implements the Trusted Execution Broker for AegisMCP.
//
// The Broker is the innermost authorization enforcement point. It independently
// re-verifies capability authorization, provenance IFC, DLP clearance, and
// approval state before retrieving credentials from the Vault and dispatching
// requests to Provider Adapters.
//
// SECURITY INVARIANT: The Broker MUST NOT trust any authorization assertion
// passed in by the caller. It performs ALL checks itself against live engine state.
package broker

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Provider is the interface that all trusted provider adapters must implement.
type Provider interface {
	// Name returns the provider's canonical identifier (e.g., "github", "mockapi").
	Name() string
	// Execute performs the provider action using the given credential and
	// canonical arguments. It must use a fixed origin and reject arbitrary URLs.
	Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*ProviderResult, error)
}

// ProviderResult is the structured response from a provider adapter.
type ProviderResult struct {
	Success  bool            `json:"success"`
	Data     json.RawMessage `json:"data,omitempty"`
	Mock     bool            `json:"mock"`     // true if this is a simulated result
	Provider string          `json:"provider"`
	Action   string          `json:"action"`
	Resource string          `json:"resource"`
}

// ExecuteRequest is the input to Broker.Execute.
type ExecuteRequest struct {
	// Caller-supplied context from the gateway pipeline.
	Principal     string
	ContextID     string
	Tool          string
	Provider      string
	Action        string
	Resource      string
	Args          json.RawMessage
	CredentialAlias string

	// Provenance handle references for outbound data objects.
	ObjectHandles []string

	// ChallengeID must be set when the operation requires approval.
	ChallengeID string

	// PolicyVersion the gateway used for pre-screening (for log context only).
	GatewayPolicyVersion int
}

// Broker orchestrates independent authorization re-verification and
// trusted provider execution.
type Broker struct {
	policy     *policy.Engine
	provenance *provenance.Store
	scanner    *scanner.Scanner
	approval   *approval.Engine
	vault      *vault.Vault
	providers  map[string]Provider
}

// New creates a Broker. All dependencies are required.
func New(
	pol *policy.Engine,
	prov *provenance.Store,
	scan *scanner.Scanner,
	appr *approval.Engine,
	v *vault.Vault,
) *Broker {
	return &Broker{
		policy:     pol,
		provenance: prov,
		scanner:    scan,
		approval:   appr,
		vault:      v,
		providers:  make(map[string]Provider),
	}
}

// RegisterProvider registers a trusted provider adapter.
func (b *Broker) RegisterProvider(p Provider) {
	b.providers[p.Name()] = p
}

// Execute is the primary execution boundary. It independently re-verifies ALL
// authorization checks before dispatching to the provider.
func (b *Broker) Execute(ctx context.Context, req *ExecuteRequest) (*ProviderResult, error) {
	// ── 1. Independent capability authorization re-verification ─────────────
	decReq := &policy.Request{
		Principal:  req.Principal,
		ContextID:  req.ContextID,
		Tool:       req.Tool,
		Provider:   req.Provider,
		Action:     req.Action,
		Resource:   req.Resource,
	}
	decision := b.policy.Evaluate(decReq)
	if !decision.Allowed {
		if decision.Code == policy.DecisionApprovalRequired {
			// Fall through to approval check below.
		} else {
			return nil, fmt.Errorf("broker: authorization denied (%s): %s", decision.Code, decision.RedactedReason)
		}
	}

	// ── 2. Approval verification (required if capability demands it) ─────────
	if decision.RequiresApproval || req.ChallengeID != "" {
		if req.ChallengeID == "" {
			return nil, fmt.Errorf("broker: operation %q requires human approval; submit challenge ID", req.Action)
		}
		challenge, err := b.approval.Consume(req.ChallengeID)
		if err != nil {
			return nil, fmt.Errorf("broker: approval verification failed: %w", err)
		}
		// Validate that the approval binds to this exact request.
		if err := validateApprovalBinding(challenge, req, decision.PolicyVersion); err != nil {
			return nil, fmt.Errorf("broker: approval binding mismatch: %w", err)
		}
	}

	// ── 3. Provenance IFC re-verification ───────────────────────────────────
	for _, handle := range req.ObjectHandles {
		if err := b.provenance.EvaluateTransfer(handle, req.ContextID, "public"); err != nil {
			// Re-evaluate with actual destination classification if set.
			return nil, fmt.Errorf("broker: provenance IFC denied for handle %q: %w", handle, err)
		}
	}

	// ── 4. DLP scanning of outbound arguments ───────────────────────────────
	if len(req.Args) > 0 {
		scanResult := b.scanner.Scan(string(req.Args))
		if scanResult.Blocked {
			return nil, fmt.Errorf("broker: DLP blocked (%s): %s [evidence: %s]",
				scanResult.DetectionType, scanResult.Reason, scanResult.RedactedEvidence)
		}
	}

	// ── 5. Credential retrieval (after all authorization checks) ────────────
	var credential string
	if req.CredentialAlias != "" {
		secret, err := b.vault.ResolveSecret(req.CredentialAlias)
		if err != nil {
			return nil, fmt.Errorf("broker: credential retrieval failed: %w", err)
		}
		credential = secret
	}

	// ── 6. Provider dispatch ─────────────────────────────────────────────────
	provider, ok := b.providers[req.Provider]
	if !ok {
		return nil, fmt.Errorf("broker: unknown provider %q", req.Provider)
	}

	execCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	result, err := provider.Execute(execCtx, req.Action, req.Resource, req.Args, credential)
	if err != nil {
		return nil, fmt.Errorf("broker: provider execution failed: %w", err)
	}
	return result, nil
}

// validateApprovalBinding checks that the consumed approval matches the execution request.
func validateApprovalBinding(c *approval.Challenge, req *ExecuteRequest, policyVersion int) error {
	if c.Principal != req.Principal {
		return fmt.Errorf("principal mismatch: approval=%q request=%q", c.Principal, req.Principal)
	}
	if c.ContextID != req.ContextID {
		return fmt.Errorf("context ID mismatch")
	}
	if c.Provider != req.Provider {
		return fmt.Errorf("provider mismatch: approval=%q request=%q", c.Provider, req.Provider)
	}
	if c.Action != req.Action {
		return fmt.Errorf("action mismatch: approval=%q request=%q", c.Action, req.Action)
	}
	if c.Resource != req.Resource {
		return fmt.Errorf("resource mismatch: approval=%q request=%q", c.Resource, req.Resource)
	}
	if c.PolicyVersion != policyVersion {
		return fmt.Errorf("policy version mismatch: approval=%d current=%d (policy changed since approval)", c.PolicyVersion, policyVersion)
	}
	return nil
}
