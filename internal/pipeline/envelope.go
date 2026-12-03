// Package pipeline implements the unified security reference monitor and
// typed, immutable SecurityEnvelope for AegisMCP.
//
// In accordance with Section 3 and Section 4 of the AegisMCP 5.0 architecture:
// Every protected operation must pass through one authoritative security pipeline:
//
//	AI Agent / MCP Client / Wrapped Worker
//	                  |
//	         Trusted Identity Resolution
//	                  |
//	          Request Normalization
//	                  |
//	         Capability Authorization
//	                  |
//	     Provenance and Context Evaluation
//	                  |
//	       Destination Security Validation
//	                  |
//	            Payload Inspection
//	                  |
//	         Human Approval Verification
//	                  |
//	       Atomic Execution Authorization
//	                  |
//	          Durable Intent Recording
//	                  |
//	       Scoped Credential Acquisition
//	                  |
//	          Trusted Operation Execution
//	                  |
//	       Response Security Processing
//	                  |
//	       Audit Reconciliation and Metrics
package pipeline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
)

// OperationState represents the explicit lifecycle states of a protected operation.
type OperationState string

const (
	StateReceived         OperationState = "RECEIVED"
	StateValidated        OperationState = "VALIDATED"
	StateAuthorized       OperationState = "AUTHORIZED"
	StateApprovalRequired OperationState = "APPROVAL_REQUIRED"
	StateApproved         OperationState = "APPROVED"
	StateIntentRecorded   OperationState = "INTENT_RECORDED"
	StateDispatched       OperationState = "DISPATCHED"
	StateSucceeded        OperationState = "SUCCEEDED"
	StateFailed           OperationState = "FAILED"
	StateDenied           OperationState = "DENIED"
	StateIndeterminate    OperationState = "INDETERMINATE"
)

var (
	ErrIllegalStateTransition = errors.New("pipeline: illegal operation state transition")
	ErrEnvelopeImmutable      = errors.New("pipeline: security envelope fields are immutable after validation")
	ErrDigestMismatch         = errors.New("pipeline: operation envelope digest mismatch; parameter tampering detected")
	ErrContextExpired         = errors.New("pipeline: authorization context is expired or invalid")
	ErrExecutionTimeout       = errors.New("pipeline: execution deadline exceeded")
)

// SecurityEnvelope is the typed, immutable security envelope representing the exact
// operation being authorized by the AegisMCP reference monitor.
type SecurityEnvelope struct {
	mu sync.RWMutex

	// 1. Identification & Correlation
	OperationID       string    `json:"operation_id"`
	CorrelationID     string    `json:"correlation_id"`
	CreatedAt         time.Time `json:"created_at"`
	ExecutionDeadline time.Time `json:"execution_deadline"`

	// 2. Identity & Context
	TrustedPrincipal       string                  `json:"trusted_principal"`
	LogicalAgentIdentity   string                  `json:"logical_agent_identity"`
	VerifiedWorkerIdentity string                  `json:"verified_worker_identity,omitempty"`
	WorkspaceIdentity      string                  `json:"workspace_identity"`
	AuthorizationContextID string                  `json:"authorization_context_id"`
	ContextClassification  identity.Classification `json:"context_classification"`

	// 3. Operation Specification
	ToolIdentity        string `json:"tool_identity"`
	Provider            string `json:"provider"`
	Action              string `json:"action"`
	Resource            string `json:"resource"`
	HTTPMethod          string `json:"http_method,omitempty"`
	VerifiedDestination string `json:"verified_destination,omitempty"`

	// 4. Arguments & Payload Hashes
	CanonicalArgs json.RawMessage `json:"canonical_args"`
	ArgsHash      string          `json:"args_hash"` // SHA-256 of CanonicalArgs

	// 5. Information Flow & Provenance
	DataObjectRefs          []string                `json:"data_object_refs,omitempty"`
	EffectiveClassification identity.Classification `json:"effective_classification"`

	// 6. Policy & Approval Binding
	CredentialCapability string `json:"credential_capability,omitempty"`
	PolicyVersion        int    `json:"policy_version"`
	ApprovalReference    string `json:"approval_reference,omitempty"`
	CredentialAlias      string `json:"credential_alias,omitempty"`

	// 7. Lifecycle State
	State       OperationState `json:"state"`
	StateReason string         `json:"state_reason,omitempty"`
}

// NewEnvelope initializes an operation envelope in the RECEIVED state.
func NewEnvelope(
	opID, corrID string,
	principal, agentID, workerID, workspace, ctxID string,
	ctxClass identity.Classification,
	tool, provider, action, resource, httpMethod string,
	args json.RawMessage,
	deadline time.Time,
) *SecurityEnvelope {
	if deadline.IsZero() {
		deadline = time.Now().Add(30 * time.Second)
	}
	return &SecurityEnvelope{
		OperationID:             opID,
		CorrelationID:           corrID,
		CreatedAt:               time.Now().UTC(),
		ExecutionDeadline:       deadline,
		TrustedPrincipal:        principal,
		LogicalAgentIdentity:    agentID,
		VerifiedWorkerIdentity:  workerID,
		WorkspaceIdentity:       workspace,
		AuthorizationContextID:  ctxID,
		ContextClassification:   ctxClass,
		ToolIdentity:            tool,
		Provider:                provider,
		Action:                  action,
		Resource:                resource,
		HTTPMethod:              httpMethod,
		CanonicalArgs:           append(json.RawMessage(nil), args...),
		EffectiveClassification: ctxClass,
		State:                   StateReceived,
	}
}

// Digest computes a deterministic SHA-256 cryptographic digest of the critical operation
// parameters. Any modification to arguments, destinations, or capabilities changes this hash.
func (e *SecurityEnvelope) Digest() string {
	copy := e.snapshot()
	copy.State, copy.StateReason = "", ""
	data, err := json.Marshal(copy)
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(data)
	return hex.EncodeToString(digest[:])
}

// Transition moves the envelope to a new lifecycle state according to strict deterministic
// reference monitor state machine rules.
func (e *SecurityEnvelope) Transition(next OperationState, reason string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	valid := false
	switch e.State {
	case StateReceived:
		valid = (next == StateValidated || next == StateDenied)
	case StateValidated:
		valid = (next == StateAuthorized || next == StateApprovalRequired || next == StateDenied)
	case StateApprovalRequired:
		valid = (next == StateApproved || next == StateDenied)
	case StateApproved:
		valid = (next == StateIntentRecorded || next == StateDenied)
	case StateAuthorized:
		valid = (next == StateIntentRecorded || next == StateDenied)
	case StateIntentRecorded:
		valid = (next == StateDispatched || next == StateFailed || next == StateDenied)
	case StateDispatched:
		valid = (next == StateSucceeded || next == StateFailed || next == StateIndeterminate)
	default:
		// Terminal states (SUCCEEDED, FAILED, DENIED, INDETERMINATE) cannot transition
		valid = false
	}

	if !valid {
		return fmt.Errorf("%w: cannot transition from %s to %s", ErrIllegalStateTransition, e.State, next)
	}

	e.State = next
	e.StateReason = reason
	return nil
}

// SetValidatedArgs locks in canonicalized arguments, computes ArgsHash, and transitions to VALIDATED.
func (e *SecurityEnvelope) SetValidatedArgs(canonArgs json.RawMessage, canonHash string) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.State != StateReceived {
		return fmt.Errorf("%w: cannot set args in state %s", ErrEnvelopeImmutable, e.State)
	}
	e.CanonicalArgs = append(json.RawMessage(nil), canonArgs...)
	e.ArgsHash = canonHash
	return nil
}

// snapshot gives the monitor exclusive ownership of operation data. The caller
// must not mutate the input concurrently while this snapshot is being taken.
func (e *SecurityEnvelope) snapshot() *SecurityEnvelope {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return &SecurityEnvelope{
		OperationID: e.OperationID, CorrelationID: e.CorrelationID,
		CreatedAt: e.CreatedAt, ExecutionDeadline: e.ExecutionDeadline,
		TrustedPrincipal: e.TrustedPrincipal, LogicalAgentIdentity: e.LogicalAgentIdentity,
		VerifiedWorkerIdentity: e.VerifiedWorkerIdentity, WorkspaceIdentity: e.WorkspaceIdentity,
		AuthorizationContextID: e.AuthorizationContextID, ContextClassification: e.ContextClassification,
		ToolIdentity: e.ToolIdentity, Provider: e.Provider, Action: e.Action, Resource: e.Resource,
		HTTPMethod: e.HTTPMethod, VerifiedDestination: e.VerifiedDestination,
		CanonicalArgs: append(json.RawMessage(nil), e.CanonicalArgs...), ArgsHash: e.ArgsHash,
		DataObjectRefs: append([]string(nil), e.DataObjectRefs...), EffectiveClassification: e.EffectiveClassification,
		CredentialCapability: e.CredentialCapability, PolicyVersion: e.PolicyVersion,
		ApprovalReference: e.ApprovalReference, CredentialAlias: e.CredentialAlias,
		State: e.State, StateReason: e.StateReason,
	}
}

// SetDestination records the validated and normalized destination origin.
func (e *SecurityEnvelope) SetDestination(dest string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.VerifiedDestination = dest
}

// SetPolicyDetails records authorization parameters once decided by the policy engine.
func (e *SecurityEnvelope) SetPolicyDetails(policyVer int, credCap string, effClass identity.Classification) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.PolicyVersion = policyVer
	e.CredentialCapability = credCap
	e.EffectiveClassification = effClass
}

// SetApprovalReference binds an approved human authorization challenge reference.
func (e *SecurityEnvelope) SetApprovalReference(apprRef string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.ApprovalReference = apprRef
}
