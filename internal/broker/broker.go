// Package broker implements the final, independently checked execution boundary.
package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/destination"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Provider adapters are trusted code. Preflight validates the exact typed
// operation without credentials or side effects before authorization completes.
type Provider interface {
	Name() string
	ValidateRequest(action, resource string, args json.RawMessage) error
	Execute(context.Context, string, string, json.RawMessage, string) (*ProviderResult, error)
}

// OperationDescriptor is trusted adapter metadata for the actual serialized
// request. Credential-backed adapters must implement OperationDescriber.
type OperationDescriptor struct {
	Origin, Path, Scope, Method string
	ReadOnly                    bool
}
type OperationDescriber interface {
	DescribeOperation(action, resource string) (OperationDescriptor, error)
}

type ProviderResult struct {
	Success  bool              `json:"success"`
	Data     json.RawMessage   `json:"data,omitempty"`
	Mock     bool              `json:"mock"`
	Provider string            `json:"provider"`
	Action   string            `json:"action"`
	Resource string            `json:"resource"`
	Receipt  *ExecutionReceipt `json:"receipt,omitempty"`
}

type ExecutionReceipt struct {
	GrantID               string `json:"grant_id,omitempty"`
	ExecutionID           string `json:"execution_id"`
	Outcome               string `json:"outcome"`
	CredentialUsed        bool   `json:"credential_used"`
	TransmissionConfirmed bool   `json:"transmission_confirmed"`
	Origin                string `json:"origin"`
}

type ExecuteRequest struct {
	ParentOperationID    string
	Principal            string
	ContextID            string
	Tool                 string
	Provider             string
	Action               string
	Resource             string
	Args                 json.RawMessage
	CredentialAlias      string
	ObjectHandles        []string
	ChallengeID          string
	GatewayPolicyVersion int // diagnostic only; never an authorization assertion
	WorkspaceID          string
	ExecutionID          string
}

type Broker struct {
	policy     *policy.Engine
	provenance *provenance.Store
	scanner    *scanner.Scanner
	approval   *approval.Engine
	vault      *vault.Vault
	mu         sync.RWMutex
	providers  map[string]Provider
	audit      *telemetry.Store
	admission  chan struct{}
}

func New(pol *policy.Engine, prov *provenance.Store, scan *scanner.Scanner, appr *approval.Engine, v *vault.Vault) *Broker {
	return &Broker{policy: pol, provenance: prov, scanner: scan, approval: appr, vault: v, providers: make(map[string]Provider), admission: make(chan struct{}, 1)}
}

func (b *Broker) RegisterProvider(p Provider) {
	if p == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.providers[p.Name()] = p
}

// SetAuditStore configures required durable execution evidence. Nil fails closed.
func (b *Broker) SetAuditStore(audit *telemetry.Store) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.audit = audit
}

// CredentialVersion exposes nonsecret authority metadata for approval binding.
func (b *Broker) CredentialVersion(alias, provider string) (uint64, error) {
	if alias == "" {
		return 0, nil
	}
	if b.vault == nil {
		return 0, fmt.Errorf("broker: credential authority unavailable")
	}
	meta, err := b.vault.GetMetadata(alias)
	if err != nil || meta.Provider != provider || !meta.Available || meta.Version == 0 {
		return 0, fmt.Errorf("broker: credential authority unavailable")
	}
	return meta.Version, nil
}

func (b *Broker) DescribeOperation(provider, action, resource string) (OperationDescriptor, error) {
	b.mu.RLock()
	adapter := b.providers[provider]
	b.mu.RUnlock()
	described, ok := adapter.(OperationDescriber)
	if !ok {
		return OperationDescriptor{}, fmt.Errorf("broker: trusted operation descriptor unavailable")
	}
	return described.DescribeOperation(action, resource)
}

func (b *Broker) Execute(ctx context.Context, input *ExecuteRequest) (*ProviderResult, error) {
	if input == nil || b.policy == nil || b.provenance == nil || b.scanner == nil || b.approval == nil || b.vault == nil {
		return nil, fmt.Errorf("broker: invalid request or unavailable security control")
	}
	// Admit before copying/parsing large payloads. Shared execution is deliberately
	// serialized; queued calls retain cancellation and all security checks.
	select {
	case b.admission <- struct{}{}:
		defer func() { <-b.admission }()
	case <-ctx.Done():
		return nil, fmt.Errorf("broker: execution cancelled while awaiting admission")
	}
	if len(input.Args) > 1<<20 {
		return nil, fmt.Errorf("broker: payload exceeds supported limit")
	}
	// Snapshot mutable request fields before binding approval or using credentials.
	req := *input
	req.Args = append(json.RawMessage(nil), input.Args...)
	req.ObjectHandles = append([]string(nil), input.ObjectHandles...)
	if len(req.Tool) == 0 || len(req.Tool) > 256 || len(req.Resource) > 1024 || len(req.ObjectHandles) > 64 || len(req.CredentialAlias) > 128 {
		return nil, fmt.Errorf("broker: operation identity or lineage exceeds limits")
	}
	auth := identity.FromContext(ctx)
	if auth == nil || auth.Principal == nil || auth.ID == "" || auth.Principal.ID == "" || auth.IsExpired() ||
		auth.ID != req.ContextID || auth.Principal.ID != req.Principal {
		return nil, fmt.Errorf("broker: trusted authorization context mismatch")
	}
	if auth.WorkspaceID == "" {
		return nil, fmt.Errorf("broker: trusted workspace unavailable")
	}
	if req.WorkspaceID != "" && req.WorkspaceID != auth.WorkspaceID {
		return nil, fmt.Errorf("broker: workspace substitution denied")
	}
	req.WorkspaceID = auth.WorkspaceID
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("broker: execution cancelled")
	}
	b.mu.RLock()
	provider := b.providers[req.Provider]
	audit := b.audit
	b.mu.RUnlock()
	if audit == nil {
		return nil, fmt.Errorf("broker: AUDIT_UNAVAILABLE")
	}
	if provider == nil {
		return nil, fmt.Errorf("broker: unknown provider")
	}
	canon, err := approval.CanonicalArgs(req.Args)
	if err != nil {
		return nil, fmt.Errorf("broker: invalid canonical arguments")
	}
	req.Args = json.RawMessage(canon)

	if strings.HasPrefix(req.Resource, "http://") || strings.HasPrefix(req.Resource, "https://") {
		canonResource, err := CanonicalizeDestination(req.Resource)
		if err != nil {
			return nil, fmt.Errorf("broker: destination canonicalization failed: %w", err)
		}
		req.Resource = canonResource
	}

	if err := provider.ValidateRequest(req.Action, req.Resource, req.Args); err != nil {
		return nil, fmt.Errorf("broker: invalid provider operation")
	}
	var operation OperationDescriptor
	if described, ok := provider.(OperationDescriber); ok {
		operation, err = described.DescribeOperation(req.Action, req.Resource)
		if err != nil {
			return nil, fmt.Errorf("broker: invalid effective destination")
		}
	} else if req.CredentialAlias != "" {
		return nil, fmt.Errorf("broker: trusted destination descriptor required")
	}
	if strings.HasPrefix(operation.Origin, "https://") {
		target, err := destination.Parse(operation.Origin + operation.Path)
		if err != nil || target.Origin != operation.Origin || target.Path != operation.Path {
			return nil, fmt.Errorf("broker: noncanonical effective destination")
		}
	} else if operation.Origin != "" && !strings.HasPrefix(operation.Origin, "mock://") {
		return nil, fmt.Errorf("broker: unsupported destination transport")
	}
	decision := b.policy.Evaluate(&policy.Request{Principal: req.Principal, ContextID: req.ContextID,
		Tool: req.Tool, Provider: req.Provider, Action: req.Action, Resource: req.Resource})
	if !decision.Allowed && decision.Code != policy.DecisionApprovalRequired {
		return nil, fmt.Errorf("broker: authorization denied (%s)", decision.Code)
	}
	release, err := b.policy.HoldVersion(decision.PolicyVersion)
	if err != nil {
		return nil, fmt.Errorf("broker: policy changed before execution")
	}
	defer release()

	// Every supported outbound operation targets an external/public sink. A caller
	// cannot upgrade its trust using a destination classification argument.
	outbound := !operation.ReadOnly
	if outbound && auth.GetTaintClassification() > identity.ClassPublic {
		return nil, fmt.Errorf("broker: DATA_FLOW_DENIED: context exposure prohibits public output")
	}
	if outbound && len(req.ObjectHandles) == 0 {
		return nil, fmt.Errorf("broker: UNKNOWN_PROVENANCE: managed outbound content required")
	}
	hashes := make([]string, 0, len(req.ObjectHandles))
	for _, handle := range req.ObjectHandles {
		object, err := b.provenance.Resolve(handle, req.ContextID)
		if err != nil {
			return nil, fmt.Errorf("broker: managed object resolution denied")
		}
		if outbound {
			if err := b.provenance.EvaluateTransfer(handle, req.ContextID, "public"); err != nil {
				return nil, fmt.Errorf("broker: DATA_FLOW_DENIED")
			}
			flow := b.policy.EvaluateFlow(object.Classification.String(), "public")
			if !flow.Allowed {
				return nil, fmt.Errorf("broker: DATA_FLOW_DENIED: policy forbids transfer")
			}
			// Managed provider writes carry their object's exact bytes in body.
			// A public handle cannot authorize substituted arbitrary content.
			var payload struct {
				Body string `json:"body"`
			}
			if err := json.Unmarshal(req.Args, &payload); err != nil || b.provenance.ValidateContent(handle, req.ContextID, []byte(payload.Body)) != nil {
				return nil, fmt.Errorf("broker: managed content substitution denied")
			}
		}
		hashes = append(hashes, object.ContentHash)
	}
	// Inspect both serialized JSON and decoded keys/string values so unicode
	// escapes cannot hide a registered credential from the scanner.
	// Scanner.Scan itself inspects decoded JSON keys/values, including Unicode
	// escapes. Repeating a flattened-body scan added allocations without inspecting
	// any additional outbound representation.
	for _, payload := range []string{strings.Join([]string{req.Principal, req.ContextID, req.Tool, req.Provider, req.Action, req.CredentialAlias, req.Resource}, "\n"), canon} {
		if scan := b.scanner.Scan(payload); scan.Blocked {
			return nil, fmt.Errorf("broker: DLP blocked outbound request")
		}
	}
	if outbound {
		flow := b.policy.EvaluateFlow(auth.GetTaintClassification().String(), "public")
		if !flow.Allowed {
			return nil, fmt.Errorf("broker: DATA_FLOW_DENIED: unmanaged output is not authorized")
		}
	}
	credentialVersion, err := b.CredentialVersion(req.CredentialAlias, req.Provider)
	if err != nil {
		return nil, err
	}
	argsDigest := sha256.Sum256([]byte(canon))
	if req.ExecutionID == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("broker: execution identity unavailable")
		}
		req.ExecutionID = "exec_" + hex.EncodeToString(raw)
	}
	expires := time.Now().Add(30 * time.Second)
	if auth.ExpiresAt.Before(expires) {
		expires = auth.ExpiresAt
	}
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(expires) {
		expires = deadline
	}
	if req.CredentialAlias != "" {
		deadline, err := b.vault.AuthorityDeadline(req.CredentialAlias, credentialVersion)
		if err != nil {
			return nil, fmt.Errorf("broker: credential authority unavailable")
		}
		if deadline.Before(expires) {
			expires = deadline
		}
	}
	use := vault.CredentialUse{Principal: req.Principal, ContextID: req.ContextID, WorkspaceID: req.WorkspaceID, Tool: req.Tool, Provider: req.Provider, Action: req.Action,
		Origin: operation.Origin, Resource: req.Resource, Scope: operation.Scope, Version: credentialVersion, ExecutionID: req.ExecutionID, ArgsDigest: hex.EncodeToString(argsDigest[:]), PolicyVersion: decision.PolicyVersion, ExpiresAt: expires}
	use.CapabilityID = decision.CapabilityID
	if req.CredentialAlias != "" {
		if err := b.vault.AuthorizeUse(req.CredentialAlias, use); err != nil {
			return nil, fmt.Errorf("broker: credential authority denied")
		}
	}
	reservation := telemetry.Reservation{ExecutionID: req.ExecutionID, ApprovalID: req.ChallengeID, Principal: req.Principal, ContextID: req.ContextID, WorkspaceID: req.WorkspaceID,
		Tool: req.Tool, Provider: req.Provider, Action: req.Action, Resource: req.Resource, Origin: operation.Origin, Path: operation.Path, Method: operation.Method,
		CredentialAlias: req.CredentialAlias, CredentialScope: operation.Scope, ArgsDigest: use.ArgsDigest, CredentialVersion: credentialVersion, PolicyVersion: decision.PolicyVersion, ExpiresAt: expires}
	reservation.CapabilityID = decision.CapabilityID
	reservation.ParentOperationID = req.ParentOperationID
	if req.CredentialAlias != "" {
		grantID, maxUses, err := b.vault.GrantTerms(req.CredentialAlias, use)
		if err != nil {
			return nil, fmt.Errorf("broker: credential grant unavailable")
		}
		reservation.GrantID = grantID
		reservation.GrantMaxUses = maxUses
	}
	quotaExhausted := false
	reserve := func() error {
		err := audit.ReserveExecution(ctx, reservation)
		quotaExhausted = errors.Is(err, telemetry.ErrGrantExhausted)
		return err
	}
	if decision.RequiresApproval || req.ChallengeID != "" {
		if req.ChallengeID == "" {
			return nil, fmt.Errorf("broker: APPROVAL_REQUIRED")
		}
		_, err = b.approval.ConsumeBoundReserved(req.ChallengeID, approval.BindingInputs{
			Principal: req.Principal, ContextID: req.ContextID, Tool: req.Tool, Provider: req.Provider,
			Action: req.Action, Resource: req.Resource, CanonArgs: canon, ObjectIDs: req.ObjectHandles,
			ObjectHashes: hashes, PolicyVersion: decision.PolicyVersion, CapabilityID: decision.CapabilityID,
			CredentialAlias:   req.CredentialAlias,
			CredentialVersion: credentialVersion,
			WorkspaceID:       req.WorkspaceID, DestinationOrigin: operation.Origin, CredentialScope: operation.Scope,
		}, reserve)
		if err != nil {
			if quotaExhausted {
				return nil, fmt.Errorf("broker: GRANT_EXHAUSTED")
			}
			return nil, fmt.Errorf("broker: approval verification failed")
		}
	} else if err := reserve(); err != nil {
		if quotaExhausted {
			return nil, fmt.Errorf("broker: GRANT_EXHAUSTED")
		}
		return nil, fmt.Errorf("broker: execution reservation denied")
	}
	intentID := req.ExecutionID
	if err := audit.Record(ctx, &telemetry.Event{
		EventType:          telemetry.EventAuthDecision,
		Principal:          req.Principal,
		ContextID:          req.ContextID,
		Tool:               req.Tool,
		Provider:           req.Provider,
		Action:             req.Action,
		Resource:           req.Resource,
		Decision:           "ALLOWED",
		DecisionCode:       "BROKER_AUTHORIZED",
		RedactedReason:     "Independent final execution checks passed.",
		ProvenanceRef:      strings.Join(req.ObjectHandles, ","),
		ApprovalRef:        req.ChallengeID,
		PolicyVersion:      decision.PolicyVersion,
		ExecutionMode:      string(auth.ActiveMode),
		Allowed:            true,
		ProtectionBoundary: telemetry.BoundaryBroker,
	}); err != nil {
		return nil, fmt.Errorf("broker: AUDIT_UNAVAILABLE")
	}
	// Do not expose adapter error strings or raw responses in durable evidence.
	finish := func(status string) error {
		outcomeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return audit.ReconcileOutcome(outcomeCtx, intentID, status, "")
	}
	credential := ""
	failure := func(reason string, dispatched bool) (*ProviderResult, error) {
		outcome := "NOT_DISPATCHED"
		if dispatched {
			outcome = "INDETERMINATE"
		}
		return &ProviderResult{Receipt: &ExecutionReceipt{ExecutionID: intentID, GrantID: reservation.GrantID, Outcome: outcome, CredentialUsed: credential != "", Origin: operation.Origin}}, fmt.Errorf("broker: %s", reason)
	}
	if req.CredentialAlias != "" {
		credential, err = b.vault.ResolveForUse(req.CredentialAlias, use)
		if err != nil {
			_ = finish("FAILED")
			return nil, fmt.Errorf("broker: credential scope or retrieval denied")
		}
		if err := audit.Record(ctx, &telemetry.Event{EventType: telemetry.EventBrokerExecute, Principal: req.Principal, ContextID: req.ContextID, Tool: req.Tool,
			Provider: req.Provider, Action: req.Action, Resource: req.Resource, DecisionCode: "CREDENTIAL_ACQUIRED", RedactedReason: fmt.Sprintf("Credential alias %s version %d acquired for authorized operation", req.CredentialAlias, credentialVersion),
			ApprovalRef: req.ChallengeID, PolicyVersion: decision.PolicyVersion, ProtectionBoundary: telemetry.BoundaryBroker, Allowed: true}); err != nil {
			_ = finish("FAILED")
			return failure("credential use evidence unavailable", false)
		}
	}
	if err := ctx.Err(); err != nil {
		_ = finish("FAILED")
		return failure("execution cancelled", false)
	}
	if auth.IsExpired() {
		_ = finish("FAILED")
		return failure("context expired before dispatch", false)
	}
	if req.CredentialAlias != "" {
		releaseUse, err := b.vault.HoldUse(req.CredentialAlias, use)
		if err != nil {
			_ = finish("FAILED")
			return failure("credential revoked before dispatch", false)
		}
		defer releaseUse()
	}
	execCtx, cancel := context.WithDeadline(ctx, expires)
	defer cancel()
	if err := audit.Record(ctx, &telemetry.Event{EventType: telemetry.EventBrokerExecute, Principal: req.Principal, ContextID: req.ContextID, Tool: req.Tool, Provider: req.Provider, Action: req.Action, Resource: req.Resource,
		DecisionCode: "DISPATCH_STARTED", RedactedReason: "Execution reservation " + intentID + " entering trusted adapter", ApprovalRef: req.ChallengeID, PolicyVersion: decision.PolicyVersion, Allowed: true, ProtectionBoundary: telemetry.BoundaryBroker}); err != nil {
		_ = finish("FAILED")
		return failure("dispatch evidence unavailable", false)
	}
	if execCtx.Err() != nil {
		_ = finish("FAILED")
		return failure("execution authority expired before adapter entry", false)
	}
	result, err := provider.Execute(execCtx, req.Action, req.Resource, req.Args, credential)
	if err != nil || result == nil {
		_ = finish("INDETERMINATE")
		return failure("provider outcome indeterminate; do not automatically retry", true)
	}
	if !result.Success {
		_ = finish("FAILED")
		return failure("provider rejected execution", true)
	}
	result.Receipt = &ExecutionReceipt{ExecutionID: intentID, GrantID: reservation.GrantID, Outcome: "CONFIRMED", CredentialUsed: credential != "", TransmissionConfirmed: strings.HasPrefix(operation.Origin, "https://") && !result.Mock, Origin: operation.Origin}
	withhold := func(reason string) (*ProviderResult, error) {
		result.Data = nil
		return result, fmt.Errorf("broker: %s; execution confirmed, do not retry", reason)
	}
	if err := finish("COMPLETED"); err != nil {
		return withhold("outcome evidence unavailable")
	}
	if len(result.Data) > 1<<20 || !json.Valid(result.Data) {
		return withhold("invalid or oversized provider response")
	}
	decoded := decodedStrings(result.Data)
	if credential != "" && (strings.Contains(string(result.Data), credential) || strings.Contains(decoded, credential)) {
		return withhold("sensitive provider response withheld")
	}
	for _, payload := range []string{string(result.Data), decoded} {
		if scan := b.scanner.Scan(payload); scan.Blocked {
			return withhold("sensitive provider response withheld")
		}
	}
	result.Provider, result.Action, result.Resource = req.Provider, req.Action, req.Resource
	return result, nil
}

func decodedStrings(raw json.RawMessage) string {
	var value interface{}
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	var out strings.Builder
	var visit func(interface{})
	visit = func(v interface{}) {
		switch v := v.(type) {
		case string:
			out.WriteString(v)
			out.WriteByte('\n')
		case []interface{}:
			for _, child := range v {
				visit(child)
			}
		case map[string]interface{}:
			for key, child := range v {
				out.WriteString(key)
				out.WriteByte('\n')
				visit(child)
			}
		}
	}
	visit(value)
	return out.String()
}

// CanonicalizeDestination applies the shared strict HTTPS destination policy.
// Ambiguous paths, downgrades and unsupported ports are rejected, never repaired.
func CanonicalizeDestination(rawURL string) (string, error) {
	target, err := destination.Parse(rawURL)
	return target.URL, err
}
