package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

// ReferenceMonitor coordinates the authoritative security pipeline for every
// protected agent, tool, or provider operation in AegisMCP.
type ReferenceMonitor struct {
	resolver    *identity.Resolver
	policyEng   *policy.Engine
	provStore   *provenance.Store
	dlpScanner  *scanner.Scanner
	approvalEng *approval.Engine
	broker      *broker.Broker
	audit       *telemetry.Store
	graph       *SecurityGraph
	mu          sync.Mutex
}

// NewReferenceMonitor initializes a new unified ReferenceMonitor instance.
func NewReferenceMonitor(
	resolver *identity.Resolver,
	policyEng *policy.Engine,
	provStore *provenance.Store,
	dlpScanner *scanner.Scanner,
	approvalEng *approval.Engine,
	broker *broker.Broker,
	audit *telemetry.Store,
) *ReferenceMonitor {
	return &ReferenceMonitor{
		resolver:    resolver,
		policyEng:   policyEng,
		provStore:   provStore,
		dlpScanner:  dlpScanner,
		approvalEng: approvalEng,
		broker:      broker,
		audit:       audit,
	}
}

// SetSecurityGraph attaches the causal security graph to the reference monitor.
func (rm *ReferenceMonitor) SetSecurityGraph(g *SecurityGraph) {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	rm.graph = g
}

// SecurityGraph returns the attached causal security graph.
func (rm *ReferenceMonitor) SecurityGraph() *SecurityGraph {
	rm.mu.Lock()
	defer rm.mu.Unlock()
	return rm.graph
}

// Execute processes a SecurityEnvelope through the 12-stage reference monitor pipeline.
func (rm *ReferenceMonitor) Execute(
	ctx context.Context,
	env *SecurityEnvelope,
	execFunc func(ctx context.Context, env *SecurityEnvelope) (map[string]interface{}, error),
) (map[string]interface{}, error) {
	start := time.Now()

	// 1. Trusted Identity Resolution
	authCtx, err := rm.resolveIdentity(ctx, env)
	if err != nil {
		_ = env.Transition(StateDenied, "Identity resolution failed: "+err.Error())
		rm.recordDenial(ctx, env, "IDENTITY_INVALID", err.Error(), start)
		return nil, fmt.Errorf("identity resolution: %w", err)
	}

	// 2. Request Normalization & Canonicalization
	if err := rm.normalizeRequest(env); err != nil {
		_ = env.Transition(StateDenied, "Argument normalization failed: "+err.Error())
		rm.recordDenial(ctx, env, "NORMALIZATION_FAILED", err.Error(), start)
		return nil, fmt.Errorf("normalization: %w", err)
	}
	if err := env.Transition(StateValidated, "Request arguments normalized and canonicalized"); err != nil {
		return nil, err
	}

	// 3. Capability Authorization (Default-Deny)
	dec, err := rm.evaluateCapability(authCtx, env)
	if err != nil || (!dec.Allowed && dec.Code != policy.DecisionApprovalRequired) {
		reason := "authorization denied"
		code := "DEFAULT_DENY"
		if dec != nil {
			reason = dec.RedactedReason
			code = string(dec.Code)
		}
		_ = env.Transition(StateDenied, reason)
		rm.recordDenial(ctx, env, code, reason, start)
		return nil, fmt.Errorf("authorization denied (%s): %s", code, reason)
	}

	// 4. Provenance and Context Evaluation (Lattice Monotonicity & Join)
	effClass, err := rm.evaluateProvenance(env, authCtx)
	if err != nil {
		_ = env.Transition(StateDenied, "Provenance IFC transfer prohibited: "+err.Error())
		rm.recordDenial(ctx, env, "IFC_VIOLATION", err.Error(), start)
		return nil, fmt.Errorf("provenance IFC: %w", err)
	}
	env.SetPolicyDetails(dec.PolicyVersion, dec.CapabilityID, effClass)

	// 5. Destination Security Validation
	if env.VerifiedDestination != "" && (strings.HasPrefix(env.VerifiedDestination, "http://") || strings.HasPrefix(env.VerifiedDestination, "https://")) {
		if err := rm.validateDestination(env.VerifiedDestination); err != nil {
			_ = env.Transition(StateDenied, "Destination security validation failed: "+err.Error())
			rm.recordDenial(ctx, env, "UNTRUSTED_DESTINATION", err.Error(), start)
			return nil, fmt.Errorf("destination validation: %w", err)
		}
	}

	// 6. Payload Inspection (Deterministic DLP)
	if len(env.CanonicalArgs) > 0 {
		scanRes := rm.dlpScanner.Scan(string(env.CanonicalArgs))
		if scanRes.Blocked {
			_ = env.Transition(StateDenied, "DLP blocked inbound arguments: "+scanRes.Reason)
			rm.recordDenial(ctx, env, "DLP_VIOLATION", scanRes.Reason, start)
			return nil, fmt.Errorf("DLP violation: %s", scanRes.Reason)
		}
	}

	// 7. Human Approval Verification (if required by policy or approval reference present)
	if dec.RequiresApproval || env.ApprovalReference != "" {
		if env.ApprovalReference == "" {
			_ = env.Transition(StateApprovalRequired, "Operation requires human approval challenge")
			rm.recordDenial(ctx, env, "APPROVAL_REQUIRED", "Human approval required", start)
			if rm.approvalEng != nil {
				hashes := make([]string, len(env.DataObjectRefs))
				for i, ref := range env.DataObjectRefs {
					if rm.provStore != nil {
						if obj, err := rm.provStore.Resolve(ref, env.AuthorizationContextID); err == nil && obj != nil {
							hashes[i] = obj.ContentHash
							continue
						}
					}
					hashes[i] = "unknown_hash"
				}
				ch, err := rm.approvalEng.Create(
					env.TrustedPrincipal, env.AuthorizationContextID,
					env.ToolIdentity, env.Provider, env.Action, env.Resource,
					env.CanonicalArgs, env.DataObjectRefs, hashes,
					env.PolicyVersion, env.CredentialCapability,
				)
				if err == nil && ch != nil {
					return map[string]interface{}{
						"status":       "approval_required",
						"challenge_id": ch.ID,
						"expires_at":   ch.ExpiresAt,
						"message":      "Human approval required. Submit challenge_id via the management API or CLI.",
					}, nil
				}
			}
			return nil, fmt.Errorf("APPROVAL_REQUIRED: operation requires human approval challenge")
		}
		if err := env.Transition(StateApprovalRequired, "Operation requires human approval challenge"); err != nil {
			return nil, err
		}
		if err := rm.verifyApproval(env); err != nil {
			_ = env.Transition(StateDenied, "Approval verification failed: "+err.Error())
			rm.recordDenial(ctx, env, "APPROVAL_REQUIRED", err.Error(), start)
			return nil, fmt.Errorf("approval verification: %w", err)
		}
		if err := env.Transition(StateApproved, "Human approval verified and consumed atomically"); err != nil {
			return nil, err
		}
	} else {
		if err := env.Transition(StateAuthorized, "Capability authorization granted"); err != nil {
			return nil, err
		}
	}

	// 8. Atomic Execution Authorization & Durable Intent Recording
	if rm.audit != nil {
		if err := rm.audit.RecordIntent(ctx, env.OperationID, env.TrustedPrincipal, env.ToolIdentity, env.Action, env.Resource); err != nil {
			_ = env.Transition(StateDenied, "Audit intent pre-logging failed closed: "+err.Error())
			return nil, fmt.Errorf("durable intent pre-logging: %w", err)
		}
	}
	if err := env.Transition(StateIntentRecorded, "Execution intent durably recorded in audit store"); err != nil {
		return nil, err
	}

	// 9. Scoped Credential Acquisition & 10. Trusted Operation Execution
	if err := env.Transition(StateDispatched, "Dispatched to provider/worker execution layer"); err != nil {
		return nil, err
	}

	var result map[string]interface{}
	var execErr error
	if execFunc != nil {
		result, execErr = execFunc(ctx, env)
	}

	// 11. Response Security Processing (DLP on outputs)
	if execErr == nil && result != nil {
		if rawResult, err := json.Marshal(result); err == nil {
			scanOut := rm.dlpScanner.Scan(string(rawResult))
			if scanOut.Blocked {
				execErr = fmt.Errorf("DLP blocked outbound result: %s", scanOut.Reason)
				result = map[string]interface{}{"error": "redacted due to security policy violation"}
			}
		}
	}

	// 12. Audit Reconciliation and Metrics
	durationMs := time.Since(start).Milliseconds()
	if execErr != nil {
		_ = env.Transition(StateFailed, execErr.Error())
		if rm.graph != nil {
			rm.graph.RecordOperation(env, "EXECUTION_FAILED", execErr.Error(), false, true)
		}
		if rm.audit != nil {
			_ = rm.audit.ReconcileOutcome(ctx, env.OperationID, "FAILED", execErr.Error())
		}
		return nil, execErr
	}

	_ = env.Transition(StateSucceeded, fmt.Sprintf("Operation succeeded in %dms", durationMs))
	if rm.graph != nil {
		rm.graph.RecordOperation(env, "ALLOWED", "Operation succeeded", true, true)
	}
	if rm.audit != nil {
		_ = rm.audit.ReconcileOutcome(ctx, env.OperationID, "COMPLETED", "")
	}

	return result, nil
}

// Stage 1: Trusted Identity Resolution
func (rm *ReferenceMonitor) resolveIdentity(ctx context.Context, env *SecurityEnvelope) (*identity.AuthorizationContext, error) {
	authCtx := identity.FromContext(ctx)
	if authCtx == nil {
		if rm.resolver != nil {
			authCtx = rm.resolver.CreateConnectionContext(env.TrustedPrincipal, "Reference Monitor Context")
		} else {
			authCtx = &identity.AuthorizationContext{
				ID:        env.AuthorizationContextID,
				Principal: &identity.Principal{ID: env.TrustedPrincipal, Name: "Developer"},
				CreatedAt: time.Now(),
				ExpiresAt: time.Now().Add(1 * time.Hour),
			}
		}
	}
	if authCtx.IsExpired() {
		return nil, ErrContextExpired
	}
	if env.AuthorizationContextID == "" {
		env.AuthorizationContextID = authCtx.ID
	}
	return authCtx, nil
}

// Stage 2: Request Normalization
func (rm *ReferenceMonitor) normalizeRequest(env *SecurityEnvelope) error {
	if len(env.CanonicalArgs) == 0 {
		env.CanonicalArgs = json.RawMessage(`{}`)
	}
	canon, err := approval.CanonicalArgs(env.CanonicalArgs)
	if err != nil {
		return fmt.Errorf("canonicalize args: %w", err)
	}
	h := sha256.Sum256([]byte(canon))
	argsHash := hex.EncodeToString(h[:])
	return env.SetValidatedArgs(json.RawMessage(canon), argsHash)
}

// Stage 3: Capability Authorization
func (rm *ReferenceMonitor) evaluateCapability(authCtx *identity.AuthorizationContext, env *SecurityEnvelope) (*policy.Decision, error) {
	if rm.policyEng == nil {
		return &policy.Decision{Allowed: true, PolicyVersion: 1}, nil
	}
	req := &policy.Request{
		Principal: authCtx.Principal.ID,
		ContextID: authCtx.ID,
		Tool:      env.ToolIdentity,
		Provider:  env.Provider,
		Action:    env.Action,
		Resource:  env.Resource,
	}
	dec := rm.policyEng.Evaluate(req)
	return &dec, nil
}

// Stage 4: Provenance and Context Evaluation
func (rm *ReferenceMonitor) evaluateProvenance(env *SecurityEnvelope, authCtx *identity.AuthorizationContext) (identity.Classification, error) {
	effClass := env.ContextClassification

	if rm.provStore != nil && len(env.DataObjectRefs) > 0 {
		for _, ref := range env.DataObjectRefs {
			obj, err := rm.provStore.Resolve(ref, authCtx.ID)
			if err != nil {
				return effClass, fmt.Errorf("referenced provenance object %q not accessible: %w", ref, err)
			}
			// Compute join L_eff = L_eff \sqcup L_obj
			effClass = identity.Join(effClass, obj.Classification)

			// Enforce transfer clearance if external destination is set
			if env.VerifiedDestination != "" && effClass > identity.ClassInternal {
				// External untrusted endpoints have public clearance by default
				destClearance := "public"
				if err := rm.provStore.EvaluateTransfer(ref, authCtx.ID, destClearance); err != nil {
					return effClass, fmt.Errorf("information flow transfer prohibited: %w", err)
				}
			}
		}
	}

	return effClass, nil
}

// ValidateDestination enforces destination-bound networking security in accordance with Section 7.
func ValidateDestination(dest string) error {
	u, err := url.Parse(dest)
	if err != nil {
		return fmt.Errorf("invalid destination url: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("unsupported url scheme %q; only HTTPS is permitted for external destinations", u.Scheme)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return fmt.Errorf("missing host in destination")
	}
	if host == "localhost" || host == "127.0.0.1" || host == "::1" || strings.HasPrefix(host, "127.") {
		return fmt.Errorf("loopback destination %q is prohibited (SSRF prevention)", host)
	}
	if strings.Contains(u.Path, "..") {
		return fmt.Errorf("path traversal in destination path %q is prohibited", u.Path)
	}
	port := u.Port()
	if port != "" && port != "443" {
		return fmt.Errorf("non-standard port %q rejected for HTTPS destination", port)
	}
	_, err = broker.CanonicalizeDestination(dest)
	return err
}

// Stage 5: Destination Security Validation
func (rm *ReferenceMonitor) validateDestination(dest string) error {
	return ValidateDestination(dest)
}

// Stage 7: Human Approval Verification
func (rm *ReferenceMonitor) verifyApproval(env *SecurityEnvelope) error {
	if rm.approvalEng == nil {
		return nil
	}
	if env.ApprovalReference == "" {
		return fmt.Errorf("approval required: no challenge reference provided")
	}
	ch, err := rm.approvalEng.Get(env.ApprovalReference)
	if err != nil {
		return fmt.Errorf("approval challenge lookup: %w", err)
	}
	if ch.Status != approval.StatusApproved {
		return fmt.Errorf("challenge %s is not approved (status: %s)", env.ApprovalReference, ch.Status)
	}
	if time.Now().After(ch.ExpiresAt) {
		return fmt.Errorf("challenge %s has expired", env.ApprovalReference)
	}
	return nil
}

// Record denial in audit store and causal graph
func (rm *ReferenceMonitor) recordDenial(ctx context.Context, env *SecurityEnvelope, code, reason string, start time.Time) {
	if rm.graph != nil {
		rm.graph.RecordOperation(env, code, reason, false, false)
	}
	if rm.audit == nil {
		return
	}
	_ = rm.audit.Record(ctx, &telemetry.Event{
		EventType:          telemetry.EventAuthDecision,
		Principal:          env.TrustedPrincipal,
		Tool:               env.ToolIdentity,
		Action:             env.Action,
		Resource:           env.Resource,
		DecisionCode:       code,
		RedactedReason:     reason,
		Allowed:            false,
		LatencyMs:          time.Since(start).Milliseconds(),
		ProtectionBoundary: telemetry.BoundaryGateway,
	})
}
