package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/destination"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

var ErrApprovalRequired = errors.New("APPROVAL_REQUIRED: operation requires human approval")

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
	invocations atomic.Uint64
}

// InvocationCount reports actual entries into the common mediation path.
func (rm *ReferenceMonitor) InvocationCount() uint64 { return rm.invocations.Load() }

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
	return rm.execute(ctx, env, execFunc, nil, true)
}

// ExecuteDelegated mediates a trusted executor that independently authorizes
// admission (broker, worker manager or transformation engine). Its final
// boundary owns rate-budget consumption; preflight must not charge it twice.
// This selection belongs to service code, never caller-supplied metadata.
func (rm *ReferenceMonitor) ExecuteDelegated(ctx context.Context, env *SecurityEnvelope,
	execFunc func(context.Context, *SecurityEnvelope) (map[string]interface{}, error),
) (map[string]interface{}, error) {
	return rm.execute(ctx, env, execFunc, nil, false)
}

// ExecuteBrokered prepares a typed provider operation only after authorization,
// IFC and DLP checks. Preparation cannot dispatch through this interface. The
// monitor owns challenge creation; the broker independently consumes its exact
// binding before credential acquisition and dispatch.
func (rm *ReferenceMonitor) ExecuteBrokered(ctx context.Context, env *SecurityEnvelope,
	prepare func(context.Context, *SecurityEnvelope) (*broker.ExecuteRequest, error),
) (map[string]interface{}, error) {
	if prepare == nil || rm.broker == nil {
		return nil, fmt.Errorf("pipeline: broker execution unavailable")
	}
	return rm.execute(ctx, env, nil, prepare, false)
}

func (rm *ReferenceMonitor) execute(ctx context.Context, input *SecurityEnvelope,
	execFunc func(context.Context, *SecurityEnvelope) (map[string]interface{}, error),
	prepare func(context.Context, *SecurityEnvelope) (*broker.ExecuteRequest, error),
	finalAdmission bool,
) (map[string]interface{}, error) {
	rm.invocations.Add(1)
	if input == nil || rm.policyEng == nil || rm.provStore == nil || rm.dlpScanner == nil || rm.approvalEng == nil || rm.audit == nil || (execFunc == nil && prepare == nil) {
		return nil, fmt.Errorf("pipeline: required security dependency unavailable")
	}
	env := input.snapshot()
	// Only lifecycle results are published back; execution uses the private copy.
	defer func() {
		input.mu.Lock()
		defer input.mu.Unlock()
		input.State, input.StateReason = env.State, env.StateReason
	}()
	if env.State != StateReceived || env.OperationID == "" || env.ExecutionDeadline.IsZero() {
		return nil, fmt.Errorf("pipeline: invalid operation lifecycle")
	}
	ctx, cancel := context.WithDeadline(ctx, env.ExecutionDeadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, ErrExecutionTimeout
	}
	start := time.Now()
	// Scan caller-controlled metadata as structured values. Trusted random
	// operation/context/object identifiers are not credential-bearing payloads.
	metadata, _ := json.Marshal(map[string]string{"tool": env.ToolIdentity, "provider": env.Provider, "action": env.Action, "resource": env.Resource, "destination": env.VerifiedDestination, "credential_alias": env.CredentialAlias})
	if rm.dlpScanner.Scan(string(metadata)).Blocked {
		_ = env.Transition(StateDenied, "DLP blocked operation metadata")
		rm.recordDenial(ctx, env, "DLP_VIOLATION", "DLP blocked operation metadata", start)
		return nil, fmt.Errorf("pipeline: sensitive operation metadata withheld")
	}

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
	if err != nil || dec == nil || (!dec.Allowed && dec.Code != policy.DecisionApprovalRequired) {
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
	env.SetPolicyDetails(dec.PolicyVersion, dec.CapabilityID, effClass)
	if err != nil {
		_ = env.Transition(StateDenied, "Provenance IFC transfer prohibited: "+err.Error())
		rm.recordDenial(ctx, env, string(policy.DecisionDataFlowDenied), err.Error(), start)
		return nil, fmt.Errorf("provenance IFC: %w", err)
	}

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

	// A trusted preparer returns data, never an execution callback. Copy its
	// mutable fields before approval binding and broker dispatch.
	var prepared *broker.ExecuteRequest
	if prepare != nil {
		req, err := prepare(ctx, env.snapshot())
		if err != nil || req == nil {
			_ = env.Transition(StateDenied, "Provider operation preparation rejected")
			rm.recordDenial(ctx, env, "PREPARATION_DENIED", "Provider operation preparation rejected", start)
			return nil, fmt.Errorf("pipeline: provider operation preparation rejected")
		}
		copy := *req
		copy.Args = append(json.RawMessage(nil), req.Args...)
		copy.ObjectHandles = append([]string(nil), req.ObjectHandles...)
		prepared = &copy
		if prepared.Principal != env.TrustedPrincipal || prepared.ContextID != env.AuthorizationContextID || prepared.Tool != env.ToolIdentity || prepared.Provider != env.Provider || prepared.Action != env.Action || prepared.Resource != env.Resource || prepared.ChallengeID != env.ApprovalReference {
			return nil, ErrDigestMismatch
		}
		canon, err := approval.CanonicalArgs(prepared.Args)
		if err != nil || rm.dlpScanner.Scan(canon).Blocked {
			return nil, fmt.Errorf("pipeline: prepared provider payload denied")
		}
		prepared.Args = json.RawMessage(canon)
		env.CredentialAlias = prepared.CredentialAlias
	}
	binding, err := rm.approvalBinding(env, prepared)
	if err != nil {
		return nil, err
	}

	// 7. Human Approval Verification (if required by policy or approval reference present)
	if dec.RequiresApproval || env.ApprovalReference != "" {
		if env.ApprovalReference == "" {
			_ = env.Transition(StateApprovalRequired, "Operation requires human approval challenge")
			rm.recordDenial(ctx, env, "APPROVAL_REQUIRED", "Human approval required", start)
			if prepared != nil {
				challenge, err := rm.approvalEng.CreateBound(binding)
				if err != nil {
					return nil, fmt.Errorf("pipeline: approval creation failed")
				}
				return map[string]interface{}{"status": "approval_required", "challenge_id": challenge.ID, "expires_at": challenge.ExpiresAt,
					"message": "Human approval required through the authenticated management interface."}, nil
			}
			return nil, ErrApprovalRequired
		}
		if err := env.Transition(StateApprovalRequired, "Operation requires human approval challenge"); err != nil {
			return nil, err
		}
		if err := rm.verifyApproval(env, binding, prepared == nil); err != nil {
			_ = env.Transition(StateDenied, "Approval verification failed: "+err.Error())
			rm.recordDenial(ctx, env, "APPROVAL_REQUIRED", err.Error(), start)
			return nil, fmt.Errorf("approval verification: %w", err)
		}
		if err := env.Transition(StateApproved, "Bound human approval verified; final executor consumes before dispatch"); err != nil {
			return nil, err
		}
	} else {
		if err := env.Transition(StateAuthorized, "Capability authorization granted"); err != nil {
			return nil, err
		}
	}

	// 8. Atomic Execution Authorization & Durable Intent Recording
	// Provider and worker executors additionally hold the active policy through
	// dispatch. Recheck here without nesting their policy locks.
	finalRequest := &policy.Request{Principal: authCtx.Principal.ID, ContextID: authCtx.ID, Tool: env.ToolIdentity, Provider: env.Provider, Action: env.Action, Resource: env.Resource}
	current := rm.policyEng.Preview(finalRequest)
	if finalAdmission {
		current = rm.policyEng.Evaluate(finalRequest)
	}
	if current.PolicyVersion != dec.PolicyVersion || current.CapabilityID != dec.CapabilityID || (!current.Allowed && current.Code != policy.DecisionApprovalRequired) || ctx.Err() != nil || authCtx.IsExpired() {
		_ = env.Transition(StateDenied, "Authorization changed before dispatch")
		return nil, fmt.Errorf("pipeline: authorization changed before dispatch")
	}
	if finalAdmission {
		release, err := rm.policyEng.HoldVersion(current.PolicyVersion)
		if err != nil {
			return nil, fmt.Errorf("pipeline: policy changed before final admission")
		}
		defer release()
	}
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
	var receipt *broker.ExecutionReceipt
	if prepared != nil {
		prepared.ParentOperationID = env.OperationID
		var providerResult *broker.ProviderResult
		providerResult, execErr = rm.broker.Execute(ctx, prepared)
		if providerResult != nil {
			receipt = providerResult.Receipt
		}
		if execErr == nil && providerResult != nil {
			result = map[string]interface{}{"status": "published", "mock": providerResult.Mock, "result": providerResult.Data, "decision": "ALLOWED"}
			if prepared.Provider == "github" && prepared.Action != "issue.create" {
				obj, err := rm.provStore.Register(authCtx.ID, identity.ClassRestricted, "github:"+prepared.Resource, nil, providerResult.Data, time.Hour, env.PolicyVersion)
				if err != nil {
					execErr = fmt.Errorf("pipeline: provider response provenance unavailable")
				} else {
					result = map[string]interface{}{"status": "completed", "handle": obj.ID, "classification": obj.Classification.String(), "mock": providerResult.Mock}
					var options struct {
						ExposeRaw bool `json:"expose_raw"`
					}
					_ = json.Unmarshal(env.CanonicalArgs, &options)
					if options.ExposeRaw {
						authCtx.ElevateTaint(obj.Classification)
						result["data"] = providerResult.Data
					}
				}
			}
		}
	} else {
		result, execErr = execFunc(ctx, env.snapshot())
	}

	// 11. Response Security Processing (DLP on outputs)
	if execErr == nil && result != nil {
		if rawResult, err := json.Marshal(result); err == nil {
			scanOut := rm.dlpScanner.Scan(string(rawResult))
			if scanOut.Blocked {
				execErr = fmt.Errorf("DLP blocked outbound result: %s", scanOut.Reason)
				result = map[string]interface{}{"error": "redacted due to security policy violation"}
			}
		} else {
			execErr = fmt.Errorf("pipeline: response serialization failed")
			result = nil
		}
	}

	// 12. Audit Reconciliation and Metrics
	durationMs := time.Since(start).Milliseconds()
	if execErr != nil {
		if rm.dlpScanner.Scan(execErr.Error()).Blocked {
			execErr = fmt.Errorf("pipeline: sensitive executor error withheld")
		}
		_ = env.Transition(StateIndeterminate, execErr.Error())
		if rm.graph != nil {
			transmitted, used := false, false
			if receipt != nil {
				transmitted, used = receipt.TransmissionConfirmed, receipt.CredentialUsed
			}
			_ = rm.graph.RecordOperationWithReceipt(env, "EXECUTION_FAILED", "Execution did not return a safe result; inspect broker receipts for confirmed execution or unknown outcome", transmitted, used, receipt)
		}
		if rm.audit != nil {
			outcomeCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
			defer done()
			_ = rm.audit.ReconcileOutcome(outcomeCtx, env.OperationID, "INDETERMINATE", "execution did not return a safe result")
		}
		return nil, execErr
	}

	if rm.audit != nil {
		outcomeCtx, done := context.WithTimeout(context.Background(), 5*time.Second)
		defer done()
		if err := rm.audit.ReconcileOutcome(outcomeCtx, env.OperationID, "COMPLETED", ""); err != nil {
			_ = env.Transition(StateIndeterminate, "Final audit evidence unavailable")
			return nil, fmt.Errorf("pipeline: outcome evidence unavailable; do not automatically retry")
		}
	}
	_ = env.Transition(StateSucceeded, fmt.Sprintf("Operation succeeded in %dms", durationMs))
	if rm.graph != nil {
		// Pipeline completion alone proves neither credential use nor network
		// transmission (local reads and synthetic providers also complete here).
		transmitted, used := false, false
		if receipt != nil {
			transmitted, used = receipt.TransmissionConfirmed, receipt.CredentialUsed
		}
		if err := rm.graph.RecordOperationWithReceipt(env, "ALLOWED", "Executor returned successfully; broker receipts distinguish synthetic and confirmed network operations", transmitted, used, receipt); err != nil {
			return nil, fmt.Errorf("pipeline: graph outcome evidence unavailable; do not automatically retry")
		}
	}

	return result, nil
}

// Stage 1: Trusted Identity Resolution
func (rm *ReferenceMonitor) resolveIdentity(ctx context.Context, env *SecurityEnvelope) (*identity.AuthorizationContext, error) {
	authCtx := identity.FromContext(ctx)
	if authCtx == nil || authCtx.Principal == nil || authCtx.ID == "" || authCtx.Principal.ID == "" || authCtx.IsExpired() || authCtx.ID != env.AuthorizationContextID || authCtx.Principal.ID != env.TrustedPrincipal {
		return nil, ErrContextExpired
	}
	if authCtx.WorkspaceID == "" || authCtx.WorkspaceID != env.WorkspaceIdentity {
		return nil, fmt.Errorf("pipeline: trusted workspace mismatch")
	}
	env.ContextClassification = authCtx.GetTaintClassification()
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
		return nil, fmt.Errorf("pipeline: policy unavailable")
	}
	req := &policy.Request{
		Principal: authCtx.Principal.ID,
		ContextID: authCtx.ID,
		Tool:      env.ToolIdentity,
		Provider:  env.Provider,
		Action:    env.Action,
		Resource:  env.Resource,
	}
	dec := rm.policyEng.Preview(req)
	return &dec, nil
}

// Stage 4: Provenance and Context Evaluation
func (rm *ReferenceMonitor) evaluateProvenance(env *SecurityEnvelope, authCtx *identity.AuthorizationContext) (identity.Classification, error) {
	effClass := authCtx.GetTaintClassification()
	if env.VerifiedDestination != "" && effClass > identity.ClassPublic {
		return effClass, fmt.Errorf("information flow transfer prohibited: context exposure exceeds public destination clearance")
	}

	if rm.provStore != nil && len(env.DataObjectRefs) > 0 {
		for _, ref := range env.DataObjectRefs {
			obj, err := rm.provStore.Resolve(ref, authCtx.ID)
			if err != nil {
				return effClass, fmt.Errorf("referenced provenance object %q not accessible: %w", ref, err)
			}
			// Compute join L_eff = L_eff \sqcup L_obj
			effClass = identity.Join(effClass, obj.Classification)

			// Enforce transfer clearance if external destination is set
			if env.VerifiedDestination != "" && effClass > identity.ClassPublic {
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
func ValidateDestination(raw string) error { _, err := destination.Parse(raw); return err }

// Stage 5: Destination Security Validation
func (rm *ReferenceMonitor) validateDestination(dest string) error {
	return ValidateDestination(dest)
}

// Stage 7: Human Approval Verification
func (rm *ReferenceMonitor) approvalBinding(env *SecurityEnvelope, req *broker.ExecuteRequest) (approval.BindingInputs, error) {
	args, handles := env.CanonicalArgs, env.DataObjectRefs
	if req != nil {
		args, handles = req.Args, req.ObjectHandles
	}
	hashes := make([]string, 0, len(handles))
	for _, handle := range handles {
		obj, err := rm.provStore.Resolve(handle, env.AuthorizationContextID)
		if err != nil {
			return approval.BindingInputs{}, fmt.Errorf("pipeline: approval lineage unavailable")
		}
		hashes = append(hashes, obj.ContentHash)
	}
	version := uint64(0)
	var described broker.OperationDescriptor
	if req != nil {
		var err error
		version, err = rm.broker.CredentialVersion(req.CredentialAlias, req.Provider)
		if err != nil {
			return approval.BindingInputs{}, err
		}
		described, err = rm.broker.DescribeOperation(req.Provider, req.Action, req.Resource)
		if err != nil {
			return approval.BindingInputs{}, err
		}
	}
	return approval.BindingInputs{Principal: env.TrustedPrincipal, ContextID: env.AuthorizationContextID, Tool: env.ToolIdentity,
		Provider: env.Provider, Action: env.Action, Resource: env.Resource, CanonArgs: string(args), ObjectIDs: handles,
		ObjectHashes: hashes, PolicyVersion: env.PolicyVersion, CapabilityID: env.CredentialCapability, CredentialAlias: env.CredentialAlias, CredentialVersion: version,
		WorkspaceID: func() string {
			if req != nil {
				return env.WorkspaceIdentity
			}
			return ""
		}(), DestinationOrigin: described.Origin, CredentialScope: described.Scope}, nil
}

func (rm *ReferenceMonitor) verifyApproval(env *SecurityEnvelope, binding approval.BindingInputs, consume bool) error {
	if rm.approvalEng == nil {
		return fmt.Errorf("pipeline: approval engine unavailable")
	}
	if env.ApprovalReference == "" {
		return fmt.Errorf("approval required: no challenge reference provided")
	}
	ch, err := rm.approvalEng.Get(env.ApprovalReference)
	if err != nil {
		return fmt.Errorf("approval challenge lookup: %w", err)
	}
	if ch.Status != approval.StatusApproved {
		return fmt.Errorf("challenge %s is not in approved status (status: %s)", env.ApprovalReference, ch.Status)
	}
	if time.Now().After(ch.ExpiresAt) {
		return fmt.Errorf("challenge %s has expired", env.ApprovalReference)
	}
	if consume {
		_, err = rm.approvalEng.ConsumeBound(env.ApprovalReference, binding)
		return err
	}
	return rm.approvalEng.VerifyBound(env.ApprovalReference, binding)
}

// Record denial in audit store and causal graph
func (rm *ReferenceMonitor) recordDenial(ctx context.Context, env *SecurityEnvelope, code, reason string, start time.Time) {
	env = env.snapshot()
	safe := func(value string) string {
		if len(value) > 4096 || rm.dlpScanner == nil || rm.dlpScanner.Scan(value).Blocked {
			return "[REDACTED]"
		}
		return value
	}
	env.OperationID, env.TrustedPrincipal, env.ToolIdentity = safe(env.OperationID), safe(env.TrustedPrincipal), safe(env.ToolIdentity)
	env.LogicalAgentIdentity, env.AuthorizationContextID = safe(env.LogicalAgentIdentity), safe(env.AuthorizationContextID)
	env.Resource, env.Action, env.Provider = safe(env.Resource), safe(env.Action), safe(env.Provider)
	env.VerifiedDestination = safe(env.VerifiedDestination)
	for i := range env.DataObjectRefs {
		env.DataObjectRefs[i] = safe(env.DataObjectRefs[i])
	}
	reason = safe(reason)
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
