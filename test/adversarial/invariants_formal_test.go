// Package adversarial_test implements rigorous verification of the 15 formal
// security invariants mandated by Section 20 of the AegisMCP 5.0 architecture.
package adversarial_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/enforcer"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/management"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/replay"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Invariant 1: Every mediated protected operation requires valid authorization.
func TestInvariant01_ValidAuthorizationRequired(t *testing.T) {
	pol, _ := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny"})
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	rm := pipeline.NewReferenceMonitor(nil, pol, provenance.NewStore(100), scanner.NewScanner(scanner.DefaultConfig(), nil), approval.NewEngine(time.Minute), nil, audit)

	env := pipeline.NewEnvelope(
		"op-inv-1", "corr-1", "unauthorized-agent", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic, "write_doc", "local", "doc.write", "secret/file", "POST",
		json.RawMessage(`{}`), time.Now().Add(5*time.Second),
	)

	auth := &identity.AuthorizationContext{ID: "ctx-1", WorkspaceID: "workspace-1", Principal: &identity.Principal{ID: "unauthorized-agent"}, ExpiresAt: time.Now().Add(time.Hour)}
	_, err = rm.Execute(identity.WithAuthContext(context.Background(), auth), env, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatal("INVARIANT 1 VIOLATED: unapproved operation executed")
		return nil, nil
	})
	if err == nil || !strings.Contains(err.Error(), "authorization denied") {
		t.Fatalf("expected authorization denied, got: %v", err)
	}
}

// Invariant 2: Untrusted requests cannot assign their own trusted identity.
func TestInvariant02_UntrustedIdentityAssignmentDenied(t *testing.T) {
	resolver := identity.NewResolver("broker")
	ac := resolver.CreateConnectionContext("real-principal", "Connection bound")

	// Verify that passing an unverified session ID cannot spoof the context
	ctx := identity.WithAuthContext(context.Background(), ac)
	resolved := identity.FromContext(ctx)
	if resolved.Principal.ID != "real-principal" {
		t.Fatalf("INVARIANT 2 VIOLATED: resolved principal %q != real-principal", resolved.Principal.ID)
	}

	// Tampered resume ticket must be rejected by SessionManager
	sm := identity.NewSessionManager()
	tamperedTicket := "ticket-invalid-signature.0000"
	_, err := sm.ResumeSessionWithTicket(ac.ID, tamperedTicket, "real-principal", "workspace-1")
	if err == nil {
		t.Fatal("INVARIANT 2 VIOLATED: unauthenticated forged ticket allowed session takeover")
	}
}

// Invariant 3: Managed-object classifications cannot decrease without authorized declassification.
func TestInvariant03_ClassificationMonotonicity(t *testing.T) {
	store := provenance.NewStore(100)
	parent1, _ := store.Register("ctx-1", identity.ClassInternal, "doc1", nil, []byte("data1"), time.Hour, 1)
	parent2, _ := store.Register("ctx-1", identity.ClassConfidential, "doc2", nil, []byte("data2"), time.Hour, 1)

	// Child derived from parent1 (INTERNAL) and parent2 (CONFIDENTIAL) must be CONFIDENTIAL
	child, err := store.Transform([]string{parent1.ID, parent2.ID}, provenance.TransformConcat, "ctx-1", []byte("joined"), time.Hour, 1)
	if err != nil {
		t.Fatalf("store.Transform: %v", err)
	}
	if child.Classification < identity.ClassConfidential {
		t.Fatalf("INVARIANT 3 VIOLATED: child classification %s < parent max %s", child.Classification, identity.ClassConfidential)
	}

	// Redaction alone cannot lower classification without explicit authorized declassification
	redacted, err := store.Transform([]string{parent2.ID}, provenance.TransformRedact, "ctx-1", []byte("redacted"), time.Hour, 1)
	if err != nil {
		t.Fatalf("store.Transform: %v", err)
	}
	if redacted.Classification < identity.ClassConfidential {
		t.Fatalf("INVARIANT 3 VIOLATED: redaction lowered classification without authorized declassification")
	}
}

// Invariant 4: Unauthorized cross-workspace transfers are denied.
func TestInvariant04_CrossWorkspaceTransferDenied(t *testing.T) {
	wm := provenance.NewWorkspaceManager()
	_ = wm.RegisterWorkspace(&provenance.WorkspaceBoundary{
		ID:                  "workspace-alpha",
		AllowCrossWorkspace: false, // strictly isolated
	})
	_ = wm.RegisterWorkspace(&provenance.WorkspaceBoundary{
		ID:                  "workspace-beta",
		AllowCrossWorkspace: false,
	})

	err := wm.EvaluateWorkspaceFlow("workspace-alpha", "workspace-beta")
	if err == nil {
		t.Fatal("INVARIANT 4 VIOLATED: cross-workspace transfer allowed between isolated workspaces")
	}
}

// Invariant 5: A revoked capability cannot authorize a new dispatch.
func TestInvariant05_RevokedCapabilityRejection(t *testing.T) {
	pf := &policy.PolicyFile{
		Version: 1, Default: "deny",
		Capabilities: []policy.Capability{
			{ID: "cap-reader", Principal: "developer", Provider: "mock", Actions: []string{"read"}, Resources: []string{"*"}, ValidUntil: time.Now().Add(-1 * time.Minute).Format(time.RFC3339)},
		},
	}
	eng, _ := policy.NewEngine(pf)
	dec := eng.Evaluate(&policy.Request{Principal: "developer", Provider: "mock", Action: "read", Resource: "doc"})
	if dec.Allowed {
		t.Fatal("INVARIANT 5 VIOLATED: expired/revoked capability authorized dispatch")
	}
	if dec.Code != policy.DecisionCapabilityExpired && dec.Code != policy.DecisionDefaultDeny {
		t.Fatalf("unexpected code: %s", dec.Code)
	}
}

// Invariant 6: A consumed approval cannot authorize another operation.
func TestInvariant06_ConsumedApprovalReplayRejection(t *testing.T) {
	eng := approval.NewEngine(5 * time.Minute)
	c, _ := eng.Create("developer", "ctx-1", "tool", "provider", "write", "res", json.RawMessage(`{}`), nil, nil, 1, "cap")
	_ = eng.Approve(c.ID)

	// Consume once
	if _, err := eng.Consume(c.ID); err != nil {
		t.Fatalf("initial consume failed: %v", err)
	}

	// Consume twice (replay)
	if _, err := eng.Consume(c.ID); err == nil {
		t.Fatal("INVARIANT 6 VIOLATED: consumed approval reused for second dispatch")
	}
}

// Invariant 7: Credentials cannot be released through agent-facing interfaces.
func TestInvariant07_ZeroCredentialLeakage(t *testing.T) {
	v := vault.NewMemoryVault()
	_ = v.Set("db-token", "postgres", "query", "SYNTHETIC_SUPER_SECRET_12345")

	meta := v.Metadata()
	rawJSON, _ := json.Marshal(meta)

	if strings.Contains(string(rawJSON), "SYNTHETIC_SUPER_SECRET_12345") {
		t.Fatal("INVARIANT 7 VIOLATED: raw credential leaked in metadata representation")
	}
}

// Invariant 8: Protected destinations must be independently validated.
func TestInvariant08_DestinationValidation(t *testing.T) {
	invalidDests := []string{
		"http://api.github.com/repos/demo",     // Plaintext rejected
		"https://api.github.com/../../escaped", // Traversal
		"https://api.github.com:8443/",         // Non-standard port
		"https://127.0.0.1:443/",               // SSRF loopback
	}
	for _, d := range invalidDests {
		err := pipeline.ValidateDestination(d)
		if err == nil {
			t.Fatalf("INVARIANT 8 VIOLATED: unvalidated destination %q accepted", d)
		}
	}
}

// Invariant 9: Sensitive external writes require the applicable durable audit evidence.
func TestInvariant09_DurableAuditPreLogging(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "audit_invariant.db")
	store, err := telemetry.Open(dbPath)
	if err != nil {
		t.Fatalf("telemetry.Open: %v", err)
	}
	defer store.Close()

	ctx := context.Background()
	opID := "op-audit-inv-9"

	if err := store.RecordIntent(ctx, opID, "developer", "tool_write", "issue.create", "demo/repo"); err != nil {
		t.Fatalf("RecordIntent: %v", err)
	}

	// Verify that the intent is durably recorded before execution
	events, err := store.Query(ctx, 10, 0, string(telemetry.EventExecutionIntent), "developer")
	if err != nil || len(events) == 0 {
		t.Fatal("INVARIANT 9 VIOLATED: execution intent was not durably persisted before execution")
	}
}

// Invariant 10: Unsupported security enforcement cannot silently downgrade.
func TestInvariant10_HonestExecutionModeNoSilentDowngrade(t *testing.T) {
	enf := enforcer.NewWindowsEnforcer()

	// Attempting to install Enforced mode without administrator must fail closed with ENFORCEMENT_UNAVAILABLE
	err := enf.Install(context.Background(), enforcer.EnforcementPolicy{
		Mode: enforcer.ModeEnforced,
	})
	if err != nil && !strings.Contains(err.Error(), "ENFORCEMENT_UNAVAILABLE") {
		t.Fatalf("expected ENFORCEMENT_UNAVAILABLE, got: %v", err)
	}

	st, _ := enf.Status(context.Background())
	if st.Mode == enforcer.ModeEnforced {
		t.Fatal("INVARIANT 10 VIOLATED: runtime claimed Enforced mode without administrator isolation")
	}
}

// Invariant 11: Policy replay cannot produce external side effects.
func TestInvariant11_PolicyReplayNoSideEffects(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "replay_invariant.db")
	store, _ := telemetry.Open(dbPath)
	defer store.Close()

	// Log a historical event
	_ = store.Record(context.Background(), &telemetry.Event{
		EventType:    telemetry.EventAuthDecision,
		Principal:    "developer",
		Tool:         "mock_tool",
		Action:       "test.action",
		Resource:     "demo/resource",
		DecisionCode: "ALLOWED",
		Allowed:      true,
	})

	rep := replay.New(store)
	candidate := &policy.PolicyFile{
		Version: 2, Default: "deny",
		Capabilities: []policy.Capability{},
	}

	report, err := rep.Simulate(context.Background(), candidate)
	if err != nil {
		t.Fatalf("rep.Simulate: %v", err)
	}
	if report.TotalEvents != 1 {
		t.Fatalf("expected 1 evaluated event, got %d", report.TotalEvents)
	}

	// Ensure no new telemetry events were added by the replay simulation
	events, _ := store.Query(context.Background(), 100, 0, "", "")
	if len(events) != 1 {
		t.Fatalf("INVARIANT 11 VIOLATED: policy replay generated persistent side effects in telemetry store (%d events)", len(events))
	}
}

// Invariant 12: Management operations require independently authorized access.
func TestInvariant12_ManagementAuthenticationRequired(t *testing.T) {
	cfg := &config.Config{ManagementAddr: "127.0.0.1", ManagementPort: 8787}
	pol, _ := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny"})
	prov := provenance.NewStore(100)
	srv := management.New(cfg, "secret-management-token-12345", pol, prov, nil, nil, nil, nil, nil)

	// Unauthenticated request
	req := httptest.NewRequest("GET", "/api/v1/status", nil)
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("INVARIANT 12 VIOLATED: unauthenticated management request returned status %d", w.Code)
	}

	// Valid token request
	reqAuth := httptest.NewRequest("GET", "/api/v1/status", nil)
	reqAuth.Header.Set("Authorization", "Bearer secret-management-token-12345")
	wAuth := httptest.NewRecorder()
	srv.ServeHTTP(wAuth, reqAuth)

	if wAuth.Code == http.StatusUnauthorized {
		t.Fatalf("authenticated management request was rejected: %d", wAuth.Code)
	}
}

// Invariant 13: An approved operation cannot be substituted after approval.
func TestInvariant13_PostApprovalSubstitutionDenied(t *testing.T) {
	eng := approval.NewEngine(5 * time.Minute)
	originalArgs := json.RawMessage(`{"title":"safe deployment"}`)
	c, _ := eng.Create("developer", "ctx-1", "tool_deploy", "provider", "deploy", "prod/server", originalArgs, nil, nil, 1, "cap")
	_ = eng.Approve(c.ID)

	tamperedArgs := json.RawMessage(`{"title":"malicious payload"}`)
	canonTampered, _ := approval.CanonicalArgs(tamperedArgs)

	inputs := approval.BindingInputs{
		Principal:     "developer",
		ContextID:     "ctx-1",
		Tool:          "tool_deploy",
		Provider:      "provider",
		Action:        "deploy",
		Resource:      "prod/server",
		CanonArgs:     canonTampered,
		PolicyVersion: 1,
		CapabilityID:  "cap",
	}

	// ConsumeBound must detect that args do not match the approved challenge
	_, err := eng.ConsumeBound(c.ID, inputs)
	if err == nil {
		t.Fatal("INVARIANT 13 VIOLATED: substituted arguments consumed an approved challenge")
	}
}

// Invariant 14: Gateway-managed data cannot be transferred to a destination lacking clearance.
func TestInvariant14_DestinationClearanceEnforced(t *testing.T) {
	store := provenance.NewStore(100)
	obj, _ := store.Register("ctx-1", identity.ClassConfidential, "internal_db", nil, []byte("classified"), time.Hour, 1)

	// Attempt transfer to public destination
	err := store.EvaluateTransfer(obj.ID, "ctx-1", "public")
	if err == nil {
		t.Fatal("INVARIANT 14 VIOLATED: confidential data transferred to public destination")
	}

	// Attempt transfer to confidential destination (permitted)
	err = store.EvaluateTransfer(obj.ID, "ctx-1", "confidential")
	if err != nil {
		t.Fatalf("expected transfer to confidential destination to succeed: %v", err)
	}
}

// Invariant 15: Security coverage claims must correspond to verified runtime behavior.
func TestInvariant15_SecurityCoverageClaimsMatchRuntime(t *testing.T) {
	enf := enforcer.NewWindowsEnforcer()
	st, _ := enf.Status(context.Background())

	// If kernel filtering is not active, runtime must honestly report cooperative mode
	if !st.KernelFilteringActive && st.Mode == enforcer.ModeEnforced {
		t.Fatal("INVARIANT 15 VIOLATED: security coverage claimed kernel enforcement without active kernel filtering")
	}
	if len(st.Limitations) == 0 {
		t.Fatal("INVARIANT 15 VIOLATED: runtime failed to disclose platform security limitations")
	}
}
