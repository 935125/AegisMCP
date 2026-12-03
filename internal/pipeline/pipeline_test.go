package pipeline

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func TestEnvelopeLifecycleTransitions(t *testing.T) {
	env := NewEnvelope(
		"op-test-1", "corr-test-1",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"aegis_read_document", "aegis", "document.read", "demo/public", "GET",
		json.RawMessage(`{"resource":"demo/public"}`),
		time.Now().Add(10*time.Second),
	)

	if env.State != StateReceived {
		t.Fatalf("expected initial state %s, got %s", StateReceived, env.State)
	}

	// Illegal transition: RECEIVED -> DISPATCHED must fail
	if err := env.Transition(StateDispatched, "skip steps"); err == nil {
		t.Fatalf("expected illegal transition error, got nil")
	}

	// Legal transition: RECEIVED -> VALIDATED
	if err := env.Transition(StateValidated, "normalized"); err != nil {
		t.Fatalf("unexpected transition error: %v", err)
	}

	// Immutability: cannot set args after VALIDATED
	if err := env.SetValidatedArgs(json.RawMessage(`{"tampered":true}`), "hash"); err == nil {
		t.Fatalf("expected ErrEnvelopeImmutable, got nil")
	}

	// Legal transition: VALIDATED -> AUTHORIZED
	if err := env.Transition(StateAuthorized, "capability granted"); err != nil {
		t.Fatalf("unexpected transition error: %v", err)
	}

	// Legal transition: AUTHORIZED -> INTENT_RECORDED
	if err := env.Transition(StateIntentRecorded, "persisted in SQLite"); err != nil {
		t.Fatalf("unexpected transition error: %v", err)
	}

	// Legal transition: INTENT_RECORDED -> DISPATCHED
	if err := env.Transition(StateDispatched, "sent to worker"); err != nil {
		t.Fatalf("unexpected transition error: %v", err)
	}

	// Legal transition: DISPATCHED -> SUCCEEDED
	if err := env.Transition(StateSucceeded, "execution completed"); err != nil {
		t.Fatalf("unexpected transition error: %v", err)
	}

	// Terminal state cannot transition anywhere
	if err := env.Transition(StateDispatched, "re-dispatch"); err == nil {
		t.Fatalf("expected terminal state error, got nil")
	}
}

func TestEnvelopeDigestTamperDetection(t *testing.T) {
	env := NewEnvelope(
		"op-test-digest", "corr-1",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"aegis_publish_issue", "github", "issue.create", "demo/repo", "POST",
		json.RawMessage(`{"title":"bug"}`),
		time.Now().Add(10*time.Second),
	)
	_ = env.SetValidatedArgs(json.RawMessage(`{"title":"bug"}`), "hash1")
	digest1 := env.Digest()

	// Altering tool identity alters digest
	env.ToolIdentity = "aegis_delete_repo"
	digest2 := env.Digest()

	if digest1 == digest2 {
		t.Fatalf("digest should change when tool identity changes: %s == %s", digest1, digest2)
	}

	// Altering destination alters digest
	env.ToolIdentity = "aegis_publish_issue"
	env.SetDestination("https://api.github.com/repos/demo/repo/issues")
	digest3 := env.Digest()

	if digest1 == digest3 {
		t.Fatalf("digest should change when destination changes: %s == %s", digest1, digest3)
	}
}

func TestReferenceMonitorExecution(t *testing.T) {
	dlp := scanner.NewScanner(scanner.DefaultConfig(), &scanner.Registry{})
	appr := approval.NewEngine(5 * time.Minute)
	prov := provenance.NewStore(100)

	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{
		{ID: "cap-read", Principal: "developer", Provider: "local", Actions: []string{"doc.read"}, Resources: []string{"demo/*"}},
		{ID: "cap-write", Principal: "developer", Provider: "local", Actions: []string{"doc.write", "doc.publish"}, Resources: []string{"demo/*", "external-sink"}},
		{ID: "cap-deploy", Principal: "developer", Provider: "github", Actions: []string{"issue.create"}, Resources: []string{"demo/*"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	rm := NewReferenceMonitor(nil, pol, prov, dlp, appr, nil, audit)
	auth := &identity.AuthorizationContext{ID: "ctx-1", WorkspaceID: "workspace-1", Principal: &identity.Principal{ID: "developer"}, ExpiresAt: time.Now().Add(time.Hour)}
	ctx := identity.WithAuthContext(context.Background(), auth)

	// 1. Happy Path: Read operation
	env := NewEnvelope(
		"op-exec-1", "corr-1",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"read_doc", "local", "doc.read", "demo/file.txt", "GET",
		json.RawMessage(`{"path":"demo/file.txt"}`),
		time.Now().Add(10*time.Second),
	)

	executed := false
	res, err := rm.Execute(ctx, env, func(ctx context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		executed = true
		return map[string]interface{}{"content": "hello world"}, nil
	})

	if err != nil {
		t.Fatalf("unexpected execution error: %v", err)
	}
	if !executed {
		t.Fatalf("execFunc was not executed")
	}
	if res["content"] != "hello world" {
		t.Fatalf("unexpected result: %v", res)
	}
	if env.State != StateSucceeded {
		t.Fatalf("expected state SUCCEEDED, got %s", env.State)
	}

	// 2. DLP Violation Path: inbound argument contains secret token
	envDLP := NewEnvelope(
		"op-exec-dlp", "corr-2",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"write_doc", "local", "doc.write", "demo/file.txt", "POST",
		json.RawMessage(`{"content":"`+"ghp_"+`abcdefghijklmnopqrstuvwxyz1234567890"}`),
		time.Now().Add(10*time.Second),
	)

	_, err = rm.Execute(ctx, envDLP, func(ctx context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatalf("execFunc should not be called when DLP blocks input")
		return nil, nil
	})

	if err == nil || !strings.Contains(err.Error(), "DLP violation") {
		t.Fatalf("expected DLP violation error, got: %v", err)
	}
	if envDLP.State != StateDenied {
		t.Fatalf("expected state DENIED, got %s", envDLP.State)
	}

	// 3. Provenance IFC Transfer Clearance Violation
	// Register a confidential object in ctx-1
	obj, err := prov.Register("ctx-1", identity.ClassConfidential, "internal_doc", nil, []byte("sensitive report"), 10*time.Minute, 1)
	if err != nil {
		t.Fatalf("prov.Register: %v", err)
	}

	// Operation attempts external transfer of confidential object without clearance
	envIFC := NewEnvelope(
		"op-exec-ifc", "corr-3",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"publish_external", "local", "doc.publish", "external-sink", "POST",
		json.RawMessage(`{}`),
		time.Now().Add(10*time.Second),
	)
	envIFC.SetDestination("https://api.external-untrusted.com/v1/sink")
	envIFC.DataObjectRefs = []string{obj.ID}

	_, err = rm.Execute(ctx, envIFC, func(ctx context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatalf("execFunc should not be called on IFC transfer violation")
		return nil, nil
	})

	if err == nil || !strings.Contains(err.Error(), "information flow transfer prohibited") {
		t.Fatalf("expected IFC violation error, got: %v", err)
	}
	if envIFC.State != StateDenied {
		t.Fatalf("expected state DENIED, got %s", envIFC.State)
	}

	// 4. Human Approval Verification Lifecycle
	challenge, err := appr.Create(
		"developer", "ctx-1", "write_sensitive", "github", "issue.create", "demo/repo",
		json.RawMessage(`{"title":"deploy"}`), nil, nil, 1, "cap-deploy", "github-token",
	)
	if err != nil {
		t.Fatalf("appr.Create: %v", err)
	}

	envAppr := NewEnvelope(
		"op-exec-appr", "corr-4",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"write_sensitive", "github", "issue.create", "demo/repo", "POST",
		json.RawMessage(`{"title":"deploy"}`),
		time.Now().Add(10*time.Second),
	)
	envAppr.SetApprovalReference(challenge.ID)
	envAppr.CredentialAlias = "github-token"

	// Pending approval must be rejected until human approves it
	_, err = rm.Execute(ctx, envAppr, func(ctx context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatalf("execFunc should not be called while approval is pending")
		return nil, nil
	})
	if err == nil || !strings.Contains(err.Error(), "not in approved status") {
		t.Fatalf("expected not in approved status error, got: %v", err)
	}

	// Human approves challenge via Management interface
	if err := appr.Approve(challenge.ID); err != nil {
		t.Fatalf("appr.Approve: %v", err)
	}

	// Re-run operation: should succeed and atomically consume approval
	envAppr2 := NewEnvelope(
		"op-exec-appr-2", "corr-4-2",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"write_sensitive", "github", "issue.create", "demo/repo", "POST",
		json.RawMessage(`{"title":"deploy"}`),
		time.Now().Add(10*time.Second),
	)
	envAppr2.SetApprovalReference(challenge.ID)
	envAppr2.CredentialAlias = "github-token"

	apprExecuted := false
	_, err = rm.Execute(ctx, envAppr2, func(ctx context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		apprExecuted = true
		return map[string]interface{}{"issue_id": 42}, nil
	})
	if err != nil {
		t.Fatalf("unexpected error with approved challenge: %v", err)
	}
	if !apprExecuted {
		t.Fatalf("execFunc was not executed after approval")
	}

	// Approval Replay: Attempting to reuse challenge must fail-closed
	envReplay := NewEnvelope(
		"op-exec-replay", "corr-5",
		"developer", "agent-1", "", "workspace-1", "ctx-1",
		identity.ClassPublic,
		"write_sensitive", "github", "issue.create", "demo/repo", "POST",
		json.RawMessage(`{"title":"deploy"}`),
		time.Now().Add(10*time.Second),
	)
	envReplay.SetApprovalReference(challenge.ID)
	envReplay.CredentialAlias = "github-token"

	_, err = rm.Execute(ctx, envReplay, func(ctx context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatalf("execFunc should not be called on replayed approval")
		return nil, nil
	})
	if err == nil || !strings.Contains(err.Error(), "not in approved status") {
		t.Fatalf("expected approval replay rejection, got: %v", err)
	}
}
