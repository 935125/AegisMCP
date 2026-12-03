package pipeline

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

func securityFixture(t *testing.T, approvalRequired bool) (*ReferenceMonitor, context.Context, func() *SecurityEnvelope) {
	t.Helper()
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{
		{ID: "cap-test", Principal: "developer", Provider: "fixture", Actions: []string{"read"}, Resources: []string{"test"}, RequiresApproval: approvalRequired},
	}})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	rm := NewReferenceMonitor(nil, pol, provenance.NewStore(100), scanner.NewScanner(scanner.DefaultConfig(), nil), approval.NewEngine(time.Minute), nil, audit)
	auth := &identity.AuthorizationContext{ID: "ctx-test", WorkspaceID: "workspace-default", Principal: &identity.Principal{ID: "developer"}, ExpiresAt: time.Now().Add(time.Hour)}
	ctx := identity.WithAuthContext(context.Background(), auth)
	makeEnv := func() *SecurityEnvelope {
		return NewEnvelope("op-test", "corr", "developer", "agent", "", "workspace-default", auth.ID,
			identity.ClassPublic, "read", "fixture", "read", "test", "CALL", json.RawMessage(`{"value":"approved"}`), time.Now().Add(time.Minute))
	}
	return rm, ctx, makeEnv
}

func TestSecurityControlsFailClosed(t *testing.T) {
	for _, missing := range []string{"identity", "principal", "context", "policy", "provenance", "scanner", "approval", "audit", "closed-audit", "cancelled", "deadline"} {
		t.Run(missing, func(t *testing.T) {
			rm, ctx, makeEnv := securityFixture(t, false)
			env := makeEnv()
			switch missing {
			case "identity":
				ctx = context.Background()
			case "principal":
				env.TrustedPrincipal = "forged"
			case "context":
				env.AuthorizationContextID = "forged"
			case "policy":
				rm.policyEng = nil
			case "provenance":
				rm.provStore = nil
			case "scanner":
				rm.dlpScanner = nil
			case "approval":
				rm.approvalEng = nil
			case "audit":
				rm.audit = nil
			case "closed-audit":
				rm.audit.Close()
			case "cancelled":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			case "deadline":
				env.ExecutionDeadline = time.Now().Add(-time.Second)
			}
			calls := 0
			_, err := rm.Execute(ctx, env, func(context.Context, *SecurityEnvelope) (map[string]interface{}, error) { calls++; return nil, nil })
			if err == nil || calls != 0 {
				t.Fatalf("missing %s: error=%v, executor calls=%d", missing, err, calls)
			}
		})
	}
}

func TestUnapprovedOperationNeverInvokesExecutor(t *testing.T) {
	rm, ctx, makeEnv := securityFixture(t, true)
	calls := 0
	_, err := rm.Execute(ctx, makeEnv(), func(context.Context, *SecurityEnvelope) (map[string]interface{}, error) {
		calls++
		return map[string]interface{}{"status": "approval_required"}, nil
	})
	if err == nil || calls != 0 {
		t.Fatalf("approval gate invoked executor: calls=%d, error=%v", calls, err)
	}
}

func TestApprovalBindingAndConcurrentConsumptionBeforeExecution(t *testing.T) {
	rm, ctx, makeEnv := securityFixture(t, true)
	ch, err := rm.approvalEng.Create("developer", "ctx-test", "read", "fixture", "read", "test", makeEnv().CanonicalArgs, nil, nil, 1, "cap-test")
	if err != nil {
		t.Fatal(err)
	}
	if err := rm.approvalEng.Approve(ch.ID); err != nil {
		t.Fatal(err)
	}
	tampered := makeEnv()
	tampered.ApprovalReference = ch.ID
	tampered.CanonicalArgs = json.RawMessage(`{"value":"substituted"}`)
	_, err = rm.Execute(ctx, tampered, func(context.Context, *SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatal("substituted request dispatched")
		return nil, nil
	})
	if err == nil {
		t.Fatal("approval accepted substituted arguments")
	}
	var calls atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			env := makeEnv()
			env.ApprovalReference = ch.ID
			_, _ = rm.Execute(ctx, env, func(context.Context, *SecurityEnvelope) (map[string]interface{}, error) {
				c, err := rm.approvalEng.Get(ch.ID)
				if err != nil || c.Status != approval.StatusConsumed {
					t.Error("executor entered before atomic consumption")
				}
				calls.Add(1)
				return map[string]interface{}{"ok": true}, nil
			})
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("approval executed %d times", calls.Load())
	}
}

func TestEnvelopeOwnsArguments(t *testing.T) {
	rm, ctx, makeEnv := securityFixture(t, false)
	env := makeEnv()
	original := env.CanonicalArgs
	copy := NewEnvelope("copy", "", env.TrustedPrincipal, "", "", env.WorkspaceIdentity, env.AuthorizationContextID, identity.ClassPublic,
		env.ToolIdentity, env.Provider, env.Action, env.Resource, "CALL", original, time.Now().Add(time.Minute))
	original[0] = '!'
	_, err := rm.Execute(ctx, copy, func(_ context.Context, e *SecurityEnvelope) (map[string]interface{}, error) {
		copy.Resource = "forged-after-authorization"
		if e.Resource != "test" || !json.Valid(e.CanonicalArgs) {
			t.Fatal("execution shares caller-owned operation data")
		}
		return map[string]interface{}{"ok": true}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTrustedContextTaintCannotBeLoweredByEnvelope(t *testing.T) {
	rm, ctx, makeEnv := securityFixture(t, false)
	identity.FromContext(ctx).ElevateTaint(identity.ClassInternal)
	env := makeEnv()
	env.ContextClassification = identity.ClassPublic
	env.SetDestination("https://api.github.com")
	_, err := rm.Execute(ctx, env, func(context.Context, *SecurityEnvelope) (map[string]interface{}, error) {
		t.Fatal("tainted context dispatched")
		return nil, nil
	})
	if err == nil {
		t.Fatal("caller downgraded trusted taint")
	}
}
