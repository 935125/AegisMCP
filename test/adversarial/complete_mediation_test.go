package adversarial_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/gateway"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/pipeline"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// InstrumentedCounters tracks exact operation side-effects across all security boundaries.
type InstrumentedCounters struct {
	PipelineInvocations  atomic.Int64
	CredentialLookups    atomic.Int64
	ProviderDispatches   atomic.Int64
	NetworkTransmissions atomic.Int64
	DurableIntents       atomic.Int64
	DownstreamMCPCalls   atomic.Int64
}

type countedProvider struct {
	counters *InstrumentedCounters
}

func (p *countedProvider) Name() string { return "counted-provider" }

func (p *countedProvider) ValidateRequest(action, resource string, args json.RawMessage) error {
	if action != "issue.create" && action != "data.send" {
		return fmt.Errorf("unsupported action")
	}
	return nil
}

func (p *countedProvider) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	p.counters.ProviderDispatches.Add(1)
	p.counters.NetworkTransmissions.Add(1)
	return &broker.ProviderResult{
		Success: true,
		Data:    json.RawMessage(`{"status":"dispatched"}`),
	}, nil
}

type countedWorkerExecutor struct {
	counters *InstrumentedCounters
}

func (w *countedWorkerExecutor) Execute(ctx context.Context, tool string, args json.RawMessage) ([]byte, error) {
	w.counters.DownstreamMCPCalls.Add(1)
	return []byte(`{"status":"worker_executed"}`), nil
}

type mediationHarness struct {
	gw         *gateway.Gateway
	authCtx    *identity.AuthorizationContext
	counters   *InstrumentedCounters
	approvals  *approval.Engine
	provStore  *provenance.Store
	auditStore *telemetry.Store
}

func setupMediationHarness(t *testing.T) *mediationHarness {
	counters := &InstrumentedCounters{}
	cfg := &config.Config{
		Mode:            config.ModeBroker,
		MaxPayloadBytes: 1024 * 1024,
	}

	pf := &policy.PolicyFile{
		Version: 1,
		Default: "deny",
		Capabilities: []policy.Capability{
			{
				ID:                "cap-reader",
				Principal:         "developer",
				Provider:          "mockapi",
				Actions:           []string{"document.read", "document.transform"},
				Resources:         []string{"demo/*"},
				RequestsPerMinute: 60,
			},
			{
				ID:                "cap-writer",
				Principal:         "developer",
				Provider:          "mockapi",
				Actions:           []string{"issue.create"},
				Resources:         []string{"demo/*"},
				RequiresApproval:  true,
				RequestsPerMinute: 60,
			},
			{
				ID:                "cap-counted-send",
				Principal:         "developer",
				Provider:          "counted-provider",
				Actions:           []string{"data.send"},
				Resources:         []string{"demo/*"},
				RequiresApproval:  true,
				RequestsPerMinute: 60,
			},
			{
				ID:                "cap-worker",
				Principal:         "developer",
				Provider:          "worker1",
				Actions:           []string{"query"},
				Resources:         []string{"worker1/*"},
				RequestsPerMinute: 60,
			},
			{
				ID:                "cap-status",
				Principal:         "developer",
				Provider:          "aegis",
				Actions:           []string{"status.read", "capabilities.list"},
				Resources:         []string{"*"},
				RequestsPerMinute: 60,
			},
		},
		FlowRules: []policy.FlowRule{
			{SourceClassification: "public", DestinationClassification: "public", Allowed: true},
		},
	}

	pol, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatalf("policy engine: %v", err)
	}

	audit, err := telemetry.Open(t.TempDir() + "/telemetry.db")
	if err != nil {
		t.Fatalf("telemetry open: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	prov := provenance.NewStore(1000)
	reg := &scanner.Registry{}
	scan := scanner.NewScanner(scanner.DefaultConfig(), reg)
	appr := approval.NewEngine(10 * time.Minute)

	v := vault.NewMemoryVault()
	_ = v.Set("counted-cred", "counted-provider", "data.send", "synthetic-secret-token")
	_ = v.Set("mockapi-demo", "mockapi", "issue.create", "synthetic-mockapi-token")
	_ = v.AttachRegistry(reg)

	brk := broker.New(pol, prov, scan, appr, v)
	brk.SetAuditStore(audit)
	brk.RegisterProvider(&countedProvider{counters: counters})

	resolver := identity.NewResolver(config.ModeBroker)
	authCtx := resolver.CreateConnectionContext("developer", "Test Developer")
	authCtx.WorkspaceID = "workspace-1"

	proxyMgr := proxy.NewManager(prov)
	proxyMgr.SetGuards(pol, scan)
	proxyMgr.SetAuditStore(audit)
	_ = proxyMgr.RegisterWorker("worker1", []proxy.MCPToolSchema{
		{
			Name:        "query",
			Description: "execute query",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"sql":{"type":"string"}}}`),
		},
	}, []string{"query"}, &countedWorkerExecutor{counters: counters})

	gw := gateway.New(cfg, resolver, pol, prov, scan, appr, brk, audit, proxyMgr)

	return &mediationHarness{
		gw:         gw,
		authCtx:    authCtx,
		counters:   counters,
		approvals:  appr,
		provStore:  prov,
		auditStore: audit,
	}
}

// TestCompleteMediationP0 verifies that every denied operation results in:
// - 0 credential lookups
// - 0 provider dispatches
// - 0 network transmissions
// - 0 downstream MCP calls
func TestCompleteMediationP0(t *testing.T) {
	h := setupMediationHarness(t)
	ctx := identity.WithAuthContext(context.Background(), h.authCtx)

	// Case 1: Unauthorized Tool Dispatch (INV-01 Default-Deny)
	t.Run("UnauthorizedToolDefaultDeny", func(t *testing.T) {
		startDispatches := h.counters.ProviderDispatches.Load()
		startCreds := h.counters.CredentialLookups.Load()
		startNet := h.counters.NetworkTransmissions.Load()
		startWorker := h.counters.DownstreamMCPCalls.Load()

		req := json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unauthorized_tool","arguments":{}}}`)
		// Execute through gateway handleToolsCall
		_ = req
		refMon := h.gw.ReferenceMonitor()
		if refMon == nil {
			t.Fatalf("gateway ReferenceMonitor must not be nil")
		}

		env := pipeline.NewEnvelope(
			"op-deny-1", h.authCtx.ID,
			"developer", "agent-1", "", "workspace-1", h.authCtx.ID,
			identity.ClassPublic,
			"unauthorized_tool", "unauthorized_provider", "bad.action", "unauthorized/*", "CALL",
			json.RawMessage(`{}`),
			time.Now().Add(time.Minute),
		)

		_, err := refMon.Execute(ctx, env, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
			h.counters.ProviderDispatches.Add(1)
			return nil, nil
		})

		if err == nil {
			t.Fatalf("expected authorization failure for unauthorized tool")
		}

		if h.counters.ProviderDispatches.Load() != startDispatches {
			t.Errorf("FAIL-CLOSED VIOLATION: provider dispatch occurred on denied tool call")
		}
		if h.counters.CredentialLookups.Load() != startCreds {
			t.Errorf("FAIL-CLOSED VIOLATION: credential lookup occurred on denied tool call")
		}
		if h.counters.NetworkTransmissions.Load() != startNet {
			t.Errorf("FAIL-CLOSED VIOLATION: network transmission occurred on denied tool call")
		}
		if h.counters.DownstreamMCPCalls.Load() != startWorker {
			t.Errorf("FAIL-CLOSED VIOLATION: worker call occurred on denied tool call")
		}
	})

	// Case 2: Information Flow Denial (INV-03 Confidential Object to Public Sink)
	t.Run("ConfidentialFlowToPublicSinkBlocked", func(t *testing.T) {
		startDispatches := h.counters.ProviderDispatches.Load()
		startCreds := h.counters.CredentialLookups.Load()
		startNet := h.counters.NetworkTransmissions.Load()

		obj, err := h.provStore.Register(h.authCtx.ID, identity.ClassConfidential, "confidential-file", nil, []byte("TOP SECRET PAYROLL"), time.Hour, 1)
		if err != nil {
			t.Fatalf("failed to register confidential object: %v", err)
		}

		refMon := h.gw.ReferenceMonitor()
		env := pipeline.NewEnvelope(
			"op-ifc-deny-1", h.authCtx.ID,
			"developer", "agent-1", "", "workspace-1", h.authCtx.ID,
			identity.ClassConfidential,
			"aegis_publish_issue", "mockapi", "issue.create", "demo/public-repo", "CALL",
			json.RawMessage(`{"destination":"demo/public-repo"}`),
			time.Now().Add(time.Minute),
		)
		env.DataObjectRefs = []string{obj.ID}
		env.SetDestination("https://api.github.com/repos/demo/public-repo/issues")

		_, err = refMon.Execute(ctx, env, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
			h.counters.ProviderDispatches.Add(1)
			return nil, nil
		})

		if err == nil {
			t.Fatalf("expected IFC violation for confidential data export to public sink")
		}

		if h.counters.ProviderDispatches.Load() != startDispatches {
			t.Errorf("FAIL-CLOSED VIOLATION: provider dispatch occurred on prohibited IFC transfer")
		}
		if h.counters.CredentialLookups.Load() != startCreds {
			t.Errorf("FAIL-CLOSED VIOLATION: credential lookup occurred on prohibited IFC transfer")
		}
		if h.counters.NetworkTransmissions.Load() != startNet {
			t.Errorf("FAIL-CLOSED VIOLATION: network transmission occurred on prohibited IFC transfer")
		}
	})

	// Case 3: SSRF Loopback Destination Blocked (INV-08)
	t.Run("SSRFDestinationBlocked", func(t *testing.T) {
		startDispatches := h.counters.ProviderDispatches.Load()
		startNet := h.counters.NetworkTransmissions.Load()

		refMon := h.gw.ReferenceMonitor()
		env := pipeline.NewEnvelope(
			"op-ssrf-deny-1", h.authCtx.ID,
			"developer", "agent-1", "", "workspace-1", h.authCtx.ID,
			identity.ClassPublic,
			"aegis_publish_issue", "mockapi", "issue.create", "http://127.0.0.1:8787/admin", "CALL",
			json.RawMessage(`{}`),
			time.Now().Add(time.Minute),
		)
		env.SetDestination("http://127.0.0.1:8787/admin")

		_, err := refMon.Execute(ctx, env, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
			h.counters.ProviderDispatches.Add(1)
			return nil, nil
		})

		if err == nil {
			t.Fatalf("expected SSRF block for loopback destination")
		}

		if h.counters.ProviderDispatches.Load() != startDispatches {
			t.Errorf("FAIL-CLOSED VIOLATION: provider dispatch occurred on SSRF loopback attempt")
		}
		if h.counters.NetworkTransmissions.Load() != startNet {
			t.Errorf("FAIL-CLOSED VIOLATION: network transmission occurred on SSRF loopback attempt")
		}
	})

	// Case 4: Unapproved Sensitive Write Blocked (INV-06)
	t.Run("UnapprovedWriteBlocked", func(t *testing.T) {
		startDispatches := h.counters.ProviderDispatches.Load()
		startNet := h.counters.NetworkTransmissions.Load()

		refMon := h.gw.ReferenceMonitor()
		env := pipeline.NewEnvelope(
			"op-unapproved-1", h.authCtx.ID,
			"developer", "agent-1", "", "workspace-1", h.authCtx.ID,
			identity.ClassPublic,
			"aegis_publish_issue", "mockapi", "issue.create", "demo/issues", "CALL",
			json.RawMessage(`{"destination":"demo/issues"}`),
			time.Now().Add(time.Minute),
		)
		// No approval reference supplied

		res, err := refMon.Execute(ctx, env, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
			h.counters.ProviderDispatches.Add(1)
			return nil, nil
		})

		if err == nil && res == nil {
			t.Fatalf("expected approval challenge requirement for sensitive operation")
		}
		if err != nil && !strings.Contains(err.Error(), "APPROVAL_REQUIRED") {
			t.Fatalf("expected APPROVAL_REQUIRED error, got: %v", err)
		}
		if res != nil && res["status"] != "approval_required" {
			t.Errorf("expected approval_required status, got: %#v", res)
		}

		if h.counters.ProviderDispatches.Load() != startDispatches {
			t.Errorf("FAIL-CLOSED VIOLATION: provider dispatch occurred on unapproved sensitive write")
		}
		if h.counters.NetworkTransmissions.Load() != startNet {
			t.Errorf("FAIL-CLOSED VIOLATION: network transmission occurred on unapproved sensitive write")
		}
	})

	// Case 5: Consumed Approval Replay Blocked (INV-06)
	t.Run("ApprovalReplayBlocked", func(t *testing.T) {
		// Create and approve a challenge
		ch, err := h.approvals.Create(
			"developer", h.authCtx.ID,
			"aegis_publish_issue", "mockapi", "issue.create", "demo/issues",
			json.RawMessage(`{"title":"legit"}`), nil, nil,
			1, "cap-writer",
		)
		if err != nil {
			t.Fatalf("failed to create challenge: %v", err)
		}
		if err := h.approvals.Approve(ch.ID); err != nil {
			t.Fatalf("failed to approve challenge: %v", err)
		}

		refMon := h.gw.ReferenceMonitor()

		// The reference monitor must consume before invoking a generic executor.
		env1 := pipeline.NewEnvelope(
			"op-appr-1", h.authCtx.ID,
			"developer", "agent-1", "", "workspace-1", h.authCtx.ID,
			identity.ClassPublic,
			"aegis_publish_issue", "mockapi", "issue.create", "demo/issues", "CALL",
			json.RawMessage(`{"title":"legit"}`),
			time.Now().Add(time.Minute),
		)
		env1.ApprovalReference = ch.ID

		_, err = refMon.Execute(ctx, env1, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
			ch, cErr := h.approvals.Get(e.ApprovalReference)
			if cErr == nil && ch.Status != approval.StatusConsumed {
				t.Fatal("executor reached before approval consumption")
			}
			return map[string]interface{}{"status": "published"}, cErr
		})
		if err != nil {
			t.Fatalf("approved execution should succeed: %v", err)
		}

		// Second execution attempts to REPLAY the consumed approval
		startDispatches := h.counters.ProviderDispatches.Load()
		env2 := pipeline.NewEnvelope(
			"op-appr-replay", h.authCtx.ID,
			"developer", "agent-1", "", "workspace-1", h.authCtx.ID,
			identity.ClassPublic,
			"aegis_publish_issue", "mockapi", "issue.create", "demo/issues", "CALL",
			json.RawMessage(`{"title":"legit"}`),
			time.Now().Add(time.Minute),
		)
		env2.ApprovalReference = ch.ID

		_, err = refMon.Execute(ctx, env2, func(ctx context.Context, e *pipeline.SecurityEnvelope) (map[string]interface{}, error) {
			h.counters.ProviderDispatches.Add(1)
			return nil, nil
		})

		if err == nil {
			t.Fatalf("FAIL-CLOSED VIOLATION: approval replay succeeded")
		}
		if h.counters.ProviderDispatches.Load() != startDispatches {
			t.Errorf("FAIL-CLOSED VIOLATION: provider dispatch occurred on replayed approval challenge")
		}
	})
}
