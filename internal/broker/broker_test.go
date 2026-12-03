package broker_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Synthetic test credential, never usable against a real provider.
const mockCredential = "MOCK_FIXTURE_CREDENTIAL_NOT_REAL"

type fixtureProvider struct {
	calls    atomic.Int64
	audit    *telemetry.Store
	response json.RawMessage
	err      error
	origin   string
}

func (*fixtureProvider) Name() string { return "fixture" }
func (p *fixtureProvider) DescribeOperation(action, resource string) (broker.OperationDescriptor, error) {
	origin := p.origin
	if origin == "" {
		origin = "mock://fixture"
	}
	return broker.OperationDescriptor{Origin: origin, Path: resource, Scope: action, Method: "CALL"}, nil
}
func (*fixtureProvider) ValidateRequest(action, resource string, args json.RawMessage) error {
	if action != "issue.create" || !strings.HasPrefix(resource, "demo/") {
		return fmt.Errorf("invalid fixture operation")
	}
	return nil
}
func (p *fixtureProvider) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	p.calls.Add(1)
	events, err := p.audit.Query(ctx, 100, 0, string(telemetry.EventExecutionIntent), "")
	if err != nil || len(events) == 0 {
		return nil, fmt.Errorf("fixture saw no durable intent")
	}
	if p.err != nil {
		return nil, p.err
	}
	data := p.response
	if data == nil {
		data = json.RawMessage(`{"status":"synthetic completed"}`)
	}
	return &broker.ProviderResult{Success: true, Data: data, Mock: true}, nil
}

type harness struct {
	b      *broker.Broker
	pol    *policy.Engine
	prov   *provenance.Store
	appr   *approval.Engine
	v      *vault.Vault
	audit  *telemetry.Store
	p      *fixtureProvider
	ctx    context.Context
	ac     *identity.AuthorizationContext
	req    broker.ExecuteRequest
	object *provenance.Object
}

func setup(t *testing.T, requiresApproval bool) *harness {
	t.Helper()
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{
		{ID: "fixture-write", Principal: "developer", Provider: "fixture", Actions: []string{"issue.create"}, Resources: []string{"demo/*"}, RequiresApproval: requiresApproval},
	}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}})
	if err != nil {
		t.Fatal(err)
	}
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { audit.Close() })
	prov := provenance.NewStore(100)
	ac := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "Fixture developer")
	object, err := prov.Register(ac.ID, identity.ClassPublic, "synthetic fixture", nil, []byte("public fixture body"), time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	v := vault.NewMemoryVault()
	if err := v.Set("fixture-credential", "fixture", "issue.create", mockCredential); err != nil {
		t.Fatal(err)
	}
	appr := approval.NewEngine(time.Minute)
	p := &fixtureProvider{audit: audit}
	b := broker.New(pol, prov, scanner.NewScanner(nil, nil), appr, v)
	b.RegisterProvider(p)
	b.SetAuditStore(audit)
	req := broker.ExecuteRequest{Principal: ac.Principal.ID, ContextID: ac.ID, Tool: "fixture.publish", Provider: "fixture", Action: "issue.create", Resource: "demo/test", Args: json.RawMessage(`{"title":"Synthetic fixture","body":"public fixture body"}`), CredentialAlias: "fixture-credential", ObjectHandles: []string{object.ID}}
	if err := v.SetAuthority(req.CredentialAlias, vault.Authority{PolicyVersion: 1, Principal: ac.Principal.ID, ContextID: ac.ID, WorkspaceID: ac.WorkspaceID, Tool: req.Tool, Origin: "mock://fixture", Resources: []string{req.Resource}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return &harness{b, pol, prov, appr, v, audit, p, identity.WithAuthContext(context.Background(), ac), ac, req, object}
}
func (h *harness) approve(t *testing.T) string {
	t.Helper()
	canon, err := approval.CanonicalArgs(h.req.Args)
	if err != nil {
		t.Fatal(err)
	}
	version, err := h.b.CredentialVersion(h.req.CredentialAlias, h.req.Provider)
	if err != nil {
		t.Fatal(err)
	}
	c, err := h.appr.CreateBound(approval.BindingInputs{Principal: h.req.Principal, ContextID: h.req.ContextID, Tool: h.req.Tool, Provider: h.req.Provider, Action: h.req.Action, Resource: h.req.Resource,
		CanonArgs: canon, ObjectIDs: h.req.ObjectHandles, ObjectHashes: []string{h.object.ContentHash}, PolicyVersion: 1, CapabilityID: "fixture-write", CredentialAlias: h.req.CredentialAlias, CredentialVersion: version,
		WorkspaceID: h.ac.WorkspaceID, DestinationOrigin: "mock://fixture", CredentialScope: h.req.Action})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.appr.Approve(c.ID); err != nil {
		t.Fatal(err)
	}
	return c.ID
}
func (h *harness) assertBlocked(t *testing.T, ctx context.Context, req *broker.ExecuteRequest) {
	t.Helper()
	if _, err := h.b.Execute(ctx, req); err == nil {
		t.Fatal("expected denied operation")
	}
	if got := h.v.ResolutionCount(); got != 0 {
		t.Errorf("unauthorized credential retrievals=%d", got)
	}
	if got := h.p.calls.Load(); got != 0 {
		t.Errorf("unauthorized upstream calls=%d", got)
	}
}

func TestBlockedOperationsHaveZeroCredentialOrUpstreamSideEffects(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*harness)
	}{
		{"untrusted-principal", func(h *harness) { h.req.Principal = "attacker" }},
		{"context-substitution", func(h *harness) { h.req.ContextID = "invented-context" }},
		{"missing-capability", func(h *harness) { h.req.Resource = "secret/not-authorized" }},
		{"unregistered-provider", func(h *harness) { h.req.Provider = "missing" }},
		{"context-exposure", func(h *harness) { h.ac.ElevateTaint(identity.ClassConfidential) }},
		{"unknown-provenance", func(h *harness) { h.req.ObjectHandles = nil }},
		{"content-substitution", func(h *harness) { h.req.Args = json.RawMessage(`{"title":"Synthetic fixture","body":"substituted"}`) }},
		{"cross-context-object", func(h *harness) {
			obj, _ := h.prov.Register("victim", identity.ClassPublic, "fixture", nil, []byte("public fixture body"), time.Hour, 1)
			h.req.ObjectHandles = []string{obj.ID}
		}},
		{"confidential-object", func(h *harness) {
			obj, _ := h.prov.Register(h.ac.ID, identity.ClassConfidential, "fixture", nil, []byte("public fixture body"), time.Hour, 1)
			h.req.ObjectHandles = []string{obj.ID}
		}},
		{"missing-audit", func(h *harness) { h.b.SetAuditStore(nil) }},
		{"unavailable-audit", func(h *harness) { h.audit.Close() }},
		{"credential-provider-mismatch", func(h *harness) { h.v.Set("fixture-credential", "other", "issue.create", mockCredential) }},
		{"credential-action-mismatch", func(h *harness) { h.v.Set("fixture-credential", "fixture", "repository.read", mockCredential) }},
		{"escaped-secret", func(h *harness) {
			h.req.Args = json.RawMessage(`{"title":"\u0067hp_abcdefghijklmnopqrstuvwxyz0123456789","body":"public fixture body"}`)
		}},
		{"duplicate-json-key", func(h *harness) { h.req.Args = json.RawMessage(`{"body":"safe","body":"public fixture body"}`) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { h := setup(t, false); tc.mutate(h); h.assertBlocked(t, h.ctx, &h.req) })
	}
}

func TestApprovedExecutionIsExactlyBoundAndSingleUse(t *testing.T) {
	h := setup(t, true)
	h.req.ChallengeID = h.approve(t)
	changed := h.req
	changed.Args = json.RawMessage(`{"title":"changed","body":"public fixture body"}`)
	h.assertBlocked(t, h.ctx, &changed)
	changed = h.req
	changed.Tool = "other-tool"
	h.assertBlocked(t, h.ctx, &changed)
	changed = h.req
	changed.CredentialAlias = "other-alias"
	h.assertBlocked(t, h.ctx, &changed)
	if _, err := h.b.Execute(h.ctx, &h.req); err != nil {
		t.Fatal(err)
	}
	if _, err := h.b.Execute(h.ctx, &h.req); err == nil {
		t.Fatal("approval replay accepted")
	}
	if h.p.calls.Load() != 1 || h.v.ResolutionCount() != 1 {
		t.Fatal("expected exactly one authorized execution")
	}
	ok, err := h.audit.VerifyIntegrity(h.ctx)
	if err != nil || !ok {
		t.Fatalf("audit integrity: %v", err)
	}
}

func TestConcurrentApprovalExecutionHasOneSideEffect(t *testing.T) {
	h := setup(t, true)
	h.req.ChallengeID = h.approve(t)
	var wg sync.WaitGroup
	var successes atomic.Int64
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := h.b.Execute(h.ctx, &h.req); err == nil {
				successes.Add(1)
			}
		}()
	}
	wg.Wait()
	if successes.Load() != 1 || h.p.calls.Load() != 1 || h.v.ResolutionCount() != 1 {
		t.Fatalf("success=%d upstream=%d credential=%d", successes.Load(), h.p.calls.Load(), h.v.ResolutionCount())
	}
}

func TestSensitiveProviderErrorsAndResponsesAreWithheld(t *testing.T) {
	for _, kind := range []string{"error", "response", "escaped-response"} {
		t.Run(kind, func(t *testing.T) {
			h := setup(t, false)
			switch kind {
			case "error":
				h.p.err = fmt.Errorf("fixture error includes %s", mockCredential)
			case "response":
				h.p.response, _ = json.Marshal(map[string]string{"value": mockCredential})
			case "escaped-response":
				h.p.response = json.RawMessage(`{"value":"\u004dOCK_FIXTURE_CREDENTIAL_NOT_REAL"}`)
			}
			result, err := h.b.Execute(h.ctx, &h.req)
			if err == nil {
				t.Fatal("sensitive provider output accepted")
			}
			if result == nil || result.Receipt == nil || !result.Receipt.CredentialUsed || len(result.Data) != 0 {
				t.Fatal("actual credential acquisition missing from nonsecret failure receipt")
			}
			if kind == "error" && (result.Receipt.Outcome != "INDETERMINATE" || result.Receipt.TransmissionConfirmed) {
				t.Fatal("unknown provider outcome misrepresented as confirmed transmission")
			}
			if strings.Contains(err.Error(), mockCredential) {
				t.Fatal("credential leaked in error")
			}
			events, qerr := h.audit.Query(h.ctx, 100, 0, "", "")
			if qerr != nil {
				t.Fatal(qerr)
			}
			encoded, _ := json.Marshal(events)
			if strings.Contains(string(encoded), mockCredential) {
				t.Fatal("credential leaked in audit")
			}
			if kind == "error" && !strings.Contains(string(encoded), "INDETERMINATE") {
				t.Fatal("uncertain write was not recorded indeterminate")
			}
		})
	}
}

func TestMissingTrustedContextDenied(t *testing.T) {
	h := setup(t, false)
	h.assertBlocked(t, context.Background(), &h.req)
}

func TestPolicyChangeInvalidatesApprovalBeforeCredentialAccess(t *testing.T) {
	h := setup(t, true)
	h.req.ChallengeID = h.approve(t)
	if err := h.pol.Reload(&policy.PolicyFile{Version: 2, Default: "deny", Capabilities: []policy.Capability{{ID: "fixture-write", Principal: "developer", Provider: "fixture", Actions: []string{"issue.create"}, Resources: []string{"demo/*"}, RequiresApproval: true}}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}}); err != nil {
		t.Fatal(err)
	}
	h.assertBlocked(t, h.ctx, &h.req)
}

func TestCredentialRotationAndRecreationInvalidateApproval(t *testing.T) {
	for _, change := range []string{"rotate", "revoke", "recreate"} {
		t.Run(change, func(t *testing.T) {
			h := setup(t, true)
			h.req.ChallengeID = h.approve(t)
			if change != "rotate" {
				if err := h.v.Remove(h.req.CredentialAlias); err != nil {
					t.Fatal(err)
				}
			}
			if change != "revoke" {
				if err := h.v.Set(h.req.CredentialAlias, h.req.Provider, h.req.Action, "MOCK_ROTATED_FIXTURE_NEVER_REAL"); err != nil {
					t.Fatal(err)
				}
			}
			h.assertBlocked(t, h.ctx, &h.req)
		})
	}
}

func TestHumanApprovalCannotOverrideMandatoryFlowProhibition(t *testing.T) {
	h := setup(t, true)
	object, err := h.prov.Register(h.ac.ID, identity.ClassConfidential, "synthetic fixture", nil, []byte("public fixture body"), time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	h.object = object
	h.req.ObjectHandles = []string{object.ID}
	h.req.ChallengeID = h.approve(t)
	h.assertBlocked(t, h.ctx, &h.req)
}

func TestDestinationCanonicalization(t *testing.T) {
	cases := []struct {
		input    string
		expected string
		wantErr  bool
	}{
		{"https://API.GITHUB.COM.:443/repos/demo/test", "https://api.github.com/repos/demo/test", false},
		{"https://api.github.com:443/repos//demo/../test", "", true},
		{"http://API.GITHUB.COM:80/path/./sub", "", true},
		{"api.github.com/v1/resource", "", true},
		{"https://example.com:8443/api", "", true},
		{"ftp://example.com/file", "", true},
		{"", "", true},
	}

	for _, c := range cases {
		out, err := broker.CanonicalizeDestination(c.input)
		if c.wantErr {
			if err == nil {
				t.Errorf("CanonicalizeDestination(%q) expected error, got %q", c.input, out)
			}
		} else {
			if err != nil {
				t.Errorf("CanonicalizeDestination(%q) unexpected error: %v", c.input, err)
			}
			if out != c.expected {
				t.Errorf("CanonicalizeDestination(%q) = %q, want %q", c.input, out, c.expected)
			}
		}
	}
}
