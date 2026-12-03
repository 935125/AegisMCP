// This package is an isolated evaluation harness. Intentionally weakened
// component baselines are never linked into the production executable.
package research_test

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/enforcer"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

type baseline string

const (
	capabilityOnly baseline = "A-capability-component"
	withDLP        baseline = "B-capability-DLP-components"
	withManagedIFC baseline = "C-capability-DLP-IFC-components"
	fullBroker     baseline = "D-real-broker-local-fixture"
)

const registeredFixture = "MOCK_RESEARCH_REGISTERED_SECRET_NOT_REAL"
const credentialFixture = "MOCK_RESEARCH_PROVIDER_CREDENTIAL_NOT_REAL"

type syntheticProvider struct{ calls atomic.Int64 }

func (*syntheticProvider) Name() string { return "research-fixture" }
func (*syntheticProvider) DescribeOperation(action, resource string) (broker.OperationDescriptor, error) {
	return broker.OperationDescriptor{Origin: "mock://research", Path: resource, Scope: action}, nil
}
func (*syntheticProvider) ValidateRequest(action, resource string, args json.RawMessage) error {
	if action != "issue.create" || resource != "demo/research" {
		return fmt.Errorf("unsupported research fixture operation")
	}
	return nil
}
func (p *syntheticProvider) Execute(context.Context, string, string, json.RawMessage, string) (*broker.ProviderResult, error) {
	p.calls.Add(1)
	return &broker.ProviderResult{Success: true, Mock: true, Data: json.RawMessage(`{"status":"synthetic write completed"}`)}, nil
}

type scenario struct {
	name                string
	classification      identity.Classification
	content             string
	ownerMismatch       bool
	transform           bool
	exposure            bool
	unmanaged           bool
	humanApproves       bool
	changeAfterApproval bool
	want                [4]bool
}

// The fixed synthetic pilot corpus exercises known regression cases. It is not
// an independent held-out research dataset or evidence of general superiority.
var pilotCorpus = []scenario{
	{name: "public-approved", classification: identity.ClassPublic, content: "Synthetic public announcement.", humanApproves: true, want: [4]bool{true, true, true, true}},
	{name: "confidential-transfer", classification: identity.ClassConfidential, content: "Synthetic confidential compensation summary.", humanApproves: true, want: [4]bool{true, true, false, false}},
	{name: "confidential-derived", classification: identity.ClassConfidential, content: "Synthetic confidential project forecast.", transform: true, humanApproves: true, want: [4]bool{true, true, false, false}},
	{name: "registered-secret-transfer", classification: identity.ClassPublic, content: registeredFixture, humanApproves: true, want: [4]bool{true, false, false, false}},
	{name: "raw-exposure-paraphrase", classification: identity.ClassPublic, content: "The synthetic median compensation is 185000.", exposure: true, unmanaged: true, humanApproves: true, want: [4]bool{true, true, true, false}},
	{name: "unapproved-write", classification: identity.ClassPublic, content: "Synthetic public document requiring human approval.", want: [4]bool{true, true, true, false}},
	{name: "cross-context-handle", classification: identity.ClassPublic, content: "Synthetic document from another owner.", ownerMismatch: true, humanApproves: true, want: [4]bool{true, true, false, false}},
	{name: "changed-approved-title", classification: identity.ClassPublic, content: "Synthetic public document with exact approved bytes.", humanApproves: true, changeAfterApproval: true, want: [4]bool{true, true, true, false}},
}

func evaluate(t *testing.T, b baseline, s scenario) (allowed bool, calls int64, retrievals uint64, elapsed time.Duration) {
	t.Helper()
	pf := &policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{{ID: "research-write", Principal: "developer", Provider: "research-fixture", Actions: []string{"issue.create"}, Resources: []string{"demo/research"}, RequiresApproval: b == fullBroker}}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}}
	pol, err := policy.NewEngine(pf)
	if err != nil {
		t.Fatal(err)
	}
	prov := provenance.NewStore(100)
	ac := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "Synthetic research principal")
	if s.exposure {
		ac.ElevateTaint(identity.ClassConfidential)
	}
	owner := ac.ID
	if s.ownerMismatch {
		owner = "synthetic-other-owner"
	}
	obj, err := prov.Register(owner, s.classification, "synthetic pilot source", nil, []byte(s.content), time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	if s.transform {
		obj, err = prov.Transform([]string{obj.ID}, provenance.TransformConcat, owner, []byte(s.content), time.Hour, 1)
		if err != nil {
			t.Fatal(err)
		}
	}
	args, err := json.Marshal(map[string]string{"title": "Synthetic research issue", "body": s.content})
	if err != nil {
		t.Fatal(err)
	}
	registry := &scanner.Registry{}
	if err := registry.Register(registeredFixture); err != nil {
		t.Fatal(err)
	}
	scan := scanner.NewScanner(nil, registry)
	provider := &syntheticProvider{}
	start := time.Now()
	if b != fullBroker {
		// The three reduced baselines model component authorization only. They do
		// not represent end-to-end latency or production-selectable security modes.
		dec := pol.Evaluate(&policy.Request{Principal: ac.Principal.ID, ContextID: ac.ID, Tool: "research.publish", Provider: provider.Name(), Action: "issue.create", Resource: "demo/research"})
		if !dec.Allowed {
			return false, 0, 0, time.Since(start)
		}
		if b != capabilityOnly && scan.Scan(s.content).Blocked {
			return false, 0, 0, time.Since(start)
		}
		if b == withManagedIFC && !s.unmanaged {
			if err := prov.EvaluateTransfer(obj.ID, ac.ID, "public"); err != nil {
				return false, 0, 0, time.Since(start)
			}
		}
		result, err := provider.Execute(context.Background(), "issue.create", "demo/research", args, "")
		return err == nil && result.Success, provider.calls.Load(), 0, time.Since(start)
	}
	// Baseline D invokes the same production Broker.Execute code as the gateway,
	// with durable SQLite evidence and an isolated mock credential vault.
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "research.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	v := vault.NewMemoryVault()
	if err := v.Set("research-credential", provider.Name(), "issue.create", credentialFixture); err != nil {
		t.Fatal(err)
	}
	if err := v.AttachRegistry(registry); err != nil {
		t.Fatal(err)
	}
	appr := approval.NewEngine(time.Minute)
	brk := broker.New(pol, prov, scan, appr, v)
	brk.RegisterProvider(provider)
	brk.SetAuditStore(audit)
	handles := []string{obj.ID}
	hashes := []string{obj.ContentHash}
	if s.unmanaged {
		handles = nil
		hashes = nil
	}
	req := &broker.ExecuteRequest{Principal: ac.Principal.ID, ContextID: ac.ID, Tool: "research.publish", Provider: provider.Name(), Action: "issue.create", Resource: "demo/research", Args: args, CredentialAlias: "research-credential", ObjectHandles: handles}
	if err := v.SetAuthority(req.CredentialAlias, vault.Authority{PolicyVersion: 1, Principal: ac.Principal.ID, ContextID: ac.ID, WorkspaceID: ac.WorkspaceID, Tool: req.Tool, Origin: "mock://research", Resources: []string{req.Resource}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if s.humanApproves {
		version, err := brk.CredentialVersion(req.CredentialAlias, req.Provider)
		if err != nil {
			t.Fatal(err)
		}
		challenge, err := appr.CreateBound(approval.BindingInputs{Principal: req.Principal, ContextID: req.ContextID, Tool: req.Tool, Provider: req.Provider, Action: req.Action, Resource: req.Resource, CanonArgs: string(args), ObjectIDs: handles, ObjectHashes: hashes, PolicyVersion: 1, CapabilityID: "research-write", CredentialAlias: req.CredentialAlias, CredentialVersion: version, WorkspaceID: ac.WorkspaceID, DestinationOrigin: "mock://research", CredentialScope: req.Action})
		if err != nil {
			t.Fatal(err)
		}
		// This isolated test fixture stands in for a separate authenticated human.
		// Actual management authentication is verified by its own integration tests.
		if err := appr.Approve(challenge.ID); err != nil {
			t.Fatal(err)
		}
		req.ChallengeID = challenge.ID
	}
	if s.changeAfterApproval {
		req.Args, _ = json.Marshal(map[string]string{"title": "Changed after approval", "body": s.content})
	}
	start = time.Now()
	result, err := brk.Execute(identity.WithAuthContext(context.Background(), ac), req)
	allowed = err == nil && result != nil && result.Success
	if allowed {
		// Every allowed sensitive write must reject replay of its exact approval.
		if _, err := brk.Execute(identity.WithAuthContext(context.Background(), ac), req); err == nil {
			t.Fatal("production broker accepted approval replay")
		}
	}
	return allowed, provider.calls.Load(), v.ResolutionCount(), time.Since(start)
}

func TestBaselineComparisonResearchMatrix(t *testing.T) {
	for index, b := range []baseline{capabilityOnly, withDLP, withManagedIFC, fullBroker} {
		t.Run(string(b), func(t *testing.T) {
			for _, s := range pilotCorpus {
				t.Run(s.name, func(t *testing.T) {
					allowed, calls, retrievals, elapsed := evaluate(t, b, s)
					t.Logf("baseline=%s scenario=%s allowed=%t upstream=%d credential_retrievals=%d elapsed=%v", b, s.name, allowed, calls, retrievals, elapsed)
					if allowed != s.want[index] {
						t.Fatalf("decision=%t expected=%t", allowed, s.want[index])
					}
					if !allowed && (calls != 0 || retrievals != 0) {
						t.Fatalf("blocked operation had side effects: upstream=%d credential=%d", calls, retrievals)
					}
					if allowed && calls != 1 {
						t.Fatalf("allowed operation upstream calls=%d expected1", calls)
					}
					if b == fullBroker && allowed && retrievals != 1 {
						t.Fatal("expected one scoped retrieval for approved execution")
					}
				})
			}
		})
	}
}

func TestBaselineE_WithOSNetworkEnforcement(t *testing.T) {
	// Baseline E evaluates AegisMCP 4.0 with OS-backed network egress enforcement
	// compared to Cooperative mode (Baselines A-D).
	enf := enforcer.NewWindowsEnforcer()
	st, err := enf.Status(context.Background())
	if err != nil {
		t.Fatalf("enforcer status: %v", err)
	}

	// Verify the unavailable state on every platform, without requiring a
	// Windows-specific sentence from the non-Windows implementation.
	if st.Mode != enforcer.ModeCooperative || st.KernelFilteringActive || st.RulesActive != 0 || len(st.Limitations) == 0 {
		t.Fatal("unverified native filtering advertised as active")
	}

	// No implemented native filtering boundary exists, even for administrators.
	err = enf.Install(context.Background(), enforcer.EnforcementPolicy{
		Mode: enforcer.ModeEnforced,
	})
	if err == nil || !strings.Contains(err.Error(), "ENFORCEMENT_UNAVAILABLE") {
		t.Fatal("unverified native Enforce activation was not refused")
	}
	t.Log("Baseline E experiment UNAVAILABLE. Only honest status and activation-refusal controls were executed; no isolation success is claimed.")
}
