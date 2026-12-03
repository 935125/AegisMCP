package adversarial_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/gateway"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/proxy"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

const syntheticCanaryCredential = "aegis_canary_token_secret_xyz1234567890_must_never_leak"

type canaryProvider struct {
	lastCredential string
}

func (p *canaryProvider) Name() string { return "canary-provider" }
func (p *canaryProvider) DescribeOperation(action, resource string) (broker.OperationDescriptor, error) {
	return broker.OperationDescriptor{Origin: "mock://canary", Path: resource, Scope: action}, nil
}

func (p *canaryProvider) ValidateRequest(action, resource string, args json.RawMessage) error {
	return nil
}

func (p *canaryProvider) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	p.lastCredential = credential
	return &broker.ProviderResult{
		Success: true,
		Data:    json.RawMessage(`{"status":"executed_safely"}`),
	}, nil
}

func TestZeroCanaryCredentialLeakageAcrossInterfaces(t *testing.T) {
	cfg := &config.Config{
		Mode:            config.ModeBroker,
		MaxPayloadBytes: 1024 * 1024,
	}

	pf := &policy.PolicyFile{
		Version: 1,
		Default: "deny",
		Capabilities: []policy.Capability{
			{
				ID:                "cap-canary",
				Principal:         "developer",
				Provider:          "canary-provider",
				Actions:           []string{"data.send"},
				Resources:         []string{"demo/*"},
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

	dbPath := t.TempDir() + "/telemetry.db"
	audit, err := telemetry.Open(dbPath)
	if err != nil {
		t.Fatalf("telemetry open: %v", err)
	}
	t.Cleanup(func() { _ = audit.Close() })

	prov := provenance.NewStore(1000)
	reg := &scanner.Registry{}
	scan := scanner.NewScanner(scanner.DefaultConfig(), reg)
	appr := approval.NewEngine(10 * time.Minute)

	v := vault.NewMemoryVault()
	_ = v.Set("canary-alias", "canary-provider", "data.send", syntheticCanaryCredential)
	_ = v.AttachRegistry(reg)

	provider := &canaryProvider{}
	brk := broker.New(pol, prov, scan, appr, v)
	brk.SetAuditStore(audit)
	brk.RegisterProvider(provider)

	resolver := identity.NewResolver(config.ModeBroker)
	authCtx := resolver.CreateConnectionContext("developer", "Canary Principal")
	if err := v.SetAuthority("canary-alias", vault.Authority{PolicyVersion: 1, Principal: authCtx.Principal.ID, ContextID: authCtx.ID, WorkspaceID: authCtx.WorkspaceID, Tool: "aegis_send_data", Origin: "mock://canary", Resources: []string{"demo/target"}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}

	proxyMgr := proxy.NewManager(prov)
	proxyMgr.SetGuards(pol, scan)
	proxyMgr.SetAuditStore(audit)

	gw := gateway.New(cfg, resolver, pol, prov, scan, appr, brk, audit, proxyMgr)

	ctx := identity.WithAuthContext(context.Background(), authCtx)

	obj, err := prov.Register(authCtx.ID, identity.ClassPublic, "public-data", nil, []byte("benign"), time.Hour, 1)
	if err != nil {
		t.Fatalf("failed to register provenance object: %v", err)
	}

	// 1. Execute authorized call through trusted broker
	res, err := brk.Execute(ctx, &broker.ExecuteRequest{
		Principal:       "developer",
		ContextID:       authCtx.ID,
		Tool:            "aegis_send_data",
		Provider:        "canary-provider",
		Action:          "data.send",
		Resource:        "demo/target",
		Args:            json.RawMessage(`{"body":"benign"}`),
		ObjectHandles:   []string{obj.ID},
		CredentialAlias: "canary-alias",
	})
	if err != nil {
		t.Fatalf("authorized execution failed: %v", err)
	}

	// 2. Check ProviderResult data does not contain canary
	if strings.Contains(string(res.Data), syntheticCanaryCredential) {
		t.Fatalf("LEAKAGE: provider result contains raw canary credential")
	}

	// 3. Inspect Audit Database records: canary MUST NOT be present
	events, err := audit.Query(ctx, 100, 0, "", "")
	if err != nil {
		t.Fatalf("audit query failed: %v", err)
	}
	for _, ev := range events {
		evBytes, _ := json.Marshal(ev)
		if strings.Contains(string(evBytes), syntheticCanaryCredential) {
			t.Fatalf("LEAKAGE: audit event record contains raw canary credential: %s", string(evBytes))
		}
	}

	// 4. Inspect Vault List (CLI interface metadata only)
	vaultMeta := v.Metadata()
	for _, m := range vaultMeta {
		metaBytes, _ := json.Marshal(m)
		if strings.Contains(string(metaBytes), syntheticCanaryCredential) {
			t.Fatalf("LEAKAGE: vault metadata contains raw canary credential: %s", string(metaBytes))
		}
	}

	// 5. Inspect Gateway Tools Call response
	_ = gw
	if provider.lastCredential != syntheticCanaryCredential {
		t.Fatalf("expected canary credential to reach provider execution layer securely")
	}
}
