package benchmarks_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/vault"
)

func BenchmarkContextExposureCheck(b *testing.B) {
	context := &identity.AuthorizationContext{}
	context.ElevateTaint(identity.ClassConfidential)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if context.GetTaintClassification() <= identity.ClassPublic {
			b.Fatal("lost exposure")
		}
	}
}

func BenchmarkRegisteredSecretMatchEarlyExit(b *testing.B) {
	const secret = "mock-synthetic-registered-secret-benchmark-never-production"
	registry := &scanner.Registry{}
	if err := registry.Register(secret); err != nil {
		b.Fatal(err)
	}
	scan := scanner.NewScanner(scanner.DefaultConfig(), registry)
	payload := `{"credential":"` + secret + `"}`
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if result := scan.Scan(payload); !result.Blocked || result.DetectionType != scanner.DetectionRegisteredSecret {
			b.Fatal("registered fixture was not blocked")
		}
	}
}

// This measures exact-bound, one-time consumption only. Independent human
// approval is synthetic fixture preparation outside the timed section.
func BenchmarkApprovalConsumeBound(b *testing.B) {
	engine := approval.NewEngine(time.Minute)
	args := json.RawMessage(`{"body":"synthetic public fixture"}`)
	canon, err := approval.CanonicalArgs(args)
	if err != nil {
		b.Fatal(err)
	}
	inputs := approval.BindingInputs{Principal: "developer", ContextID: "ctx-synthetic-bench", Tool: "synthetic_publish", Provider: "mockapi", Action: "issue.create", Resource: "demo/public", CanonArgs: canon, PolicyVersion: 1, CapabilityID: "test-component", CredentialAlias: "mock-component"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		challenge, err := engine.Create(inputs.Principal, inputs.ContextID, inputs.Tool, inputs.Provider, inputs.Action, inputs.Resource, args, nil, nil, 1, inputs.CapabilityID, inputs.CredentialAlias)
		if err != nil {
			b.Fatal(err)
		}
		if err := engine.Approve(challenge.ID); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if _, err := engine.ConsumeBound(challenge.ID, inputs); err != nil {
			b.Fatal(err)
		}
	}
}

// This isolates the vault provider/scope lookup and plaintext retrieval using
// an in-memory synthetic fixture; it is not a whole-broker security benchmark.
func BenchmarkSyntheticCredentialResolutionScoped(b *testing.B) {
	credentials := vault.NewMemoryVault()
	if err := credentials.Set("mock-component", "mockapi", "issue.create", "mock-synthetic-component-credential-never-production"); err != nil {
		b.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	if err := credentials.SetAuthority("mock-component", vault.Authority{PolicyVersion: 1, Principal: "fixture", ContextID: "context", WorkspaceID: "workspace", Tool: "tool", Origin: "mock://component", Resources: []string{"demo/repo"}, ExpiresAt: expires}); err != nil {
		b.Fatal(err)
	}
	meta, err := credentials.GetMetadata("mock-component")
	if err != nil {
		b.Fatal(err)
	}
	use := vault.CredentialUse{Principal: "fixture", ContextID: "context", WorkspaceID: "workspace", Tool: "tool", Provider: "mockapi", Action: "issue.create", Origin: "mock://component", Resource: "demo/repo", Scope: "issue.create", Version: meta.Version, ExecutionID: "synthetic-component", ArgsDigest: strings.Repeat("a", 64), PolicyVersion: 1, ExpiresAt: expires}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		value, err := credentials.ResolveForUse("mock-component", use)
		if err != nil || value == "" {
			b.Fatal("synthetic scoped lookup failed")
		}
	}
}
