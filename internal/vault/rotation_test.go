package vault_test

import (
	"github.com/intern_ali/aegismcp/internal/vault"
	"strings"
	"testing"
	"time"
)

func TestBrokerManagerRotationAndScope(t *testing.T) {
	const initial = "MOCK_ROTATION_INITIAL_NONFUNCTIONAL"
	const rotated = "MOCK_ROTATION_REPLACEMENT_NONFUNCTIONAL"
	v := vault.NewMemoryVault()
	if err := v.Set("github", "github", "issue.create", initial); err != nil {
		t.Fatal(err)
	}
	bm := vault.NewBrokerManager(v)
	// This legacy API is deliberately no longer a source of credentials.
	for _, host := range []string{"api.github.com", "malicious-destination.invalid"} {
		if value, err := bm.ResolveOpaqueHandle("aegis_vault_github", host, "developer", "aegis_publish_issue"); err == nil || value != "" {
			t.Fatal("legacy caller assertions acquired a credential")
		}
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("legacy resolver reached vault lookup")
	}
	grant := vault.Authority{PolicyVersion: 1, Principal: "developer", ContextID: "fixture-context", WorkspaceID: "fixture-workspace", Tool: "aegis_publish_issue", Origin: "https://api.github.com", Resources: []string{"owner/repo"}, ExpiresAt: time.Now().Add(time.Hour)}
	if err := v.SetAuthority("github", grant); err != nil {
		t.Fatal(err)
	}
	use := vault.CredentialUse{Principal: grant.Principal, ContextID: grant.ContextID, WorkspaceID: grant.WorkspaceID, Tool: grant.Tool, Provider: "github", Action: "issue.create", Scope: "issue.create", Origin: grant.Origin, Resource: "owner/repo", ExecutionID: "synthetic-rotation-execution", ArgsDigest: strings.Repeat("0", 64), PolicyVersion: 1, ExpiresAt: time.Now().Add(time.Minute)}
	meta, err := v.GetMetadata("github")
	if err != nil {
		t.Fatal(err)
	}
	use.Version = meta.Version
	if value, err := v.ResolveForUse("github", use); err != nil || value != initial {
		t.Fatal("complete initial authority failed")
	}
	denied := use
	denied.Origin = "https://other.invalid"
	if _, err := v.ResolveForUse("github", denied); err == nil {
		t.Fatal("out-of-scope destination acquired credential")
	}
	if err := bm.Rotate("github", rotated); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ResolveForUse("github", use); err == nil {
		t.Fatal("rotation preserved stale credential version")
	}
	meta, err = v.GetMetadata("github")
	if err != nil {
		t.Fatal(err)
	}
	use.Version = meta.Version
	if value, err := v.ResolveForUse("github", use); err != nil || value != rotated {
		t.Fatal("version-bound rotated credential unavailable")
	}
	if err := bm.Revoke("github", "synthetic administrative revocation"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ResolveForUse("github", use); err == nil {
		t.Fatal("revoked credential resolved")
	}
	if len(bm.UsageHistory()) != 2 {
		t.Fatal("legacy denial evidence missing")
	}
}
