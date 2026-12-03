package vault_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// All secret values here are synthetic mock fixtures.
const fixtureSecret = "MOCK_FIXTURE_VAULT_SECRET_NOT_REAL"

func fixtureUse(t testing.TB, v *vault.Vault) vault.CredentialUse {
	t.Helper()
	expires := time.Now().Add(time.Hour)
	if err := v.SetAuthority("fixture", vault.Authority{PolicyVersion: 1, Principal: "human-owned-agent", ContextID: "owned-context", WorkspaceID: "owned-workspace", Tool: "fixture-tool", Origin: "https://api.github.com", Resources: []string{"owner/repo"}, ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	meta, err := v.GetMetadata("fixture")
	if err != nil {
		t.Fatal(err)
	}
	return vault.CredentialUse{Principal: "human-owned-agent", ContextID: "owned-context", WorkspaceID: "owned-workspace", Tool: "fixture-tool", Provider: "github", Action: "issue.create", Origin: "https://api.github.com", Resource: "owner/repo", Scope: "issue.create", Version: meta.Version, ExecutionID: "synthetic-reserved-operation", ArgsDigest: strings.Repeat("a", 64), PolicyVersion: 1, ExpiresAt: expires}
}

func TestScopedCredentialResolutionAndCounter(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("fixture", "github", "repository.read, issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	use := fixtureUse(t, v)
	for _, request := range [][3]string{{"fixture", "other", "issue.create"}, {"fixture", "github", "issue.list"}, {"missing", "github", "issue.create"}} {
		changed := use
		changed.Provider = request[1]
		changed.Action = request[2]
		if _, err := v.ResolveForUse(request[0], changed); err == nil {
			t.Fatal("credential scope mismatch permitted")
		}
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("denied operation retrieved credentials")
	}
	if _, err := v.ResolveForUse("fixture", use); err != nil {
		t.Fatal(err)
	}
	if v.ResolutionCount() != 1 {
		t.Fatal("resolution counter incorrect")
	}
	metadata := v.Metadata()
	if len(metadata) != 1 || metadata[0].LastUsedAt == nil {
		t.Fatal("usage metadata missing")
	}
	*metadata[0].LastUsedAt = time.Unix(0, 0)
	if v.Metadata()[0].LastUsedAt.Equal(time.Unix(0, 0)) {
		t.Fatal("metadata return value mutates vault state")
	}
}

func TestDPAPIVaultRoundTripAndNoPlaintextFile(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows DPAPI only")
	}
	dir := t.TempDir()
	v, err := vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	use := fixtureUse(t, v)
	bytes, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(bytes), fixtureSecret) {
		t.Fatal("plaintext secret persisted")
	}
	reopened, err := vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	secret, err := reopened.ResolveForUse("fixture", use)
	if err != nil {
		t.Fatal(err)
	}
	if secret != fixtureSecret {
		t.Fatal("DPAPI roundtrip changed fixture")
	}
}

func TestMalformedVaultIndexFailsClosed(t *testing.T) {
	dir := t.TempDir()
	if err := localipc.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "vault.json"), []byte(`[null]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.NewVault(dir); err == nil {
		t.Fatal("malformed index accepted")
	}
}

func TestInvalidCredentialConfigurationRejected(t *testing.T) {
	v := vault.NewMemoryVault()
	for _, alias := range []string{"", "../escape", "credential\nheader", strings.Repeat("a", 129)} {
		if err := v.Set(alias, "github", "issue.create", fixtureSecret); err == nil {
			t.Fatal("unsafe alias accepted")
		}
	}
	if err := v.Set("fixture", "github", "issue.create", ""); err == nil {
		t.Fatal("empty credential accepted")
	}
}

func TestTrustedStartupAndRotationEnrollDLPWithoutExecutionRetrieval(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	registry := &scanner.Registry{}
	if err := v.AttachRegistry(registry); err != nil {
		t.Fatal(err)
	}
	scan := scanner.NewScanner(nil, registry)
	if !scan.Scan("content=" + fixtureSecret).Blocked {
		t.Fatal("startup stored credential missing from DLP")
	}
	const rotated = "MOCK_ROTATED_VAULT_FIXTURE_NOT_REAL"
	if err := v.Set("fixture", "github", "issue.create", rotated); err != nil {
		t.Fatal(err)
	}
	if !scan.Scan("content=" + rotated).Blocked {
		t.Fatal("rotated stored credential missing from DLP")
	}
	if !scan.Scan("content=" + fixtureSecret).Blocked {
		t.Fatal("previous secret unexpectedly removed from conservative matcher")
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("DLP startup enrollment counted as execution retrieval")
	}
}

func TestVersionedResolutionRejectsRotationAndAliasReuse(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	meta, err := v.GetMetadata("fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Remove("fixture"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ResolveAuthorizedVersion("fixture", "github", "issue.create", meta.Version); err == nil {
		t.Fatal("removed credential resolved")
	}
	if err := v.Set("fixture", "github", "issue.create", "MOCK_RECREATED_VAULT_FIXTURE_NOT_REAL"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ResolveAuthorizedVersion("fixture", "github", "issue.create", meta.Version); err == nil {
		t.Fatal("old authority authorized recreated alias")
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("invalid version retrieved a credential")
	}
}

func TestCanarySecretTracingAndLeakAudit(t *testing.T) {
	v := vault.NewMemoryVault()
	registry := &scanner.Registry{}
	if err := v.AttachRegistry(registry); err != nil {
		t.Fatal(err)
	}

	// 1. Generate canary
	canaryToken, err := v.RegisterCanary("prod_canary_01")
	if err != nil {
		t.Fatalf("RegisterCanary failed: %v", err)
	}
	if !strings.HasPrefix(canaryToken, "aegis_canary_") {
		t.Fatalf("unexpected canary format: %q", canaryToken)
	}

	canaries := v.Canaries()
	if len(canaries) != 1 || canaries[0] != "prod_canary_01" {
		t.Fatalf("unexpected canaries list: %v", canaries)
	}

	// 2. Scan content with canary -> triggers DetectionCanarySecret
	scan := scanner.NewScanner(nil, registry)
	res := scan.Scan("Incident debug log: token=" + canaryToken)
	if !res.Blocked {
		t.Fatal("expected canary token to be blocked by DLP scanner")
	}
	if res.DetectionType != scanner.DetectionCanarySecret {
		t.Errorf("expected DetectionCanarySecret, got %v", res.DetectionType)
	}

	// 3. Audit canary leakage on clean corpus
	cleanCorpus := []string{
		"Ordinary diagnostic message from gateway",
		"HTTP 200 OK received for issue creation",
		"User authenticated Alice successfully",
	}
	findings := registry.AuditCanaryLeakage(cleanCorpus)
	if len(findings) != 0 {
		t.Errorf("expected 0 canary leaks in clean corpus, got %d", len(findings))
	}

	// 4. Audit canary leakage with contaminated payload
	dirtyCorpus := append(cleanCorpus, "ERROR: connection failed with bearer "+canaryToken)
	findings = registry.AuditCanaryLeakage(dirtyCorpus)
	if len(findings) != 1 {
		t.Fatalf("expected 1 canary leak finding, got %d", len(findings))
	}
	if findings[0].Index != 3 {
		t.Errorf("expected leak at index 3, got %d", findings[0].Index)
	}
}
