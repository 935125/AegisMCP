package vault_test

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// All secret values here are synthetic mock fixtures.
const fixtureSecret = "MOCK_FIXTURE_VAULT_SECRET_NOT_REAL"

func TestScopedCredentialResolutionAndCounter(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("fixture", "github", "repository.read, issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	for _, request := range [][3]string{{"fixture", "other", "issue.create"}, {"fixture", "github", "issue.list"}, {"missing", "github", "issue.create"}} {
		if _, err := v.ResolveAuthorized(request[0], request[1], request[2]); err == nil {
			t.Fatal("credential scope mismatch permitted")
		}
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("denied operation retrieved credentials")
	}
	if _, err := v.ResolveAuthorized("fixture", "github", "issue.create"); err != nil {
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
	secret, err := reopened.ResolveAuthorized("fixture", "github", "issue.create")
	if err != nil {
		t.Fatal(err)
	}
	if secret != fixtureSecret {
		t.Fatal("DPAPI roundtrip changed fixture")
	}
}

func TestMalformedVaultIndexFailsClosed(t *testing.T) {
	dir := t.TempDir()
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
