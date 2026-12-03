package vault_test

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/intern_ali/aegismcp/internal/vault"
)

func TestLegacyPolicyUnboundAuthorityRequiresHumanRenewal(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("persistent vault requires Windows DPAPI")
	}
	dir := filepath.Join(t.TempDir(), "vault")
	v, err := vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	use := fixtureUse(t, v)
	index := filepath.Join(dir, "vault.json")
	encoded, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	oldField, legacyField := []byte(`"policy_version": 1`), []byte(`"policy_version": 0`)
	if !bytes.Contains(encoded, oldField) {
		t.Fatal("fixture policy binding absent")
	}
	if err := os.WriteFile(index, bytes.ReplaceAll(encoded, oldField, legacyField), 0600); err != nil {
		t.Fatal(err)
	}
	v, err = vault.NewVault(dir)
	if err != nil {
		t.Fatal("legacy metadata could not be opened for human renewal:", err)
	}
	if _, err := v.ResolveForUse("fixture", use); err == nil || v.ResolutionCount() != 0 {
		t.Fatal("legacy policy-unbound authority retrieved a credential")
	}
	renewed := fixtureUse(t, v)
	if _, err := v.ResolveForUse("fixture", renewed); err != nil {
		t.Fatal("human renewal failed:", err)
	}
	if v.ResolutionCount() != 1 {
		t.Fatal("unexpected credential resolution count")
	}
}
