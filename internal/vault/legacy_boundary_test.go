package vault_test

import (
	"github.com/intern_ali/aegismcp/internal/vault"
	"testing"
)

func TestLegacyRetrievalCannotBypassAgentVaultAuthority(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	use := fixtureUse(t, v)
	for _, resolve := range []func() (string, error){func() (string, error) { return v.ResolveSecret("fixture") }, func() (string, error) { return v.ResolveAuthorized("fixture", "github", "issue.create") }, func() (string, error) {
		return v.ResolveAuthorizedVersion("fixture", "github", "issue.create", use.Version)
	}} {
		value, err := resolve()
		if err == nil || value != "" {
			t.Fatal("legacy path returned protected material")
		}
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("legacy path caused credential acquisition")
	}
	if _, err := v.ResolveForUse("fixture", use); err != nil {
		t.Fatal("complete authority path unavailable")
	}
	if v.ResolutionCount() != 1 {
		t.Fatal("complete authorized resolution not counted")
	}
}
