package vault_test

import (
	"encoding/json"
	"github.com/intern_ali/aegismcp/internal/vault"
	"strings"
	"testing"
)

func TestAgentVaultInventoryCopiesAuthorityAndRetainsRevocation(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	use := fixtureUse(t, v)
	rows := v.Inventory()
	if len(rows) != 1 || rows[0].Version != use.Version || rows[0].WorkspaceID != use.WorkspaceID || rows[0].Origin != use.Origin {
		t.Fatal("inventory omitted real authority metadata")
	}
	rows[0].Resources[0] = "substituted"
	*rows[0].AuthorityExpiresAt = rows[0].CreatedAt
	if v.Inventory()[0].Resources[0] != "owner/repo" || !v.Inventory()[0].AuthorityExpiresAt.Equal(use.ExpiresAt) {
		t.Fatal("inventory changed stored authority")
	}
	if err := v.Remove("fixture"); err != nil {
		t.Fatal(err)
	}
	rows = v.Inventory()
	if len(rows) != 1 || !rows[0].Revoked || rows[0].Available {
		t.Fatal("revocation tombstone incorrectly shown active")
	}
	raw, err := json.Marshal(rows)
	if err != nil || strings.Contains(string(raw), fixtureSecret) {
		t.Fatal("inventory exposed protected material")
	}
	if v.ResolutionCount() != 0 {
		t.Fatal("inventory resolved a credential")
	}
}
