package main

import (
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/vault"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPersistedDemoRefusesUnrelatedCredentialVault(t *testing.T) {
	v := vault.NewMemoryVault()
	if err := v.Set("github", "github", "repository.read", "MOCK_UNRELATED_VAULT_NONFUNCTIONAL"); err != nil {
		t.Fatal(err)
	}
	if err := initializeSyntheticCredential(v); err == nil {
		t.Fatal("synthetic initialization adopted unrelated provider credentials")
	}
	rows := v.Inventory()
	if len(rows) != 1 || rows[0].Alias != "github" || rows[0].Version != 1 || v.ResolutionCount() != 0 {
		t.Fatal("refused synthetic initialization changed or retrieved unrelated credentials")
	}
}

func TestPersistedDemoDoesNotResurrectRevokedGrantOrCredential(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("DPAPI requires Windows")
	}
	dir := filepath.Join(t.TempDir(), "vault")
	v, err := vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	ac := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "synthetic fixture")
	if err := initializeSyntheticCredential(v); err != nil {
		t.Fatal(err)
	}
	if err := initializeSyntheticAuthority(v, ac, true, 1); err != nil {
		t.Fatal(err)
	}
	rows := v.Inventory()
	id := rows[0].GrantID
	version := rows[0].Version
	if err := v.RevokeGrant(id); err != nil {
		t.Fatal(err)
	}
	v, err = vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := initializeSyntheticCredential(v); err != nil {
		t.Fatal(err)
	}
	if err := initializeSyntheticAuthority(v, ac, true, 1); err != nil {
		t.Fatal(err)
	}
	rows = v.Inventory()
	if rows[0].GrantID != "" || rows[0].Version <= version {
		t.Fatal("restart resurrected revoked grant")
	}
	if err := v.Remove("mockapi-demo"); err != nil {
		t.Fatal(err)
	}
	v, err = vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := initializeSyntheticCredential(v); err != nil {
		t.Fatal(err)
	}
	if err := initializeSyntheticAuthority(v, ac, true, 1); err != nil {
		t.Fatal(err)
	}
	if !v.Inventory()[0].Revoked {
		t.Fatal("restart resurrected revoked credential")
	}
}
