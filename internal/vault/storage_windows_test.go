//go:build windows

package vault_test

import (
	"github.com/intern_ali/aegismcp/internal/localipc"
	"github.com/intern_ali/aegismcp/internal/vault"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

func TestAgentVaultRefusesExposedExistingIndexWithoutModification(t *testing.T) {
	dir := t.TempDir()
	if err := localipc.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "vault.json")
	const original = "[]"
	if err := os.WriteFile(path, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := vault.NewVault(dir); err == nil {
		t.Fatal("exposed existing credential index accepted")
	}
	bytes, err := os.ReadFile(path)
	if err != nil || string(bytes) != original {
		t.Fatal("unsafe existing state was modified")
	}
}

func TestAgentVaultPrivateNewStorageRoundTrip(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "protected-vault")
	v, err := vault.NewVault(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.Set("fixture", "github", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	file, err := localipc.OpenPrivateFile(filepath.Join(dir, "vault.json"))
	if err != nil {
		t.Fatal("new vault file not protected")
	}
	file.Close()
	if _, err := vault.NewVault(dir); err != nil {
		t.Fatal(err)
	}
}
