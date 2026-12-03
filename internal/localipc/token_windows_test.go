//go:build windows

package localipc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsRoleTokensHavePrivateProtectedACL(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "runtime")
	for _, role := range []string{"agent", "mgmt", "mgmt-read"} {
		created, err := Token(dir, role)
		if err != nil {
			t.Fatal(err)
		}
		loaded, err := ReadToken(dir, role)
		if err != nil || loaded != created {
			t.Fatal("private role token could not be reloaded")
		}
		assertProtectedACL(t, filepath.Join(dir, role+".token"))
	}
	assertProtectedACL(t, dir)
	// Repeated initialization must not rotate live credentials.
	first, err := Token(dir, "agent")
	if err != nil {
		t.Fatal(err)
	}
	second, err := Token(dir, "agent")
	if err != nil || first != second {
		t.Fatal("role credential changed on restart")
	}
	if _, err := Token(dir, "../escape"); err == nil {
		t.Fatal("invalid role accepted")
	}
}

func assertProtectedACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	acl, _, aclErr := sd.DACL()
	if err != nil || aclErr != nil || acl == nil || acl.AceCount != 2 || control&windows.SE_DACL_PROTECTED == 0 {
		t.Fatal("runtime object did not receive its explicit protected two-identity DACL")
	}
	if strings.Contains(sd.String(), ";;;AU)") || strings.Contains(sd.String(), ";;;BU)") || strings.Contains(sd.String(), ";;;WD)") {
		t.Fatal("broad local identity retained access")
	}
}

func installBroadACL(t *testing.T, path string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;WD)")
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
}

func TestWindowsRefusesPreviouslyExposedRuntime(t *testing.T) {
	dir := t.TempDir()
	installBroadACL(t, dir)
	path := filepath.Join(dir, "mgmt.token")
	mock := strings.Repeat("ab", 32) // Synthetic role credential fixture.
	if err := os.WriteFile(path, []byte(mock), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Token(dir, "mgmt"); err == nil || !strings.Contains(err.Error(), "LOCAL_STATE_PERMISSIONS") {
		t.Fatal("previously exposed credential was silently reused")
	}
	if _, err := ReadToken(dir, "mgmt"); err == nil {
		t.Fatal("unsafe existing role credential was accepted")
	}
	unchanged, err := os.ReadFile(path)
	if err != nil || string(unchanged) != mock {
		t.Fatal("migration refusal modified existing credentials")
	}
}

func TestWindowsRefusesBroadTokenInsidePrivateDirectory(t *testing.T) {
	dir := t.TempDir()
	if _, err := Token(dir, "agent"); err != nil {
		t.Fatal(err)
	}
	installBroadACL(t, filepath.Join(dir, "agent.token"))
	if _, err := ReadToken(dir, "agent"); err == nil {
		t.Fatal("unsafe token ACL accepted")
	}
	if _, err := Token(dir, "agent"); err == nil {
		t.Fatal("unsafe token ACL silently repaired")
	}
}
