//go:build windows

package localipc

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

func privateDescriptor(directory bool) (*windows.SECURITY_DESCRIPTOR, string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, "", err
	}
	sid := user.User.Sid.String()
	flags := ""
	if directory {
		flags = "OICI"
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;" + flags + ";FA;;;" + sid + ")(A;" + flags + ";FA;;;SY)")
	return sd, sid, err
}

// Validate the actual opened object, rather than a path that could be replaced.
func privateHandle(h windows.Handle, directory bool) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || (info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: reparse points and unexpected object types are refused")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	_, current, err := privateDescriptor(directory)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || owner.String() != current {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: state must be owned by the current user")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount == 0 {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: private access list required")
	}
	ownerAccess := false
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("LOCAL_STATE_PERMISSIONS: unexpected access entry")
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		if sid != current && sid != "S-1-5-18" {
			return fmt.Errorf("LOCAL_STATE_PERMISSIONS: access by other local identities is refused")
		}
		const fileAllAccess = 0x001f01ff
		if sid == current && uint32(ace.Mask)&fileAllAccess == fileAllAccess && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE == 0 {
			ownerAccess = true
		}
	}
	if !ownerAccess {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: owner access required")
	}
	return nil
}

func directoryHandle(dir string, access uint32) (windows.Handle, error) {
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(path, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
}

// EnsurePrivateDir protects only the selected runtime directory. Previously
// exposed role credentials are never silently adopted or automatically deleted.
func EnsurePrivateDir(dir string) error {
	sd, _, err := privateDescriptor(true)
	if err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	if err := windows.CreateDirectory(path, &sa); err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return err
	}
	h, err := directoryHandle(dir, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	if privateHandle(h, true) == nil {
		return nil
	}
	// Verify ownership/type independently before changing an existing directory.
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: unsafe state directory")
	}
	actual, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := actual.Owner()
	_, current, identityErr := privateDescriptor(true)
	if err != nil || identityErr != nil || owner == nil || owner.String() != current {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: directory must be owned by the current user")
	}
	for _, role := range []string{"mgmt", "mgmt-read", "agent"} {
		if _, err := os.Lstat(filepath.Join(dir, role+".token")); !os.IsNotExist(err) {
			return fmt.Errorf("LOCAL_STATE_PERMISSIONS: previously exposed runtime; use fresh private state and rotate role credentials")
		}
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		return err
	}
	return privateHandle(h, true)
}

func checkPrivateDir(dir string) error {
	h, err := directoryHandle(dir, windows.READ_CONTROL)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)
	return privateHandle(h, true)
}

func openPrivateToken(path string, create bool) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	sd, _, err := privateDescriptor(false)
	if err != nil {
		return nil, err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	access, disposition := uint32(windows.GENERIC_READ|windows.READ_CONTROL), uint32(windows.OPEN_EXISTING)
	if create {
		access, disposition = windows.GENERIC_WRITE|windows.READ_CONTROL, windows.CREATE_NEW
	}
	h, err := windows.CreateFile(name, access, windows.FILE_SHARE_READ, &sa, disposition, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open private token", Path: path, Err: err}
	}
	if err := privateHandle(h, false); err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), path), nil
}
