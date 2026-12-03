//go:build !windows

package localipc

import (
	"fmt"
	"os"
)

func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	return checkPrivateDir(dir)
}

func checkPrivateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("LOCAL_STATE_PERMISSIONS: private runtime directory required")
	}
	return nil
}

func openPrivateToken(path string, create bool) (*os.File, error) {
	flags := os.O_RDONLY
	var before os.FileInfo
	if create {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	} else if info, err := os.Lstat(path); err != nil {
		return nil, err
	} else if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, fmt.Errorf("LOCAL_STATE_PERMISSIONS: private token file required")
	} else {
		before = info
	}
	f, err := os.OpenFile(path, flags, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || (before != nil && !os.SameFile(before, info)) {
		f.Close()
		return nil, fmt.Errorf("LOCAL_STATE_PERMISSIONS: token changed or has unsafe permissions")
	}
	return f, nil
}
