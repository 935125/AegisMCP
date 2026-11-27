//go:build windows

package instance

import (
	"golang.org/x/sys/windows"
)

func acquireFile(path string) (func() error, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	// Sharing mode zero makes the file handle exclusive across processes and
	// prevents replacement while held. OPEN_ALWAYS preserves stale lock files:
	// it is the kernel handle, not file existence or a PID, that grants ownership.
	handle, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return func() error { return windows.CloseHandle(handle) }, nil
}
