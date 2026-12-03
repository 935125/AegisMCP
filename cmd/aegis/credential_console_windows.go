//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/sys/windows"
)

// The offline human CLI alone calls this helper. Redirected test input keeps
// its bounded stdin path. Console values never enter argv or an environment.
func consoleCredential(input io.Reader) (raw []byte, handled bool, err error) {
	file, ok := input.(*os.File)
	if !ok || file != os.Stdin {
		return nil, false, nil
	}
	handle := windows.Handle(file.Fd())
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil {
		return nil, false, nil
	}
	if windows.SetConsoleMode(handle, (mode|windows.ENABLE_LINE_INPUT)&^windows.ENABLE_ECHO_INPUT) != nil {
		return nil, true, fmt.Errorf("cannot disable console echo; credential entry refused")
	}
	defer func() {
		fmt.Fprintln(os.Stderr)
		if windows.SetConsoleMode(handle, mode) != nil {
			clear(raw)
			raw = nil
			err = fmt.Errorf("console mode restoration failed")
		}
	}()
	fmt.Fprint(os.Stderr, "Credential (hidden input): ")
	buffer := make([]uint16, (64<<10)+1)
	defer clear(buffer)
	var count uint32
	if windows.ReadConsole(handle, &buffer[0], uint32(len(buffer)), &count, nil) != nil || count == 0 || count >= uint32(len(buffer)) {
		return nil, true, fmt.Errorf("credential input unavailable or exceeds limit")
	}
	runes := utf16.Decode(buffer[:count])
	defer clear(runes)
	for _, ch := range runes {
		raw = utf8.AppendRune(raw, ch)
	}
	if len(raw) > (64<<10)+2 {
		clear(raw)
		return nil, true, fmt.Errorf("credential input exceeds limit")
	}
	return raw, true, nil
}
