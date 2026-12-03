//go:build !windows

package main

import "io"

func consoleCredential(io.Reader) ([]byte, bool, error) { return nil, false, nil }
