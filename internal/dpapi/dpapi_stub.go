// dpapi_stub.go — non-Windows stub so the package compiles cross-platform.
//go:build !windows

package dpapi
import (
	"fmt"
)

// Encrypt on non-Windows returns an error — DPAPI requires Windows.
func Encrypt(plaintext []byte) (string, error) {
	return "", fmt.Errorf("dpapi: DPAPI not available on this platform")
}

// Decrypt on non-Windows returns an error — DPAPI requires Windows.
func Decrypt(ciphertextB64 string) ([]byte, error) {
	return nil, fmt.Errorf("dpapi: DPAPI not available on this platform")
}
