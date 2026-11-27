// dpapi_stub.go — non-Windows stub so the package compiles cross-platform.
//go:build !windows

package dpapi
import (
	"encoding/base64"
	"fmt"
)

// Encrypt on non-Windows returns an error — DPAPI requires Windows.
func Encrypt(plaintext []byte) (string, error) {
	// Stub: encode without real encryption for non-Windows builds.
	// Production builds on Windows use the real DPAPI implementation.
	return base64.StdEncoding.EncodeToString(plaintext), fmt.Errorf("dpapi: DPAPI not available on this platform; use the in-memory vault for testing")
}

// Decrypt on non-Windows returns an error — DPAPI requires Windows.
func Decrypt(ciphertextB64 string) ([]byte, error) {
	decoded, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("dpapi: base64 decode: %w", err)
	}
	return decoded, fmt.Errorf("dpapi: DPAPI not available on this platform; use the in-memory vault for testing")
}
