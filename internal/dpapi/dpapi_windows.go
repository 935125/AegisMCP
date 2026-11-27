// Package dpapi provides Windows Data Protection API (DPAPI) wrappers
// for CURRENT_USER-scoped symmetric encryption of credential values.
//
// SECURITY: These functions encrypt/decrypt using the Windows user's
// session key material. They protect credentials at rest on disk and
// against other Windows user accounts. A malicious native process running
// under the SAME user account shares the same DPAPI scope.
// See docs/SECURITY_BOUNDARIES.md for the full scope discussion.

//go:build windows

package dpapi

import (
	"encoding/base64"
	"fmt"
	"syscall"
	"unsafe"
)

var (
	crypt32           = syscall.NewLazyDLL("crypt32.dll")
	kernel32          = syscall.NewLazyDLL("kernel32.dll")
	cryptProtectData   = crypt32.NewProc("CryptProtectData")
	cryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	localFree          = kernel32.NewProc("LocalFree")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func newBlob(data []byte) *dataBlob {
	if len(data) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(data)),
		pbData: &data[0],
	}
}

func (b *dataBlob) toSlice() []byte {
	if b.pbData == nil || b.cbData == 0 {
		return nil
	}
	return (*[1 << 28]byte)(unsafe.Pointer(b.pbData))[:b.cbData:b.cbData]
}

const (
	cryptProtectUiForbidden = 0x1
)

// Encrypt encrypts plaintext using DPAPI (CURRENT_USER scope) and returns
// the ciphertext as a base64-encoded string suitable for storage.
func Encrypt(plaintext []byte) (string, error) {
	in := newBlob(plaintext)
	var out dataBlob
	r, _, err := cryptProtectData.Call(
		uintptr(unsafe.Pointer(in)),
		0, 0, 0, 0,
		uintptr(cryptProtectUiForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return "", fmt.Errorf("dpapi: CryptProtectData failed: %w", err)
	}
	defer localFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	ciphertext := make([]byte, out.cbData)
	copy(ciphertext, out.toSlice())
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// Decrypt decrypts a DPAPI-encrypted base64 string and returns the plaintext.
func Decrypt(ciphertextB64 string) ([]byte, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(ciphertextB64)
	if err != nil {
		return nil, fmt.Errorf("dpapi: base64 decode failed: %w", err)
	}
	in := newBlob(ciphertext)
	var out dataBlob
	r, _, err := cryptUnprotectData.Call(
		uintptr(unsafe.Pointer(in)),
		0, 0, 0, 0,
		uintptr(cryptProtectUiForbidden),
		uintptr(unsafe.Pointer(&out)),
	)
	if r == 0 {
		return nil, fmt.Errorf("dpapi: CryptUnprotectData failed: %w", err)
	}
	defer localFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	plaintext := make([]byte, out.cbData)
	copy(plaintext, out.toSlice())
	return plaintext, nil
}
