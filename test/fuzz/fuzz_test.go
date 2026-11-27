package fuzz_test

import (
	"strings"
	"testing"

	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/scanner"
)

func FuzzPolicyParse(f *testing.F) {
	f.Add([]byte("version: 1\ndefault: deny\ncapabilities: []\n"))
	f.Add([]byte("invalid: yaml: : :"))
	f.Add([]byte("version: 0\ndefault: allow\n"))
	f.Add([]byte("version: 1\ndefault: deny\ncapabilities:\n  - id: test\n    actions: [a]\n"))

	f.Fuzz(func(t *testing.T, data []byte) {
		// Ensure parse never panics on arbitrary malformed bytes
		_, _ = policy.Parse(data)
	})
}

func FuzzScannerInspection(f *testing.F) {
	f.Add("normal benign text")
	f.Add("ghp_123456789012345678901234567890123456")
	f.Add("Z2hwXzEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Ng==")
	f.Add("{\"token\":\"AKIAIOSFODNN7EXAMPLE\"}")
	f.Add(strings.Repeat("%20", 100))

	s := scanner.NewScanner(scanner.DefaultConfig(), nil)

	f.Fuzz(func(t *testing.T, payload string) {
		// Ensure scanner never panics on arbitrary string payloads
		_ = s.Scan(payload)
	})
}
