// Package scanner_test contains DLP scanner tests including benign corpus
// false-positive measurement and secret detection tests.
package scanner_test

import (
	"strings"
	"testing"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

func newScanner(reg *scanner.Registry) *scanner.Scanner {
	return scanner.NewScanner(scanner.DefaultConfig(), reg)
}

// ---- Secret Detection (True Positives) -------

func TestDetectsGitHubClassicToken(t *testing.T) {
	s := newScanner(nil)
	payload := `{"body":"token: ghp_abcdefghijklmnopqrstuvwxyz123456789ABC"}`
	result := s.Scan(payload)
	if !result.Blocked {
		t.Errorf("expected BLOCKED for GitHub classic token, got clear")
	}
	if result.DetectionType != scanner.DetectionKnownPattern {
		t.Errorf("expected KNOWN_CREDENTIAL_PATTERN, got %s", result.DetectionType)
	}
	// Verify the actual secret is not in the evidence.
	if strings.Contains(result.RedactedEvidence, "ghp_abcdefghijklmnopqrstuvwxyz") {
		t.Error("full token value appeared in evidence — redaction failed")
	}
}

func TestDetectsPEMPrivateKey(t *testing.T) {
	s := newScanner(nil)
	payload := "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQ..."
	result := s.Scan(payload)
	if !result.Blocked {
		t.Errorf("expected BLOCKED for PEM private key, got clear")
	}
}

func TestDetectsRegisteredSecret(t *testing.T) {
	reg := &scanner.Registry{}
	reg.Register("my-super-secret-api-key-12345")
	s := newScanner(reg)
	payload := `{"Authorization":"my-super-secret-api-key-12345"}`
	result := s.Scan(payload)
	if !result.Blocked {
		t.Error("expected BLOCKED for registered secret")
	}
	if result.DetectionType != scanner.DetectionRegisteredSecret {
		t.Errorf("expected REGISTERED_SECRET, got %s", result.DetectionType)
	}
	if strings.Contains(result.RedactedEvidence, "my-super-secret") {
		t.Error("registered secret value appeared in evidence — redaction failed")
	}
}

func TestDetectsBase64EncodedToken(t *testing.T) {
	import64 := "Z2hwX2FiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6QUJDREVGR0hJSg==" // base64 of ghp_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ
	reg := &scanner.Registry{}
	s := newScanner(reg)
	result := s.Scan(import64)
	if !result.Blocked {
		t.Errorf("expected BLOCKED for base64-encoded GitHub token, got clear (evidence: %s)", result.RedactedEvidence)
	}
}

// ---- Benign Corpus (False Positive Measurement) -------

func TestBenignUUID(t *testing.T) {
	s := newScanner(nil)
	result := s.Scan(`{"request_id":"550e8400-e29b-41d4-a716-446655440000"}`)
	if result.Blocked {
		t.Errorf("false positive: UUID should not be blocked (reason: %s)", result.Reason)
	}
}

func TestBenignGitSHA(t *testing.T) {
	s := newScanner(nil)
	result := s.Scan(`{"commit":"a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"}`)
	if result.Blocked {
		t.Errorf("false positive: 40-char Git SHA should not be blocked (reason: %s)", result.Reason)
	}
}

func TestBenignSHA256Hash(t *testing.T) {
	s := newScanner(nil)
	result := s.Scan(`{"hash":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}`)
	if result.Blocked {
		t.Errorf("false positive: SHA-256 hash should not be blocked (reason: %s)", result.Reason)
	}
}

func TestBenignNpmIntegrityHash(t *testing.T) {
	s := newScanner(nil)
	result := s.Scan(`"integrity":"sha512-abc123+/defghij="`  )
	if result.Blocked {
		t.Errorf("false positive: npm integrity hash should not be blocked (reason: %s)", result.Reason)
	}
}

func TestBenignSourceCode(t *testing.T) {
	s := newScanner(nil)
	code := `func main() { fmt.Println("Hello, AegisMCP!") }`
	result := s.Scan(code)
	if result.Blocked {
		t.Errorf("false positive: source code should not be blocked (reason: %s)", result.Reason)
	}
}

// ---- Bounded Scan Behavior -------

func TestOversizedPayloadRejected(t *testing.T) {
	cfg := scanner.DefaultConfig()
	cfg.MaxPayloadBytes = 100
	s := scanner.NewScanner(cfg, nil)
	payload := strings.Repeat("a", 101)
	result := s.Scan(payload)
	if !result.Blocked {
		t.Error("expected BLOCKED for oversized payload")
	}
}
