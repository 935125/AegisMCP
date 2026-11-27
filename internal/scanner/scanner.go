// Package scanner implements the deterministic, bounded DLP content scanner.
package scanner

import (
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"math"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
)

// ---- Detection Types -------------------------------------------------------

// DetectionType classifies the kind of sensitive content found.
type DetectionType string

const (
	DetectionRegisteredSecret  DetectionType = "REGISTERED_SECRET"
	DetectionKnownPattern      DetectionType = "KNOWN_CREDENTIAL_PATTERN"
	DetectionHighEntropy       DetectionType = "HIGH_ENTROPY_TOKEN"
	DetectionUnknown           DetectionType = "UNKNOWN_CONTENT"
)

// ScanResult is the outcome of a DLP scan.
type ScanResult struct {
	Blocked         bool
	DetectionType   DetectionType
	RedactedEvidence string   // e.g. "ghp_***...*** (10 chars redacted)"
	Reason          string
}

// ---- Known Credential Patterns --------------------------------------------

var knownPatterns = []*regexp.Regexp{
	// GitHub personal access tokens (classic)
	regexp.MustCompile(`ghp_[A-Za-z0-9]{36}`),
	// GitHub fine-grained PATs
	regexp.MustCompile(`github_pat_[A-Za-z0-9_]{82}`),
	// GitHub OAuth/App tokens
	regexp.MustCompile(`gho_[A-Za-z0-9]{36}`),
	regexp.MustCompile(`ghs_[A-Za-z0-9]{36}`),
	regexp.MustCompile(`ghr_[A-Za-z0-9]{36}`),
	// AWS Access Key IDs
	regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
	// Slack tokens
	regexp.MustCompile(`xox[baprs]-[A-Za-z0-9\-]+`),
	// Private key headers
	regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
	// Bearer authorization header values
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}`),
}

// ---- Benign Patterns (suppress false positives) ---------------------------

var benignPatterns = []*regexp.Regexp{
	// UUIDs (8-4-4-4-12 hex)
	regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`),
	// 40-char hex (Git SHA-1)
	regexp.MustCompile(`(?i)^[0-9a-f]{40}$`),
	// 64-char hex (SHA-256)
	regexp.MustCompile(`(?i)^[0-9a-f]{64}$`),
	// npm package hash (sha512-base64)
	regexp.MustCompile(`sha(?:256|384|512)-[A-Za-z0-9+/]+=*`),
}

// ---- Entropy Analysis -------------------------------------------------------

const (
	entropyThreshold = 4.5    // bits/character — above this triggers high-entropy alert
	minTokenLength   = 20     // only check tokens longer than this
	maxTokenLength   = 512    // ignore huge blobs (not a secret)
)

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	for _, r := range s {
		freq[r]++
	}
	entropy := 0.0
	total := float64(len([]rune(s)))
	for _, count := range freq {
		p := count / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func isBenign(token string) bool {
	for _, p := range benignPatterns {
		if p.MatchString(token) {
			return true
		}
	}
	return false
}

// ---- Registered Secret Registry -------------------------------------------

// Registry holds normalized representations of vault secrets for comparison.
// Actual plaintext secret values are NEVER logged or returned.
type Registry struct {
	mu      sync.RWMutex
	secrets [][]byte // normalized tokens for constant-time comparison
}

// Register adds a secret's normalized value to the scan registry.
// secretValue should be the raw vault secret — it is stored in memory only.
func (r *Registry) Register(secretValue string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.secrets = append(r.secrets, []byte(strings.TrimSpace(secretValue)))
}

// matchesRegistered reports whether payload contains any registered secret
// using constant-time comparison to avoid timing-based oracle attacks.
func (r *Registry) matchesRegistered(payload string) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	pb := []byte(payload)
	for _, sec := range r.secrets {
		if len(sec) == 0 {
			continue
		}
		// Slide a window of len(sec) through pb.
		for i := 0; i+len(sec) <= len(pb); i++ {
			if subtle.ConstantTimeCompare(pb[i:i+len(sec)], sec) == 1 {
				return true
			}
		}
	}
	return false
}

// ---- Scanner ---------------------------------------------------------------

// Config controls scanner behavior.
type Config struct {
	MaxPayloadBytes int64
	MaxDecodeDepth  int
	MaxDecodeBytes  int
	ScanTimeout     time.Duration
}

// DefaultConfig returns secure scan configuration.
func DefaultConfig() *Config {
	return &Config{
		MaxPayloadBytes: 1 * 1024 * 1024, // 1 MiB
		MaxDecodeDepth:  2,
		MaxDecodeBytes:  2 * 1024 * 1024, // 2 MiB cumulative decode budget
		ScanTimeout:     100 * time.Millisecond,
	}
}

// Scanner performs bounded deterministic DLP scanning.
type Scanner struct {
	cfg      *Config
	registry *Registry
}

// NewScanner creates a Scanner with the given config and secret registry.
func NewScanner(cfg *Config, reg *Registry) *Scanner {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if reg == nil {
		reg = &Registry{}
	}
	return &Scanner{cfg: cfg, registry: reg}
}

// Scan inspects a payload string for sensitive data.
// Never stores or returns actual secret values — only redacted evidence.
func (s *Scanner) Scan(payload string) ScanResult {
	if int64(len(payload)) > s.cfg.MaxPayloadBytes {
		return ScanResult{
			Blocked:          true,
			DetectionType:    DetectionUnknown,
			RedactedEvidence: fmt.Sprintf("[payload size %d exceeds limit %d]", len(payload), s.cfg.MaxPayloadBytes),
			Reason:           "Payload exceeds maximum allowed size for DLP inspection.",
		}
	}

	done := make(chan ScanResult, 1)
	go func() {
		done <- s.scanInternal(payload, s.cfg.MaxDecodeDepth, s.cfg.MaxDecodeBytes)
	}()
	select {
	case result := <-done:
		return result
	case <-time.After(s.cfg.ScanTimeout):
		return ScanResult{
			Blocked:         true,
			DetectionType:   DetectionUnknown,
			RedactedEvidence: "[scan timed out]",
			Reason:          "DLP scan exceeded time limit — payload rejected in protected mode.",
		}
	}
}

func (s *Scanner) scanInternal(payload string, depthLeft int, bytesLeft int) ScanResult {
	// 1. Registered secret match (exact, in original payload).
	if s.registry.matchesRegistered(payload) {
		return ScanResult{
			Blocked:          true,
			DetectionType:    DetectionRegisteredSecret,
			RedactedEvidence: redact(payload, 8),
			Reason:           "Payload contains a value matching a registered vault secret.",
		}
	}

	// 2. Known credential pattern match.
	for _, pat := range knownPatterns {
		if loc := pat.FindStringIndex(payload); loc != nil {
			matched := payload[loc[0]:loc[1]]
			patStr := pat.String()
			if len(patStr) > 30 {
				patStr = patStr[:30]
			}
			return ScanResult{
				Blocked:          true,
				DetectionType:    DetectionKnownPattern,
				RedactedEvidence: redact(matched, 6),
				Reason:           fmt.Sprintf("Payload matches known credential pattern: %s...", patStr),
			}
		}
	}

	// 3. High-entropy token analysis — split on common delimiters.
	for _, token := range tokenize(payload) {
		if len(token) < minTokenLength || len(token) > maxTokenLength {
			continue
		}
		if !isPrintableASCII(token) {
			continue
		}
		if isBenign(token) {
			continue
		}
		e := shannonEntropy(token)
		if e >= entropyThreshold {
			return ScanResult{
				Blocked:          true,
				DetectionType:    DetectionHighEntropy,
				RedactedEvidence: redact(token, 6),
				Reason:           fmt.Sprintf("High-entropy token detected (entropy=%.2f, threshold=%.2f).", e, entropyThreshold),
			}
		}
	}

	// 4. Bounded Base64 / URL decoding (recursive).
	if depthLeft > 0 {
		if decoded, ok := tryBase64Decode(payload, bytesLeft); ok {
			bytesLeft -= len(decoded)
			if result := s.scanInternal(decoded, depthLeft-1, bytesLeft); result.Blocked {
				return result
			}
		}
		if decoded, ok := tryURLDecode(payload); ok {
			if result := s.scanInternal(decoded, depthLeft-1, bytesLeft); result.Blocked {
				return result
			}
		}
	}

	return ScanResult{Blocked: false}
}

// ---- Helpers ---------------------------------------------------------------

func redact(s string, keepChars int) string {
	runes := []rune(s)
	if len(runes) <= keepChars*2 {
		return strings.Repeat("*", len(runes))
	}
	prefix := string(runes[:keepChars])
	return fmt.Sprintf("%s***[%d chars redacted]", prefix, len(runes)-keepChars)
}

func tokenize(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return unicode.IsSpace(r) || r == ',' || r == ';' || r == '"' || r == '\'' ||
			r == '{' || r == '}' || r == '[' || r == ']' || r == ':' || r == '='
	})
}

func isPrintableASCII(s string) bool {
	for _, r := range s {
		if r > 127 || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func tryBase64Decode(s string, maxBytes int) (string, bool) {
	s = strings.TrimSpace(s)
	for _, enc := range [](*base64.Encoding){base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		decoded, err := enc.DecodeString(s)
		if err == nil && len(decoded) > 0 {
			if len(decoded) > maxBytes {
				return "", false // exceed budget
			}
			if isPrintableASCII(string(decoded)) {
				return string(decoded), true
			}
		}
	}
	return "", false
}

func tryURLDecode(s string) (string, bool) {
	decoded, err := url.QueryUnescape(s)
	if err == nil && decoded != s {
		return decoded, true
	}
	return "", false
}
