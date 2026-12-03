// Package scanner implements the deterministic, bounded DLP content scanner.
package scanner

import (
	"fmt"
	"math"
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
	DetectionRegisteredSecret DetectionType = "REGISTERED_SECRET"
	DetectionCanarySecret     DetectionType = "CANARY_SECRET_LEAKAGE"
	DetectionKnownPattern     DetectionType = "KNOWN_CREDENTIAL_PATTERN"
	DetectionHighEntropy      DetectionType = "HIGH_ENTROPY_TOKEN"
	DetectionUnknown          DetectionType = "UNKNOWN_CONTENT"
)

// ScanResult is the outcome of a DLP scan.
type ScanResult struct {
	Blocked          bool
	DetectionType    DetectionType
	RedactedEvidence string // fixed marker; never a credential fragment
	Reason           string
}

// ---- Known Credential Patterns --------------------------------------------

var knownPatterns = []*regexp.Regexp{
	// Aegis-owned reserved canary format. Registered exact matching still takes
	// precedence; unregistered canary markers must not rely on entropy alone.
	regexp.MustCompile(`aegis_canary_[0-9a-f]{32}`),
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
	// Stripe API Keys (Live, Test, Restricted)
	regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}`),
	// Google Cloud API Keys
	regexp.MustCompile(`AIzaSy[A-Za-z0-9_-]{33}`),
	// GitLab Personal Access Tokens
	regexp.MustCompile(`glpat-[A-Za-z0-9_-]{20,}`),
	// SendGrid API Keys
	regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`),
	// Postman API Tokens
	regexp.MustCompile(`PMAK-[A-Za-z0-9]{24}-[A-Za-z0-9]{28}`),
	// Private key headers
	regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`),
	// Bearer authorization header values
	regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}`),
}

// A regexp with no literal prefix scans every byte using the RE2 state
// machine. Use necessary literals as cheap prefilters; the original regexp
// remains the authority and still runs for every possible matching input.
var knownPatternPrefixes = func() []string {
	prefixes := make([]string, len(knownPatterns))
	for i, pattern := range knownPatterns {
		prefixes[i], _ = pattern.LiteralPrefix()
	}
	return prefixes
}()

func mayMatchKnownPattern(index int, payload string) bool {
	if prefix := knownPatternPrefixes[index]; prefix != "" {
		return strings.Contains(payload, prefix)
	}
	switch knownPatterns[index].String() {
	case `(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{24,}`:
		return strings.Contains(payload, "sk_") || strings.Contains(payload, "rk_")
	case `(?i)bearer\s+[A-Za-z0-9\-._~+/]{20,}`:
		// EqualFold preserves the regexp's Unicode simple-fold semantics without
		// allocating a lowercased copy of each large document.
		for start := 0; start+len("bearer") <= len(payload); {
			offset := strings.IndexAny(payload[start:], "bB")
			if offset < 0 {
				break
			}
			i := start + offset
			if i+len("bearer") <= len(payload) && strings.EqualFold(payload[i:i+len("bearer")], "bearer") {
				return true
			}
			start = i + 1
		}
		return false
	default:
		// A new expression without a known prefilter always gets full inspection.
		return true
	}
}

// ---- Benign Patterns (suppress false positives) ---------------------------

var benignPatterns = []*regexp.Regexp{
	// UUIDs (8-4-4-4-12 hex)
	regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`),
	// 40-char hex (Git SHA-1)
	regexp.MustCompile(`(?i)^[0-9a-f]{40}$`),
	// 64-char hex (SHA-256)
	regexp.MustCompile(`(?i)^[0-9a-f]{64}$`),
	// npm package hash (sha512-base64)
	regexp.MustCompile(`^sha(?:256|384|512)-[A-Za-z0-9+/]+=*$`),
}

// ---- Entropy Analysis -------------------------------------------------------

const (
	entropyThreshold = 4.5 // bits/character â€” above this triggers high-entropy alert
	minTokenLength   = 20  // only check tokens longer than this
	maxTokenLength   = 512 // entropy heuristic only; signatures/exact matches still cover larger values
)

func shannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	// Entropy is only applied after printable ASCII validation. A fixed table
	// avoids a heap-allocated rune map for every repeated business identifier.
	var freq [256]uint16
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	entropy := 0.0
	total := float64(len(s))
	for _, count := range freq {
		if count > 0 {
			p := float64(count) / total
			entropy -= p * math.Log2(p)
		}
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

// CanaryLeakFinding describes a detected canary leakage in audited content.
type CanaryLeakFinding struct {
	Index   int    `json:"index"`
	Snippet string `json:"snippet"`
}

// Registry holds exact byte representations of vault secrets for comparison.
// Actual plaintext secret values are NEVER logged or returned.
type Registry struct {
	mu       sync.RWMutex
	secrets  [][]byte // exact bytes; never emitted as evidence
	canaries map[string]struct{}
	bytes    int
	invalid  bool
	version  uint64
}

// Register adds a secret's exact value to the bounded scan registry.
// secretValue should be the raw vault secret — it is stored in memory only.
func (r *Registry) Register(secretValue string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.canaries == nil {
		r.canaries = make(map[string]struct{})
	}
	if secretValue == "" || len(secretValue) > 64*1024 {
		r.invalid = true
		return fmt.Errorf("scanner: invalid registered secret size")
	}
	for _, existing := range r.secrets {
		if string(existing) == secretValue {
			return nil
		}
	}
	if len(r.secrets) >= 1024 || r.bytes+len(secretValue) > 1024*1024 {
		r.invalid = true
		return fmt.Errorf("scanner: secret registry capacity exceeded")
	}
	r.secrets = append(r.secrets, []byte(secretValue))
	r.bytes += len(secretValue)
	r.version++
	return nil
}

// RegisterCanary enrolls a canary token into the registry for specialized leak auditing.
func (r *Registry) RegisterCanary(canaryValue string) error {
	if err := r.Register(canaryValue); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.canaries[canaryValue] = struct{}{}
	return nil
}

// AuditCanaryLeakage scans an array of text snippets (such as logs, errors, tool outputs)
// and returns any detected canary leakage.
func (r *Registry) AuditCanaryLeakage(corpus []string) []CanaryLeakFinding {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var findings []CanaryLeakFinding
	for i, item := range corpus {
		for canary := range r.canaries {
			if strings.Contains(item, canary) {
				findings = append(findings, CanaryLeakFinding{
					Index:   i,
					Snippet: "[CANARY LEAK DETECTED]",
				})
				break
			}
		}
	}
	return findings
}

// matchesRegistered checks exact byte substrings without returning matched bytes.
// Returns (matched bool, isCanary bool, complete bool).
func (r *Registry) matchesRegistered(payload string, state *scanState) (bool, bool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.invalid || r.version != state.registryVersion {
		return false, false, false
	}
	for _, sec := range r.secrets {
		if !state.charge(len(payload)) {
			return false, false, false
		}
		if strings.Contains(payload, string(sec)) {
			_, isCanary := r.canaries[string(sec)]
			return true, isCanary, true
		}
	}
	return false, false, true
}

// ---- Scanner ---------------------------------------------------------------

// Config controls scanner behavior.
type Config struct {
	MaxPayloadBytes int64
	MaxDecodeDepth  int
	MaxDecodeBytes  int
	ScanTimeout     time.Duration
	MaxWorkBytes    int64
}

// DefaultConfig returns secure scan configuration.
func DefaultConfig() *Config {
	return &Config{
		MaxPayloadBytes: 1 * 1024 * 1024, // 1 MiB
		MaxDecodeDepth:  2,
		MaxDecodeBytes:  2 * 1024 * 1024, // 2 MiB cumulative decode budget
		ScanTimeout:     100 * time.Millisecond,
		MaxWorkBytes:    64 * 1024 * 1024,
	}
}

// Scanner performs bounded deterministic DLP scanning.
type Scanner struct {
	// Production always uses time.Now. Package tests can control elapsed time
	// without making race-instrumentation overhead a functional assertion.
	now           func() time.Time
	cfg           *Config
	registry      *Registry
	invalidConfig bool
}

// NewScanner creates a Scanner with the given config and secret registry.
func NewScanner(cfg *Config, reg *Registry) *Scanner {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if reg == nil {
		reg = &Registry{}
	}
	copy := *cfg
	if copy.MaxWorkBytes == 0 {
		copy.MaxWorkBytes = 64 * 1024 * 1024
	}
	// Sub-millisecond wall deadlines are unsupported across Windows clock
	// resolutions. Refuse them rather than advertise a precision we cannot enforce.
	invalid := copy.MaxPayloadBytes <= 0 || copy.MaxPayloadBytes > 8*1024*1024 || copy.MaxDecodeDepth < 0 || copy.MaxDecodeDepth > 8 || copy.MaxDecodeBytes <= 0 || copy.MaxDecodeBytes > 16*1024*1024 || copy.ScanTimeout < time.Millisecond || copy.ScanTimeout > 5*time.Second || copy.MaxWorkBytes <= 0 || copy.MaxWorkBytes > 128*1024*1024
	return &Scanner{cfg: &copy, registry: reg, invalidConfig: invalid, now: time.Now}
}

// ---- Helpers ---------------------------------------------------------------

// forEachToken visits slices of the original payload without allocating a
// potentially enormous []string for large payloads and concurrent requests.
func forEachToken(s string, visit func(string) bool) bool {
	start := -1
	for index, r := range s {
		delimiter := unicode.IsSpace(r) || r == ',' || r == ';' || r == '"' || r == '\'' || r == '{' || r == '}' || r == '[' || r == ']' || r == ':' || r == '='
		if delimiter {
			if start >= 0 && !visit(s[start:index]) {
				return false
			}
			start = -1
		} else if start < 0 {
			start = index
		}
	}
	return start < 0 || visit(s[start:])
}

func isPrintableASCII(s string) bool {
	for _, r := range s {
		if r > 127 || !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}
