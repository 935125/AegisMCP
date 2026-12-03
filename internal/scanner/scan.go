package scanner

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// Scanning is synchronous: timeout cannot abandon a goroutine holding secrets
// or consuming CPU. Deadlines are cooperative between bounded operations, not
// a hard real-time scheduling guarantee. All nested decoders share one budget.
type scanState struct {
	now             func() time.Time
	deadline        time.Time
	work            int64
	decoded         int
	nodes           int
	registryVersion uint64
	checked         map[string]uint8
}

const (
	checkedEntropy uint8 = 1 << iota
	checkedBase64
	maxCachedCandidates = 4096
)

func (s *scanState) remember(candidate string, flag uint8) {
	if _, exists := s.checked[candidate]; exists || len(s.checked) < maxCachedCandidates {
		s.checked[candidate] |= flag
	}
}

func (s *scanState) charge(n int) bool {
	s.work -= int64(n)
	return s.work >= 0 && s.now().Before(s.deadline)
}

func unknown(reason string) ScanResult {
	return ScanResult{Blocked: true, DetectionType: DetectionUnknown, RedactedEvidence: "[content redacted]", Reason: reason}
}

func sensitive(kind DetectionType, reason string) ScanResult {
	return ScanResult{Blocked: true, DetectionType: kind, RedactedEvidence: "[sensitive content redacted]", Reason: reason}
}

// Scan supports bounded UTF-8 text, JSON string values and keys, URL escaping,
// and standard/URL-safe Base64 tokens. Unsupported binary content is rejected.
// It never returns a matched credential or a revealing prefix in evidence.
func (s *Scanner) Scan(payload string) ScanResult {
	if s.invalidConfig {
		return unknown("DLP configuration is invalid; inspection unavailable.")
	}
	if int64(len(payload)) > s.cfg.MaxPayloadBytes || !utf8.ValidString(payload) || !printableText(payload) {
		return unknown("Payload is oversized or is not supported UTF-8 text.")
	}
	s.registry.mu.RLock()
	version, healthy := s.registry.version, !s.registry.invalid
	s.registry.mu.RUnlock()
	if !healthy {
		return unknown("DLP registry is unavailable.")
	}
	state := &scanState{now: s.now, deadline: s.now().Add(s.cfg.ScanTimeout), work: s.cfg.MaxWorkBytes, decoded: s.cfg.MaxDecodeBytes, registryVersion: version, checked: make(map[string]uint8, 64)}
	result := s.scanPayload(payload, s.cfg.MaxDecodeDepth, state)
	s.registry.mu.RLock()
	unchanged := !s.registry.invalid && s.registry.version == state.registryVersion
	s.registry.mu.RUnlock()
	if !result.Blocked && !unchanged {
		return unknown("DLP registry changed during inspection; retry against current state.")
	}
	return result
}

func (s *Scanner) scanPayload(payload string, depth int, state *scanState) ScanResult {
	state.nodes++
	if state.nodes > 4096 || !state.charge(len(payload)) {
		return unknown("DLP inspection budget exceeded; payload rejected.")
	}
	if match, isCanary, complete := s.registry.matchesRegistered(payload, state); !complete {
		return unknown("DLP registry or inspection budget is unavailable.")
	} else if match {
		if isCanary {
			return sensitive(DetectionCanarySecret, "Payload contains an injected canary secret (CANARY_LEAKAGE).")
		}
		return sensitive(DetectionRegisteredSecret, "Payload contains a value matching a registered vault secret.")
	}
	for index, pattern := range knownPatterns {
		if !state.charge(len(payload)) {
			return unknown("DLP inspection budget exceeded; payload rejected.")
		}
		if mayMatchKnownPattern(index, payload) {
			if !state.charge(len(payload)) {
				return unknown("DLP inspection budget exceeded; payload rejected.")
			}
			if !pattern.MatchString(payload) {
				continue
			}
			return sensitive(DetectionKnownPattern, "Payload matches a known credential signature.")
		}
	}
	if !state.charge(len(payload)) {
		return unknown("DLP inspection budget exceeded; payload rejected.")
	}
	var tokenResult ScanResult
	index := 0
	if !forEachToken(payload, func(token string) bool {
		index++
		if index%64 == 0 && !state.charge(0) {
			tokenResult = unknown("DLP inspection deadline exceeded; payload rejected.")
			return false
		}
		if len(token) >= minTokenLength && len(token) <= maxTokenLength && state.checked[token]&checkedEntropy == 0 {
			if isPrintableASCII(token) && !isBenign(token) {
				if entropy := shannonEntropy(token); entropy >= entropyThreshold {
					tokenResult = sensitive(DetectionHighEntropy, fmt.Sprintf("High-entropy token detected (entropy=%.2f).", entropy))
					return false
				}
			}
			state.remember(token, checkedEntropy)
		}
		return true
	}) {
		return tokenResult
	}
	// Inspect JSON keys as well as values. Decoder.Token unescapes JSON Unicode
	// and slash escapes, while an explicit nesting limit bounds parser traversal.
	if json.Valid([]byte(payload)) {
		decoder := json.NewDecoder(strings.NewReader(payload))
		nesting := 0
		type container struct{ object, key bool }
		var containers []container
		var values strings.Builder
		stringValues := 0
		for {
			if !state.charge(1) {
				return unknown("DLP JSON inspection budget exceeded.")
			}
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return unknown("DLP JSON decoding failed.")
			}
			if delimiter, ok := token.(json.Delim); ok {
				if delimiter == '{' || delimiter == '[' {
					if len(containers) > 0 && containers[len(containers)-1].object {
						containers[len(containers)-1].key = true
					}
					containers = append(containers, container{object: delimiter == '{', key: delimiter == '{'})
					nesting++
				} else {
					containers = containers[:len(containers)-1]
					nesting--
				}
				if nesting > 32 {
					return unknown("DLP JSON nesting limit exceeded.")
				}
			}
			if text, ok := token.(string); ok {
				isKey := len(containers) > 0 && containers[len(containers)-1].object && containers[len(containers)-1].key
				if !isKey {
					values.WriteString(text)
					stringValues++
				}
				if len(containers) > 0 && containers[len(containers)-1].object {
					containers[len(containers)-1].key = !isKey
				}
				if result := s.scanDecoded(text, depth, state); result.Blocked {
					return result
				}
			} else if _, delimiter := token.(json.Delim); !delimiter && len(containers) > 0 && containers[len(containers)-1].object {
				containers[len(containers)-1].key = true
			}
		}
		// An external consumer can concatenate JSON string values. Inspect their
		// document-order concatenation for complete registered secrets as well as
		// each field independently. This is bounded to this payload; it neither
		// invents semantic lineage nor claims cross-request fragment tracking.
		if stringValues > 1 {
			if match, canary, complete := s.registry.matchesRegistered(values.String(), state); !complete {
				return unknown("DLP structured-value inspection budget exceeded.")
			} else if match {
				if canary {
					return sensitive(DetectionCanarySecret, "Structured values contain a registered canary secret.")
				}
				return sensitive(DetectionRegisteredSecret, "Structured values reconstruct a registered vault secret.")
			}
		}
	}
	decodeURL := strings.Contains(payload, "%")
	if !decodeURL && strings.Contains(payload, "+") {
		if parsed, err := url.ParseRequestURI(payload); err == nil && parsed.RawQuery != "" {
			decodeURL = true
		}
	}
	if decodeURL {
		if !state.charge(len(payload)) {
			return unknown("DLP URL inspection budget exceeded.")
		}
		decoded, err := url.QueryUnescape(payload)
		if err == nil && decoded != payload {
			if result := s.scanDecoded(decoded, depth, state); result.Blocked {
				return result
			}
		}
	}
	// Base64 may occur in individual structured fields, headers or query values,
	// rather than occupying the complete payload. Delimiter splitting preserves
	// '-'/'_' URL-safe characters and '+'/'/' standard encoding characters.
	if !state.charge(len(payload)) {
		return unknown("DLP token traversal budget exceeded.")
	}
	index = 0
	if !forEachToken(payload, func(candidate string) bool {
		index++
		if index%64 == 0 && !state.charge(0) {
			tokenResult = unknown("DLP decoding deadline exceeded.")
			return false
		}
		tokenResult = s.scanBase64Candidate(candidate, depth, state)
		return !tokenResult.Blocked
	}) {
		return tokenResult
	}
	if result := s.scanBase64Candidate(strings.TrimSpace(payload), depth, state); result.Blocked {
		return result
	}
	if !state.charge(0) {
		return unknown("DLP inspection deadline exceeded.")
	}
	return ScanResult{}
}

func (s *Scanner) scanDecoded(decoded string, depth int, state *scanState) ScanResult {
	if depth <= 0 || len(decoded) > state.decoded || !utf8.ValidString(decoded) {
		return unknown("DLP cumulative decode depth or size limit exceeded.")
	}
	state.decoded -= len(decoded)
	return s.scanPayload(decoded, depth-1, state)
}

func (s *Scanner) scanBase64Candidate(candidate string, depth int, state *scanState) ScanResult {
	// The enclosing traversal charges all candidate bytes and checks its
	// deadline every 64 tokens. Short/completed candidates need no decoder work
	// or per-token clock syscall; unique candidates retain their full budgets.
	if len(candidate) < 8 || state.checked[candidate]&checkedBase64 != 0 {
		return ScanResult{}
	}
	if !state.charge(len(candidate)) {
		return unknown("DLP decoding traversal budget exceeded.")
	}
	if isBenign(candidate) || strings.ContainsAny(candidate, " \r\n\t{}[]\"\\:%") {
		state.remember(candidate, checkedBase64)
		return ScanResult{}
	}
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if !state.charge(len(candidate)) {
			return unknown("DLP decoding work limit exceeded.")
		}
		decoded, err := encoding.DecodeString(candidate)
		if err != nil || len(decoded) == 0 {
			continue
		}
		if len(decoded) > state.decoded {
			return unknown("DLP cumulative decoded size limit exceeded.")
		}
		state.decoded -= len(decoded)
		if match, isCanary, complete := s.registry.matchesRegistered(string(decoded), state); !complete {
			return unknown("DLP registered-secret decoding budget exceeded.")
		} else if match {
			if isCanary {
				return sensitive(DetectionCanarySecret, "Decoded payload contains an injected canary secret (CANARY_LEAKAGE).")
			}
			return sensitive(DetectionRegisteredSecret, "Decoded payload contains a registered vault secret.")
		}
		if utf8.Valid(decoded) && printableText(string(decoded)) {
			if depth <= 0 {
				return unknown("DLP cumulative decode depth limit exceeded.")
			}
			if result := s.scanPayload(string(decoded), depth-1, state); result.Blocked {
				return result
			}
		}
		break
	}
	// Only completed inspections are cached. On saturation, candidates are
	// scanned normally; overflow never becomes a reason to skip inspection.
	state.remember(candidate, checkedBase64)
	return ScanResult{}
}

func printableText(body string) bool {
	for _, r := range body {
		if r < 32 && r != '\n' && r != '\r' && r != '\t' {
			return false
		}
	}
	return true
}
