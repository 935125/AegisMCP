package scanner_test

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

func TestEscapedAndStructuredSecretsAreDetectedWithoutFragments(t *testing.T) {
	const mockSecret = "SYNTHETIC-mock-credential-aabbccdd"
	registry := &scanner.Registry{}
	if err := registry.Register(mockSecret); err != nil {
		t.Fatal(err)
	}
	s := scanner.NewScanner(scanner.DefaultConfig(), registry)
	var escaped strings.Builder
	for _, ch := range mockSecret {
		fmt.Fprintf(&escaped, "\\u%04x", ch)
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(mockSecret))
	for name, payload := range map[string]string{
		"raw":                mockSecret,
		"json-value-escaped": `{"value":"` + escaped.String() + `"}`,
		"json-key-escaped":   `{"` + escaped.String() + `":"benign"}`,
		"json-base64-value":  `{"value":"` + encoded + `"}`,
		"json-base64-key":    `{"` + encoded + `":"benign"}`,
		"header-base64":      "X-Synthetic-Fixture: " + encoded,
		"url-base64":         "https://synthetic.invalid/?value=" + encoded,
	} {
		t.Run(name, func(t *testing.T) {
			result := s.Scan(payload)
			if !result.Blocked {
				t.Fatal("synthetic escaped or encoded credential was allowed")
			}
			if strings.Contains(result.RedactedEvidence, "SYNTHETIC") || strings.Contains(result.RedactedEvidence, "aabbccdd") || strings.Contains(result.RedactedEvidence, "U1lO") || strings.Contains(result.Reason, mockSecret) {
				t.Fatal("detection evidence reveals a credential fragment")
			}
		})
	}
}

func TestDecodeBudgetsAreCumulativeAndFailClosed(t *testing.T) {
	cfg := scanner.DefaultConfig()
	cfg.MaxDecodeBytes = 16
	s := scanner.NewScanner(cfg, nil)
	// Each JSON string is individually below 16 bytes, but together they must
	// exhaust the shared budget rather than receive separate decode budgets.
	if result := s.Scan(`{"one":"aaaaaa","two":"bbbbbb","three":"cccccc"}`); !result.Blocked || result.DetectionType != scanner.DetectionUnknown {
		t.Fatal("sibling decoders did not share a cumulative size budget")
	}
	cfg = scanner.DefaultConfig()
	cfg.MaxDecodeDepth = 1
	s = scanner.NewScanner(cfg, nil)
	if result := s.Scan(`{"wrapped":"c2hvcnQtdGV4dA=="}`); !result.Blocked {
		t.Fatal("nested JSON and Base64 decoding bypassed depth budget")
	}
	cfg = scanner.DefaultConfig()
	cfg.MaxWorkBytes = 4
	s = scanner.NewScanner(cfg, nil)
	if result := s.Scan("benign but requires inspection"); !result.Blocked {
		t.Fatal("work budget exhaustion allowed content")
	}
}

func TestScannerConfigurationIsImmutableAndInvalidFailsClosed(t *testing.T) {
	cfg := scanner.DefaultConfig()
	cfg.MaxPayloadBytes = 16
	s := scanner.NewScanner(cfg, nil)
	cfg.MaxPayloadBytes = 1024 * 1024
	if !s.Scan(strings.Repeat("a", 17)).Blocked {
		t.Fatal("external config pointer changed active security controls")
	}
	for _, mutate := range []func(*scanner.Config){
		func(c *scanner.Config) { c.MaxDecodeDepth = 999999 },
		func(c *scanner.Config) { c.MaxPayloadBytes = -1 },
		func(c *scanner.Config) { c.ScanTimeout = 0 },
		func(c *scanner.Config) { c.MaxDecodeBytes = 0 },
		func(c *scanner.Config) { c.MaxWorkBytes = -1 },
	} {
		cfg := scanner.DefaultConfig()
		mutate(cfg)
		if result := scanner.NewScanner(cfg, nil).Scan("benign"); !result.Blocked || result.DetectionType != scanner.DetectionUnknown {
			t.Fatal("invalid scanner configuration failed open")
		}
	}
}

func TestRegistryBoundsAndExactBytes(t *testing.T) {
	registry := &scanner.Registry{}
	if err := registry.Register(" SYNTHETIC spaced mock secret "); err != nil {
		t.Fatal(err)
	}
	s := scanner.NewScanner(scanner.DefaultConfig(), registry)
	if !s.Scan("prefix SYNTHETIC spaced mock secret suffix").Blocked {
		t.Fatal("registered secret exact byte matching failed")
	}
	if err := registry.Register(strings.Repeat("x", 64*1024+1)); err == nil {
		t.Fatal("oversized registry secret accepted")
	}
	if !s.Scan("benign").Blocked {
		t.Fatal("incomplete secret registry failed open")
	}
}

func TestTimeoutScansDoNotLeaveBackgroundWorkers(t *testing.T) {
	cfg := scanner.DefaultConfig()
	cfg.ScanTimeout = time.Nanosecond
	s := scanner.NewScanner(cfg, nil)
	before := runtime.NumGoroutine()
	var wg sync.WaitGroup
	for n := 0; n < 100; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if !s.Scan(strings.Repeat("a", 1024)).Blocked {
				t.Error("expired deadline allowed content")
			}
		}()
	}
	wg.Wait()
	// There is no scanner worker pool or detached scanning goroutine. Runtime
	// and unrelated test activity may add a small number of background tasks.
	if after := runtime.NumGoroutine(); after > before+4 {
		t.Fatalf("scanner left background workers: before %d after %d", before, after)
	}
}

func TestUnsupportedBinaryAndDeepJSONFailClosed(t *testing.T) {
	s := scanner.NewScanner(scanner.DefaultConfig(), nil)
	for _, payload := range []string{string([]byte{0xff, 0xfe}), "binary\x00data", strings.Repeat("[", 33) + `"benign"` + strings.Repeat("]", 33)} {
		if !s.Scan(payload).Blocked {
			t.Fatal("unsupported binary/deep JSON was allowed")
		}
	}
}

func TestCandidateCacheSaturationCannotSkipEncodedSecret(t *testing.T) {
	registry := &scanner.Registry{}
	if err := registry.Register("aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	cfg := scanner.DefaultConfig()
	// This tests cache capacity, not wall-clock performance under parallel CI.
	// The finite work and decoding limits are otherwise production defaults.
	cfg.ScanTimeout = time.Second
	s := scanner.NewScanner(cfg, registry)
	var payload strings.Builder
	for i := 0; i < 4200; i++ {
		fmt.Fprintf(&payload, "fixture%05d ", i)
	}
	payload.WriteString(base64.StdEncoding.EncodeToString([]byte("aaaaaaaa")))
	if result := s.Scan(payload.String()); !result.Blocked {
		t.Fatal("cache saturation skipped registered-secret detection")
	}
}

func TestRepeatedCandidatesDoNotHideDifferentEncodedSecret(t *testing.T) {
	registry := &scanner.Registry{}
	if err := registry.Register("aaaaaaaa"); err != nil {
		t.Fatal(err)
	}
	s := scanner.NewScanner(scanner.DefaultConfig(), registry)
	payload := strings.Repeat("synthetic safe business data ", 2048) + base64.StdEncoding.EncodeToString([]byte("aaaaaaaa"))
	if result := s.Scan(payload); !result.Blocked {
		t.Fatal("repeated candidate cache hid a different sensitive token")
	}
}

func FuzzRegisteredSecretRepresentations(f *testing.F) {
	f.Add("synthetic-test-credential", uint8(0))
	f.Add("mock-fixture-token", uint8(1))
	f.Fuzz(func(t *testing.T, secret string, representation uint8) {
		if len(secret) < 4 || len(secret) > 128 || !json.Valid([]byte(fmt.Sprintf("%q", secret))) || strings.TrimSpace(secret) == "" {
			return
		}
		registry := &scanner.Registry{}
		if err := registry.Register(secret); err != nil {
			t.Fatal(err)
		}
		s := scanner.NewScanner(scanner.DefaultConfig(), registry)
		var payload string
		switch representation % 3 {
		case 0:
			payload = secret
		case 1:
			encoded, _ := json.Marshal(map[string]string{"value": secret})
			payload = string(encoded)
		case 2:
			payload = base64.StdEncoding.EncodeToString([]byte(secret))
		}
		if !s.Scan(payload).Blocked {
			t.Fatal("supported registered-secret representation was not blocked")
		}
	})
}
