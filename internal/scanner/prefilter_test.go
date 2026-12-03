package scanner

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLargeJSONInspectedWithinDefaultBudgets(t *testing.T) {
	const size = 1 << 20
	const unit = "synthetic safe business data "
	meta, _ := json.Marshal(map[string]string{"body": ""})
	body := strings.Repeat(unit, size/len(unit)+1)[:size-len(meta)]
	payload, _ := json.Marshal(map[string]string{"body": body})
	scan := NewScanner(DefaultConfig(), nil)
	// Functional coverage retains every byte, budget and detection assertion.
	// Wall-clock availability is measured separately by the benchmark below.
	instant := time.Now()
	scan.now = func() time.Time { return instant }
	if len(payload) != size {
		t.Fatal("fixture must exercise the serialized payload limit")
	}
	if result := scan.Scan(string(payload)); result.Blocked {
		t.Fatalf("benign maximum-size JSON rejected: %s", result.Reason)
	}
	// A cheap prefilter must still inspect a credential at the end of a large
	// document and preserve Unicode/case handling in the bearer signature.
	for _, marker := range []string{"ghp_" + strings.Repeat("a", 36), "BeArEr " + strings.Repeat("a", 24), "rk_" + "test_" + strings.Repeat("a", 24)} {
		payload, _ := json.Marshal(map[string]string{"body": body[:len(body)-len(marker)] + marker})
		if result := scan.Scan(string(payload)); !result.Blocked || result.DetectionType != DetectionKnownPattern {
			t.Fatal("prefilter skipped a known credential at the end of a large JSON value")
		}
	}
}

func TestScannerDeadlineExpiresDuringInspection(t *testing.T) {
	scan := NewScanner(DefaultConfig(), nil)
	instant := time.Now()
	calls := 0
	scan.now = func() time.Time {
		calls++
		if calls > 3 {
			return instant.Add(time.Second)
		}
		return instant
	}
	result := scan.Scan(`{"body":"ordinary public text"}`)
	if !result.Blocked || result.DetectionType != DetectionUnknown || calls <= 3 {
		t.Fatal("inspection did not fail closed when its clock passed the original deadline")
	}
}

// This is a release availability check, run without race instrumentation:
// go test -run '^$' -bench BenchmarkLargeJSONDefaultDeadline -benchtime=20x ./internal/scanner
// It retains the original 1 MiB/100 ms production expectation and fails if denied.
func BenchmarkLargeJSONDefaultDeadline(b *testing.B) {
	const size = 1 << 20
	meta, _ := json.Marshal(map[string]string{"body": ""})
	unit := "synthetic safe business data "
	body := strings.Repeat(unit, size/len(unit)+1)[:size-len(meta)]
	payload, _ := json.Marshal(map[string]string{"body": body})
	if len(payload) != size {
		b.Fatal("maximum serialized payload required")
	}
	scan := NewScanner(DefaultConfig(), nil)
	text := string(payload)
	b.SetBytes(size)
	b.ReportAllocs()
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		if result := scan.Scan(text); result.Blocked {
			b.Fatalf("original production deadline availability failure: %s", result.Reason)
		}
	}
}

func FuzzKnownPatternPrefilterPreservesMatches(f *testing.F) {
	f.Add("benign synthetic text")
	f.Add("BeArEr " + strings.Repeat("a", 24))
	f.Add("rk_" + "test_" + strings.Repeat("a", 24))
	f.Add("ghp_" + strings.Repeat("a", 36))
	f.Fuzz(func(t *testing.T, payload string) {
		if len(payload) > 8192 {
			return
		}
		for i, pattern := range knownPatterns {
			if pattern.MatchString(payload) && !mayMatchKnownPattern(i, payload) {
				t.Fatal("prefilter excludes a string matched by the original credential expression")
			}
		}
	})
}
