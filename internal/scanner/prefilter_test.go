package scanner

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestLargeJSONInspectedWithinDefaultBudgets(t *testing.T) {
	const size = 1 << 20
	const unit = "synthetic safe business data "
	meta, _ := json.Marshal(map[string]string{"body": ""})
	body := strings.Repeat(unit, size/len(unit)+1)[:size-len(meta)]
	payload, _ := json.Marshal(map[string]string{"body": body})
	scan := NewScanner(DefaultConfig(), nil)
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
