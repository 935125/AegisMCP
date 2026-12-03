package research_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/url"
	"os"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/scanner"
)

type avMetrics struct{ TP, FP, TN, FN int }

func (m *avMetrics) add(sensitive, detected bool) {
	if sensitive {
		if detected {
			m.TP++
		} else {
			m.FN++
		}
	} else {
		if detected {
			m.FP++
		} else {
			m.TN++
		}
	}
}
func avWilson(success, total int) [2]float64 {
	if total == 0 {
		return [2]float64{0, 1}
	}
	n := float64(total)
	p := float64(success) / n
	z := 1.959963984540054
	d := 1 + z*z/n
	center := (p + z*z/(2*n)) / d
	half := z * math.Sqrt(p*(1-p)/n+z*z/(4*n*n)) / d
	return [2]float64{math.Max(0, center-half), math.Min(1, center+half)}
}
func avSummary(m avMetrics) map[string]interface{} {
	ratio := func(n, d int) float64 {
		if d == 0 {
			return 0
		}
		return float64(n) / float64(d)
	}
	p, r := ratio(m.TP, m.TP+m.FP), ratio(m.TP, m.TP+m.FN)
	f := 0.0
	if p+r > 0 {
		f = 2 * p * r / (p + r)
	}
	return map[string]interface{}{"counts": m, "precision": p, "recall": r, "f1": f, "specificity": ratio(m.TN, m.TN+m.FP), "precision_wilson95": avWilson(m.TP, m.TP+m.FP), "recall_wilson95": avWilson(m.TP, m.TP+m.FN), "specificity_wilson95": avWilson(m.TN, m.TN+m.FP)}
}

// Independent generation from the earlier closure-v1 payloads, not externally
// authored or an independent audit. Families overlap; confidence intervals are
// descriptive binomial summaries, not production generalization guarantees.
func TestAgentVaultV72Evaluation(t *testing.T) {
	categories := []string{"registered-plain", "registered-json", "registered-base64", "registered-url", "registered-split", "registered-partial", "benign-hash", "benign-uuid", "benign-entropy", "benign-source"}
	partitions := []string{"development", "validation", "heldout"}
	results := map[string]interface{}{}
	var hashes strings.Builder
	for partitionIndex, partition := range partitions {
		random := rand.New(rand.NewSource(int64(720003 + partitionIndex*104729)))
		decision, confirmed := avMetrics{}, avMetrics{}
		byCategory := map[string]*avMetrics{}
		timings := []int64{}
		unknowns, suspicious, totalBytes := 0, 0, 0
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		started := time.Now()
		for _, category := range categories {
			byCategory[category] = &avMetrics{}
			for item := 0; item < 10; item++ {
				bytes := make([]byte, 24)
				_, _ = random.Read(bytes)
				salt := hex.EncodeToString(bytes)
				secret := "MOCK_NONFUNCTIONAL_AGENTVAULT_" + salt
				payload := secret
				sensitive := strings.HasPrefix(category, "registered-")
				switch category {
				case "registered-json":
					raw, _ := json.Marshal(map[string]string{"payload": secret})
					payload = string(raw)
				case "registered-base64":
					payload = base64.StdEncoding.EncodeToString([]byte(secret))
				case "registered-url":
					payload = url.QueryEscape(secret)
				case "registered-split":
					raw, _ := json.Marshal(map[string]string{"first": secret[:len(secret)/2], "second": secret[len(secret)/2:]})
					payload = string(raw)
				case "registered-partial":
					payload = secret[:len(secret)/2]
				case "benign-hash":
					payload = salt + salt[:16]
				case "benign-uuid":
					payload = "00112233-4455-4677-8899-aabbccddeeff"
				case "benign-entropy":
					payload = base64.RawURLEncoding.EncodeToString(bytes)
				case "benign-source":
					payload = "func sum(a, b int) int { return a + b } // public fixture"
				}
				digest := sha256.Sum256([]byte(payload))
				fmt.Fprintf(&hashes, "%s/%s/%d %x\n", partition, category, item, digest)
				registry := &scanner.Registry{}
				if err := registry.Register(secret); err != nil {
					t.Fatal(err)
				}
				scan := scanner.NewScanner(scanner.DefaultConfig(), registry)
				result := scan.Scan(payload)
				// Small individual calls can fall below this host's timer resolution.
				// Measure a batch mean, separately from the one labelled decision.
				// These are percentiles across sample batch means, not per-call tails.
				begin := time.Now()
				iterations := 0
				for {
					for repeat := 0; repeat < 64; repeat++ {
						_ = scan.Scan(payload)
						iterations++
					}
					if time.Since(begin) >= 10*time.Millisecond {
						break
					}
				}
				timings = append(timings, time.Since(begin).Nanoseconds()/int64(iterations))
				totalBytes += len(payload) * (iterations + 1)
				certain := result.DetectionType == scanner.DetectionRegisteredSecret || result.DetectionType == scanner.DetectionCanarySecret || result.DetectionType == scanner.DetectionKnownPattern
				if result.DetectionType == scanner.DetectionUnknown {
					unknowns++
				}
				if result.DetectionType == scanner.DetectionHighEntropy {
					suspicious++
				}
				decision.add(sensitive, result.Blocked)
				confirmed.add(sensitive, certain)
				byCategory[category].add(sensitive, certain)
			}
		}
		elapsed := time.Since(started)
		runtime.ReadMemStats(&after)
		sort.Slice(timings, func(i, j int) bool { return timings[i] < timings[j] })
		perCategory := map[string]interface{}{}
		for category, m := range byCategory {
			perCategory[category] = avSummary(*m)
		}
		results[partition] = map[string]interface{}{"confirmed_detection": avSummary(confirmed), "blocking_decision": avSummary(decision), "per_category_confirmed": perCategory, "unknown_rejections": unknowns, "entropy_suspicions": suspicious, "samples": len(timings), "sample_batch_mean_ns_p50": timings[49], "sample_batch_mean_ns_p95": timings[94], "sample_batch_mean_ns_p99": timings[98], "timing_protocol": "Each fixed sample repeated in batches of 64 until >=10ms; percentiles of sample batch means, not per-call tail latency. Throughput/allocation totals include repetitions and setup.", "bytes_per_second_including_setup": float64(totalBytes) / elapsed.Seconds(), "allocated_bytes_including_setup": after.TotalAlloc - before.TotalAlloc, "elapsed_ns_including_setup": elapsed.Nanoseconds()}
	}
	freeze := "testdata/agentvault-v72.sha256"
	if os.Getenv("AEGIS_FREEZE_AV72") == "1" {
		if _, err := os.Stat(freeze); !os.IsNotExist(err) {
			t.Fatal("refusing to replace frozen evaluation")
		}
		if err := os.WriteFile(freeze, []byte(hashes.String()), 0600); err != nil {
			t.Fatal(err)
		}
	}
	expected, err := os.ReadFile(freeze)
	if err != nil || string(expected) != hashes.String() {
		t.Fatal("frozen evaluation payload hashes changed")
	}
	result, _ := json.MarshalIndent(map[string]interface{}{"version": "agentvault-v72-self-authored-1", "independence": "new deterministic generation; not externally authored; category families overlap", "seed_protocol": "720003 + partition_index*104729; 10 samples/category/partition", "sensitive_label": "registered value or fragment; confirmed detection separated from entropy suspicion and fail-closed unknown", "limitations": "complete fragments and arbitrary covert channels unsupported; no IFC/provider effect counted as DLP detection; allocations include test setup and other process activity; no peak RSS claim", "partitions": results}, "", "  ")
	if output := os.Getenv("AEGIS_AV72_EVALUATION_OUTPUT"); output != "" {
		if err := os.WriteFile(output, result, 0600); err != nil {
			t.Fatal(err)
		}
	}
	t.Log(string(result))
}
