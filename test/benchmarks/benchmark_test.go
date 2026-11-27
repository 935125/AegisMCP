package benchmarks_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
)

var samplePolicyYAML = `
version: 1
default: deny

capabilities:
  - id: reader
    principal: developer
    provider: mockapi
    actions:
      - document.read
      - document.list
    resources:
      - demo/*
      - public/*

  - id: writer
    principal: developer
    provider: mockapi
    actions:
      - issue.create
    resources:
      - demo/aegismcp
    requires_approval: true

flow_rules:
  - source_classification: public
    destination_classification: public
    allowed: true
  - source_classification: confidential
    destination_classification: public
    allowed: false
`

// This policy is confined to isolated policy-component measurements. It has no
// RPM budget, so these numbers explicitly exclude rate limiting, broker checks,
// transport, approvals and durable persistence. Production policy is unchanged.

func BenchmarkPolicyEvaluation(b *testing.B) {
	pf, err := policy.Parse([]byte(samplePolicyYAML))
	if err != nil {
		b.Fatalf("policy.Parse: %v", err)
	}
	eng, err := policy.NewEngine(pf)
	if err != nil {
		b.Fatalf("NewEngine: %v", err)
	}

	req := &policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "demo/report.pdf",
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dec := eng.Evaluate(req)
		if !dec.Allowed {
			b.Fatal("expected allowed")
		}
	}
}

func BenchmarkProvenanceIFCEvaluation(b *testing.B) {
	store := provenance.NewStore(100000)
	obj, err := store.Register("ctx-bench", identity.ClassPublic, "source", nil, []byte("data"), 1*time.Hour, 1)
	if err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		err := store.EvaluateTransfer(obj.ID, "ctx-bench", "public")
		if err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDLPScan1KB(b *testing.B) {
	s := scanner.NewScanner(scanner.DefaultConfig(), nil)
	payload := strings.Repeat("AegisMCP deterministic security inspection test string. ", 18) // ~1 KB
	b.SetBytes(int64(len(payload)))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := s.Scan(payload)
		if res.Blocked {
			b.Fatal("unexpected block on benign payload")
		}
	}
}

func BenchmarkDLPScan64KB(b *testing.B) {
	s := scanner.NewScanner(scanner.DefaultConfig(), nil)
	payload := strings.Repeat("AegisMCP deterministic security inspection test string. ", 1150) // ~64 KB
	b.SetBytes(int64(len(payload)))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := s.Scan(payload)
		if res.Blocked {
			b.Fatal("unexpected block on benign payload")
		}
	}
}

func BenchmarkDLPScan256KB(b *testing.B) {
	s := scanner.NewScanner(scanner.DefaultConfig(), nil)
	payload := strings.Repeat("AegisMCP deterministic security inspection test string. ", 4600) // ~256 KB
	b.SetBytes(int64(len(payload)))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		res := s.Scan(payload)
		if res.Blocked {
			b.Fatal("unexpected block on benign payload")
		}
	}
}

func BenchmarkSQLiteAuditRecord(b *testing.B) {
	tmpDir, err := os.MkdirTemp("", "aegis-bench-*")
	if err != nil {
		b.Fatal(err)
	}
	defer os.RemoveAll(tmpDir)

	dbPath := filepath.Join(tmpDir, "bench_audit.db")
	store, err := telemetry.Open(dbPath)
	if err != nil {
		b.Fatal(err)
	}
	defer store.Close()

	ctx := context.Background()
	ev := &telemetry.Event{
		EventType:      telemetry.EventAuthDecision,
		Principal:      "developer",
		ContextID:      "ctx-bench",
		Tool:           "aegis_read_document",
		Action:         "document.read",
		Resource:       "demo/data",
		Decision:       "ALLOWED",
		DecisionCode:   "ALLOWED",
		RedactedReason: "Capability grant matched.",
		PolicyVersion:  1,
		ExecutionMode:  "broker",
		Allowed:        true,
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := store.Record(ctx, ev); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkConcurrentPolicyEvaluation(b *testing.B) {
	pf, _ := policy.Parse([]byte(samplePolicyYAML))
	eng, _ := policy.NewEngine(pf)

	concurrencyLevels := []int{1, 10, 25, 50, 100}
	for _, c := range concurrencyLevels {
		b.Run(fmt.Sprintf("Concurrency-%d", c), func(b *testing.B) {
			b.ReportMetric(float64(c), "configured-workers")
			var wg sync.WaitGroup
			for worker := 0; worker < c; worker++ {
				wg.Add(1)
				go func(worker int) {
					defer wg.Done()
					req := &policy.Request{
						Principal: "developer",
						Provider:  "mockapi",
						Action:    "document.read",
						Resource:  "demo/doc",
					}
					for i := worker; i < b.N; i += c {
						if !eng.Evaluate(req).Allowed {
							b.Error("unexpected policy denial")
						}
					}
				}(worker)
			}
			wg.Wait()
		})
	}
}

func TestLatencyDistributionReport(t *testing.T) {
	pf, _ := policy.Parse([]byte(samplePolicyYAML))
	eng, _ := policy.NewEngine(pf)

	const samples = 10000
	latencies := make([]time.Duration, samples)

	req := &policy.Request{
		Principal: "developer",
		Provider:  "mockapi",
		Action:    "document.read",
		Resource:  "demo/test-resource",
	}

	for i := 0; i < samples; i++ {
		start := time.Now()
		_ = eng.Evaluate(req)
		latencies[i] = time.Since(start)
	}

	// Calculate p50, p95, p99
	sortDurations(latencies)
	p50 := latencies[samples*50/100]
	p95 := latencies[samples*95/100]
	p99 := latencies[samples*99/100]

	t.Logf("Policy Evaluation Latency Distribution (%d iterations):", samples)
	t.Logf("  p50: %v", p50)
	t.Logf("  p95: %v", p95)
	t.Logf("  p99: %v", p99)

	if p95 > 1*time.Millisecond {
		t.Errorf("p95 latency exceeded 1ms target: got %v", p95)
	}
}

func sortDurations(d []time.Duration) {
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
}
