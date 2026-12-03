package benchmarks_test

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/intern_ali/aegismcp/internal/approval"
	"github.com/intern_ali/aegismcp/internal/broker"
	"github.com/intern_ali/aegismcp/internal/config"
	"github.com/intern_ali/aegismcp/internal/identity"
	"github.com/intern_ali/aegismcp/internal/policy"
	"github.com/intern_ali/aegismcp/internal/provenance"
	"github.com/intern_ali/aegismcp/internal/scanner"
	"github.com/intern_ali/aegismcp/internal/telemetry"
	"github.com/intern_ali/aegismcp/internal/vault"
)

// Intentionally weak comparison configurations remain in test/research. This
// fixture always retains every broker control and uses only synthetic secrets.
type measuredProvider struct{ calls atomic.Int64 }

func (p *measuredProvider) Name() string { return "syntheticbench" }
func (p *measuredProvider) DescribeOperation(action, resource string) (broker.OperationDescriptor, error) {
	return broker.OperationDescriptor{Origin: "mock://benchmark", Path: resource, Scope: action}, nil
}
func (p *measuredProvider) ValidateRequest(action, resource string, args json.RawMessage) error {
	if action != "issue.create" || resource != "demo/performance" || !json.Valid(args) {
		return fmt.Errorf("unsupported benchmark request")
	}
	return nil
}
func (p *measuredProvider) Execute(ctx context.Context, action, resource string, args json.RawMessage, credential string) (*broker.ProviderResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.calls.Add(1)
	return &broker.ProviderResult{Success: true, Mock: true, Data: json.RawMessage(`{"synthetic":true,"executed":true}`)}, nil
}

var documentedPayloadSizes = []int{1 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20}
var documentedWorkerCounts = []int{1, 10, 25, 50, 100}

func benignExactBytes(size int) string {
	const unit = "synthetic safe business data "
	return strings.Repeat(unit, size/len(unit)+1)[:size]
}

func BenchmarkDLPExactPayloadMatrix(b *testing.B) {
	for _, size := range documentedPayloadSizes {
		b.Run(fmt.Sprintf("Bytes-%d", size), func(b *testing.B) {
			scan := scanner.NewScanner(scanner.DefaultConfig(), nil)
			payload := benignExactBytes(size)
			b.SetBytes(int64(size))
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if result := scan.Scan(payload); result.Blocked {
					b.Fatalf("benign payload blocked at %d bytes: %s", size, result.Reason)
				}
			}
		})
	}
}

// TestProtectedPipelinePerformanceMatrix is opt-in because it writes thousands
// of FULL-synchronous SQLite records and exercises 100 simultaneous requests.
// Its logs distinguish percentiles from ns/op and report rejected benign work
// when resource limits trip. OS CPU/RSS and MCP transport are not measured here.
func TestProtectedPipelinePerformanceMatrix(t *testing.T) {
	if os.Getenv("AEGIS_RUN_PERFORMANCE") != "1" {
		t.Skip("set AEGIS_RUN_PERFORMANCE=1 for the bounded full-pipeline matrix")
	}
	t.Logf("environment go=%s os=%s arch=%s GOMAXPROCS=%d; payload is exact serialized outbound JSON bytes; 1MiB body is smaller by JSON envelope overhead; human fixture grant preparation excluded from execution latency; no provider network latency", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.GOMAXPROCS(0))
	for _, size := range documentedPayloadSizes {
		for _, workers := range documentedWorkerCounts {
			t.Run(fmt.Sprintf("Bytes-%d/Workers-%d", size, workers), func(t *testing.T) { runProtectedWorkload(t, size, workers) })
		}
	}
}

func runProtectedWorkload(t *testing.T, size, workers int) {
	const samples = 100
	const fixtureSecret = "mock-synthetic-performance-credential-never-production"
	// Finite rate limits remain enabled. The documented workload is below the
	// configured grant and cannot bypass exhaustion by switching contexts.
	pol, err := policy.NewEngine(&policy.PolicyFile{Version: 1, Default: "deny", Capabilities: []policy.Capability{{ID: "synthetic-performance-fixture", Principal: "developer", Provider: "syntheticbench", Actions: []string{"issue.create"}, Resources: []string{"demo/performance"}, RequiresApproval: true, RequestsPerMinute: 10000}}, FlowRules: []policy.FlowRule{{SourceClassification: "public", DestinationClassification: "public", Allowed: true}}})
	if err != nil {
		t.Fatal(err)
	}
	reg := &scanner.Registry{}
	if err := reg.Register(fixtureSecret); err != nil {
		t.Fatal(err)
	}
	scan := scanner.NewScanner(scanner.DefaultConfig(), reg)
	prov := provenance.NewStore(16)
	credentials := vault.NewMemoryVault()
	if err := credentials.Set("mock-performance", "syntheticbench", "issue.create", fixtureSecret); err != nil {
		t.Fatal(err)
	}
	approvals := approval.NewEngine(time.Minute)
	audit, err := telemetry.Open(filepath.Join(t.TempDir(), "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer audit.Close()
	provider := &measuredProvider{}
	engine := broker.New(pol, prov, scan, approvals, credentials)
	engine.SetAuditStore(audit)
	engine.RegisterProvider(provider)
	auth := identity.NewResolver(config.ModeBroker).CreateConnectionContext("developer", "synthetic performance fixture")
	if err := credentials.SetAuthority("mock-performance", vault.Authority{PolicyVersion: 1, Principal: auth.Principal.ID, ContextID: auth.ID, WorkspaceID: auth.WorkspaceID, Tool: "synthetic_benchmark_publish", Origin: "mock://benchmark", Resources: []string{"demo/performance"}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	ctx := identity.WithAuthContext(context.Background(), auth)
	// Build exact valid JSON request size while leaving room for its envelope.
	template, _ := json.Marshal(map[string]string{"title": "synthetic performance fixture", "body": ""})
	body := benignExactBytes(size - len(template))
	args, _ := json.Marshal(map[string]string{"title": "synthetic performance fixture", "body": body})
	if len(args) != size {
		t.Fatal("payload size mismatch")
	}
	obj, err := prov.Register(auth.ID, identity.ClassPublic, "synthetic-performance", nil, []byte(body), time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	requests := make([]*broker.ExecuteRequest, samples)
	for i := range requests {
		version, err := engine.CredentialVersion("mock-performance", "syntheticbench")
		if err != nil {
			t.Fatal(err)
		}
		challenge, err := approvals.CreateBound(approval.BindingInputs{Principal: auth.Principal.ID, ContextID: auth.ID, Tool: "synthetic_benchmark_publish", Provider: "syntheticbench", Action: "issue.create", Resource: "demo/performance", CanonArgs: string(args), ObjectIDs: []string{obj.ID}, ObjectHashes: []string{obj.ContentHash}, PolicyVersion: 1, CapabilityID: "synthetic-performance-fixture", CredentialAlias: "mock-performance", CredentialVersion: version, WorkspaceID: auth.WorkspaceID, DestinationOrigin: "mock://benchmark", CredentialScope: "issue.create"})
		if err != nil {
			t.Fatal(err)
		}
		if err := approvals.Approve(challenge.ID); err != nil {
			t.Fatal(err)
		}
		requests[i] = &broker.ExecuteRequest{Principal: auth.Principal.ID, ContextID: auth.ID, Tool: "synthetic_benchmark_publish", Provider: "syntheticbench", Action: "issue.create", Resource: "demo/performance", Args: args, CredentialAlias: "mock-performance", ObjectHandles: []string{obj.ID}, ChallengeID: challenge.ID}
	}
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	var heapPeak atomic.Uint64
	heapPeak.Store(before.Alloc)
	stopSampling := make(chan struct{})
	samplingDone := make(chan struct{})
	go func() {
		defer close(samplingDone)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopSampling:
				return
			case <-tick.C:
				var mem runtime.MemStats
				runtime.ReadMemStats(&mem)
				for {
					old := heapPeak.Load()
					if mem.Alloc <= old || heapPeak.CompareAndSwap(old, mem.Alloc) {
						break
					}
				}
			}
		}
	}()
	latencies := make([]time.Duration, samples)
	var denied, completed atomic.Int64
	var firstFailure string
	var failureMu sync.Mutex
	var wg sync.WaitGroup
	startGate := make(chan struct{})
	started := time.Now()
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			<-startGate
			for i := worker; i < samples; i += workers {
				start := time.Now()
				_, err := engine.Execute(ctx, requests[i])
				latencies[i] = time.Since(start)
				if err != nil {
					denied.Add(1)
					failureMu.Lock()
					if firstFailure == "" {
						firstFailure = err.Error()
					}
					failureMu.Unlock()
				} else {
					completed.Add(1)
				}
			}
		}(worker)
	}
	close(startGate)
	wg.Wait()
	elapsed := time.Since(started)
	close(stopSampling)
	<-samplingDone
	runtime.ReadMemStats(&after)
	sort.Slice(latencies, func(i, j int) bool { return latencies[i] < latencies[j] })
	// Baseline uses the same typed synthetic provider without Aegis controls.
	direct := &measuredProvider{}
	directStart := time.Now()
	directIterations := 0
	for directIterations < 1000000 && (directIterations < 1000 || time.Since(directStart) < 25*time.Millisecond) {
		for i := 0; i < 1000; i++ {
			request := requests[i%samples]
			if _, err := direct.Execute(ctx, request.Action, request.Resource, request.Args, fixtureSecret); err != nil {
				t.Fatal(err)
			}
			directIterations++
		}
	}
	directElapsed := time.Since(directStart)
	t.Logf("samples=%d exact-workers=%d payload-bytes=%d completed=%d rejected=%d upstream=%d credential-retrievals=%d p50=%s p95=%s p99=%s elapsed=%s requests/sec=%.2f direct-sequential-samples=%d direct-response-only-ns/op=%.2f Go-heap-peak-bytes=%d allocations/op=%.2f allocated-bytes/op=%.2f GC-count=%d GC-pause=%s first-rejection=%q", samples, workers, size, completed.Load(), denied.Load(), provider.calls.Load(), credentials.ResolutionCount(), latencies[49], latencies[94], latencies[98], elapsed, float64(samples)/elapsed.Seconds(), directIterations, float64(directElapsed.Nanoseconds())/float64(directIterations), heapPeak.Load(), float64(after.Mallocs-before.Mallocs)/samples, float64(after.TotalAlloc-before.TotalAlloc)/samples, after.NumGC-before.NumGC, time.Duration(after.PauseTotalNs-before.PauseTotalNs), firstFailure)
	if provider.calls.Load() != completed.Load() || credentials.ResolutionCount() != uint64(completed.Load()) {
		t.Fatal("denied pipeline work caused credential retrieval or upstream execution")
	}
	if ok, err := audit.VerifyIntegrity(context.Background()); err != nil || !ok {
		t.Fatal("audit integrity failed")
	}
	if denied.Load() > 0 {
		t.Errorf("benign workload rejected %d operations under production inspection budgets; recorded as performance/availability failure", denied.Load())
	}
}
