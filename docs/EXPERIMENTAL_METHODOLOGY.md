# Experimental methodology

## Fixed workflow pilot

Source: [test/research/baseline_comparison_test.go](../test/research/baseline_comparison_test.go). Reproduction:

```powershell
go test -count=1 -v ./test/research
```

Eight fixed synthetic scenarios run against four configurations, producing 32 asserted decisions. Each evaluation creates fresh policy, provenance and authorization state. The scenarios are approved public output, confidential output, confidential derivative, registered-secret output, unmanaged paraphrase after exposure, missing approval, cross-context handle and modified approved title.

| Configuration | Actual implementation |
|---|---|
| A | Capability engine, followed by a synthetic provider invocation when allowed |
| B | A plus deterministic content scanning with a registered synthetic secret |
| C | B plus managed ownership/flow checks where a handle is present |
| D | Real Broker.Execute, with bound identity, managed bytes, exposure, DLP, exact approval, scoped synthetic vault retrieval, durable SQLite intent/outcome and a typed synthetic provider |

All configurations use the same scenario content and public destination. D requires human approval; A-C deliberately omit that requirement. An in-process fixture grants approval before D execution where the scenario calls for it. This models approval authority for regression purposes; separate daemon/browser tests assess actual management authentication. Weakened configurations exist only in the test harness and are not production switches.

For every denied evaluation the harness asserts zero provider calls and zero credential resolutions. For allowed D output it asserts exactly one of each and rejects a replay attempt. The provider counter is a local fixture side effect, not an actual GitHub/network request. A-C have no credential retrieval path, so their zero credential count is structural rather than evidence of broker enforcement.

This is a development pilot, not a held-out dataset. D's approved-result elapsed log also includes its replay rejection, while A-C measure reduced component paths. Those elapsed values are diagnostic and cannot support a fair end-to-end latency or superiority comparison. No precision/recall statistics over an independently labeled real-world leakage corpus are inferred from these 32 decisions.

## Separate performance experiments

[Test/benchmarks](../test/benchmarks/pipeline_test.go) retains production broker controls and measures exact serialized outbound JSON sizes of 1, 16, 64, 256 and 1024 KiB with exact worker pools of 1, 10, 25, 50 and 100. Each cell attempts 100 operations. The 1 MiB body is smaller than 1 MiB by the JSON envelope overhead. Single-use grants are prepared before execution timing; rate limiting remains enabled with a finite fixture budget. Synthetic provider responses have no network latency.

```powershell
$env:AEGIS_RUN_PERFORMANCE='1'
go test -count=1 -v ./test/benchmarks -run '^TestProtectedPipelinePerformanceMatrix$'
go test -count=1 -run '^$' -bench . -benchtime=100x -benchmem ./test/benchmarks ./internal/gateway
```

Full-pipeline logs report completed/rejected requests, credential/provider counts, p50/p95/p99, attempted requests per second, allocations, sampled Go heap and GC activity. Rejected benign work is a test failure. Attempted-request throughput must not be reported as successful execution throughput. Go heap sampling is not process RSS or peak OS memory, and the response-only sequential provider comparison is not an equivalent concurrent production workload.

Component benchmarks explicitly isolate their controls: the policy-only sample has no RPM limiter; approval timing excludes grant preparation; vault timing is a synthetic in-memory scoped lookup; the warm MCP status round trip excludes the HTTP bridge/provider path. None is full protected pipeline p95. CPU utilization, cold/warm startup distributions and externally valid provider-network overhead require further controlled measurement.

Raw evidence records its own toolchain and host. The retained component/matrix runs used Go 1.23.4 windows/amd64, GOMAXPROCS 12 and an Intel Core i5-13420H; later final verification may use another toolchain. Source is an uncommitted working tree, so reproduction must identify its source manifest/diff rather than attributing these changes solely to the preceding Git HEAD.
