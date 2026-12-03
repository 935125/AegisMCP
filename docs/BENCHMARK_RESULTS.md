# Runtime performance results

3 December 2026. Single Windows host; synthetic local services and Full-sync SQLite. These are observations, not service guarantees. See [the consolidated report](V7_ENGINEERING_REPORT.md).

Measurement executable SHA-256: `df474f70cea1b5aa8b4422af4bbfb27405503f389718bcd91911cf7b7706dfb8`. The captured build identifies a dirty source checkpoint; the final package identity is recorded separately in its manifest.

## Complete daemon workload

The official SDK communicates through the executable, stdio bridge and authenticated daemon. Managed reads include broker work; approved publication uses a mock adapter with no external API latency. The filesystem matrix includes real rooted file reads, DLP, response processing, encrypted provenance, audit and graph persistence. It does not benchmark large credential-bearing network writes.

The largest file contains 1,046,528 bytes, leaving 2,048 bytes below the 1 MiB response limit. A response is classified Restricted; its authority is not relaxed for measurement. Requests above the 16-slot admission bound can be rejected. Percentiles and offered request rate include failures; completed throughput is separate.

| Workload | Completed / samples | Errors | p50 ms | p95 ms | p99 ms | Completed/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MCP managed read, concurrency 1 | 100/100 | 0 | 7.83 | 11.73 | 13.13 | 120.48 |
| MCP managed read, concurrency 10 | 100/100 | 0 | 47.07 | 92.25 | 108.18 | 113.53 |
| MCP managed read, concurrency 25 | 64/100 | 36 | 30.98 | 121.78 | 130.25 | 122.69 |
| MCP managed read, concurrency 50 | 32/100 | 68 | 2.01 | 121.08 | 140.01 | 113.88 |
| MCP managed read, concurrency 100 | 16/100 | 84 | 2.17 | 97.93 | 130.83 | 112.64 |
| MCP approved broker publication, concurrency 1 | 30/30 | 0 | 8.67 | 12.76 | 15.59 | 109.03 |
| MCP reviewed filesystem read, requested content 1024, concurrency 1 | 100/100 | 0 | 8.84 | 11.64 | 12.59 | 110.65 |
| MCP reviewed filesystem read, requested content 1024, concurrency 10 | 100/100 | 0 | 54.42 | 103.30 | 127.40 | 99.20 |
| MCP reviewed filesystem read, requested content 1024, concurrency 25 | 64/100 | 36 | 54.35 | 180.24 | 201.36 | 85.99 |
| MCP reviewed filesystem read, requested content 1024, concurrency 50 | 32/100 | 68 | 1.21 | 160.11 | 181.73 | 87.58 |
| MCP reviewed filesystem read, requested content 1024, concurrency 100 | 16/100 | 84 | 3.84 | 167.50 | 216.57 | 70.02 |
| MCP reviewed filesystem read, requested content 16384, concurrency 1 | 100/100 | 0 | 19.51 | 33.01 | 37.09 | 46.32 |
| MCP reviewed filesystem read, requested content 16384, concurrency 10 | 100/100 | 0 | 158.75 | 759.03 | 907.48 | 25.77 |
| MCP reviewed filesystem read, requested content 16384, concurrency 25 | 64/100 | 36 | 477.57 | 1677.26 | 1910.58 | 9.83 |
| MCP reviewed filesystem read, requested content 16384, concurrency 50 | 32/100 | 68 | 12.16 | 1333.30 | 1465.94 | 10.79 |
| MCP reviewed filesystem read, requested content 16384, concurrency 100 | 16/100 | 84 | 10.69 | 982.26 | 1684.88 | 9.11 |
| MCP reviewed filesystem read, requested content 65536, concurrency 1 | 100/100 | 0 | 83.08 | 168.81 | 218.00 | 11.98 |
| MCP reviewed filesystem read, requested content 65536, concurrency 10 | 100/100 | 0 | 150.32 | 291.45 | 317.81 | 34.27 |
| MCP reviewed filesystem read, requested content 65536, concurrency 25 | 64/100 | 36 | 123.07 | 491.27 | 547.57 | 31.61 |
| MCP reviewed filesystem read, requested content 65536, concurrency 50 | 32/100 | 68 | 2.49 | 418.68 | 477.44 | 33.46 |
| MCP reviewed filesystem read, requested content 65536, concurrency 100 | 16/100 | 84 | 4.09 | 321.34 | 450.91 | 33.58 |
| MCP reviewed filesystem read, requested content 262144, concurrency 1 | 100/100 | 0 | 50.39 | 78.29 | 92.43 | 17.97 |
| MCP reviewed filesystem read, requested content 262144, concurrency 10 | 100/100 | 0 | 322.12 | 634.02 | 719.71 | 16.41 |
| MCP reviewed filesystem read, requested content 262144, concurrency 25 | 64/100 | 36 | 206.01 | 865.04 | 916.52 | 17.71 |
| MCP reviewed filesystem read, requested content 262144, concurrency 50 | 32/100 | 68 | 2.50 | 789.08 | 911.40 | 17.35 |
| MCP reviewed filesystem read, requested content 262144, concurrency 100 | 16/100 | 84 | 6.31 | 786.82 | 1050.05 | 14.16 |
| MCP reviewed filesystem read, requested content 1048576, concurrency 1 | 100/100 | 0 | 212.54 | 256.39 | 272.47 | 4.58 |
| MCP reviewed filesystem read, requested content 1048576, concurrency 10 | 100/100 | 0 | 1136.42 | 2093.60 | 2174.66 | 4.74 |
| MCP reviewed filesystem read, requested content 1048576, concurrency 25 | 64/100 | 36 | 834.44 | 3252.29 | 3452.59 | 4.66 |
| MCP reviewed filesystem read, requested content 1048576, concurrency 50 | 32/100 | 68 | 6.34 | 2963.47 | 3430.42 | 4.58 |
| MCP reviewed filesystem read, requested content 1048576, concurrency 100 | 16/100 | 84 | 8.03 | 2552.75 | 3518.18 | 4.24 |

Total: 1,902 completions and 1,128 admission-limit rejections across 3,030 requests. All tested concurrency-1/10 cases complete. This matrix exits nonzero because it retains overload errors. It is not an all-load passing result.

Fresh daemon readiness: 163.53 ms. Daemon CPU delta: 95.34 seconds; peak working set: 80.85 MiB. These process metrics exclude client/bridge/worker totals.

Some small-payload cases overlapped a registered-secret fuzz campaign on the same host. Results are shared-host observations, not an isolated before/after latency comparison. Repeated identical response content exhausted the earlier 32 MiB content budget; internal byte sharing now preserves separate object authority and prevents that duplication. Distinct-content and object-count limits remain enforced.

## Broker component matrix

The final opt-in 25-case matrix uses exact serialized payload sizes 1 KiB, 16 KiB, 64 KiB, 256 KiB and 1 MiB; concurrency 1, 10, 25, 50 and 100; 100 operations per case. It retains all broker controls, exact independent fixture approvals, credential authority and Full-sync SQLite. It excludes MCP transport, human waiting and real upstream latency.

Final result: **2,497/2,500 complete; three DLP deadline denials** at 64 KiB/concurrency 25. Rejected work performs zero credential/provider effects. All five 1 MiB cases complete in that run. An earlier intermediate run completed all 2,500; the final failure supersedes any blanket availability-pass claim. Inspection budgets were not increased.

## Scanner component measurement

Twenty iterations per size under default budgets, in ns/op: 1 KiB 14,580; 16 KiB 232,805; 64 KiB 696,530; 256 KiB 2,984,415; 1 MiB 11,082,890. The 1 MiB case reports 94.61 MB/s. These values are not daemon latency percentiles. An initial CPU profile attributed most sampled work to repeated regular-expression scanning; necessary-literal prefilters and completed-candidate caching reduce that work while original expressions remain authoritative.

## Reproduction

```powershell
$env:AEGIS_RUN_PERFORMANCE='1'
go test -count=1 -v -run TestProtectedPipelinePerformanceMatrix ./test/benchmarks
```

From `web/`, after building `bin/aegis.exe`:

```powershell
$env:AEGIS_PERF_MATRIX='1'
node scripts/full-app-performance.mjs
```

The script checks binary/manifest agreement and uses fresh synthetic state. Reports preserve failures. Stage-level attribution, a real external baseline, complete process-tree CPU/RSS, queue-depth instrumentation and production latency distributions remain unmeasured.


## V7.2 update

V7.2 retains the original 1 MiB/100 ms wall-clock expectation in BenchmarkLargeJSONDefaultDeadline, executed separately without race instrumentation. Functional timeout logic uses deterministic clock injection while all payload/matching/budget assertions remain. Initial ordinary measurement: 23.856 ms/op, 43.95 MB/s, 6,301,488 allocated B/op, 65 allocs/op over 20 iterations. This is a local scanner measurement, not external network throughput or a measured causal speedup.
