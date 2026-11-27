# Experimental results and limits

These results apply to retained execution artifacts from the reviewed development working tree. They are not release acceptance by themselves. Previously unverified nanosecond, zero-false-positive and complete-confinement claims are superseded.

## Workflow pilot

[broker-security-tests.txt](../artifacts/verification/broker-security-tests.txt) records all 32 asserted decisions passing across eight fixed synthetic workflows and four baselines. The real broker (D) completed the approved public operation and rejected all seven tested prohibited variants. Each denied case had zero credential retrievals and zero synthetic provider calls. The approved operation used exactly one of each, and its approval replay was rejected.

[The comparison table](BASELINE_COMPARISON.md) contains every scenario outcome. These are development regression cases, not a held-out accuracy study. No general leakage detection rate, statistical confidence interval, research superiority or formal proof follows from them.

## Retained component measurements

The [component run](../artifacts/verification/component-benchmarks-final.txt) used Go 1.23.4 on Windows/amd64 and 100 timed iterations per benchmark:

| Component measurement | Actual result | Scope |
|---|---|---|
| Policy evaluation | 185 ns/op | Isolated policy without an RPM budget |
| Managed transfer check | 92 ns/op | One in-memory object; 176 B/op, one allocation |
| Context exposure read | 13 ns/op | In-memory high-water lookup |
| Exact-bound approval consumption | 2,385 ns/op | Grant creation/approval outside timing |
| Scoped synthetic vault lookup | 96 ns/op | In-memory fixture, excludes broker |
| Durable audit append | 481,589 ns/op | Local SQLite record |
| Warm MCP status round trip | 105,960 ns/op | Includes status/audit-read check; excludes HTTP bridge/provider |
| DLP, exact 1 KiB | 26,171 ns/op | Supported benign text fixture |
| DLP, exact 1 MiB | 25,833,587 ns/op | 2,965 B/op, 12 allocations/op |

These are ns/op measurements, not latency percentiles. The scanner fixture allocation reduction is supported by the earlier [component artifact](../artifacts/verification/component-benchmarks.txt); it does not establish reduced whole-service peak memory or identical behavior across all data distributions.

## Full protected pipeline

The [original matrix](../artifacts/verification/protected-pipeline-matrix.txt) and [post-optimization matrix](../artifacts/verification/protected-pipeline-matrix-optimized.txt) both completed their 25 cells and exited with failure because some benign work exceeded inspection budgets. Security controls were retained. Rejected requests caused no credential retrieval or provider execution according to each cell's counters.

In the post-optimization artifact, the 1 KiB/one-worker cell completed 100/100, with p50 2.0906 ms, p95 4.2989 ms and p99 6.1903 ms. Its 100-worker cell completed 100/100 with p95 225.171 ms. The 1 MiB/one-worker cell completed 14/100; the 1 MiB/100-worker cell completed 0/100 and sampled about 931 MB of Go heap. These values include a particular host/load state and are not controlled improvement claims over the earlier run.

Attempted-request throughput in failed cells includes rejections. Sampled Go heap excludes an OS RSS measurement and may include test/grant preparation state; it is not a measured production core-memory footprint. The under 150 MB runtime target and warm protected gateway p95 target are not established by this matrix. Larger-payload/concurrent availability remains a remediation item; raising budgets or disabling controls to manufacture passing results would not resolve it.

## Other verification

[Daemon evidence](../artifacts/verification/daemon-real-worker.txt) records actual service/bridge interaction, authenticated administrative approval, synthetic provider execution, a separate MCP subprocess, restart exposure and retained audit. [Provenance/scanner test evidence](../artifacts/verification/ifc-dlp-tests-optimized.jsonl) and [bounded provenance fuzz evidence](../artifacts/verification/ifc-dlp-provenance-fuzz.txt) exercise additional invariants. The consolidated report owns final race, official SDK/browser, vulnerability, release-artifact and updated-toolchain status; these component results do not substitute for those gates.
