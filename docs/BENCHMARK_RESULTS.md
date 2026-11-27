# AegisMCP 2.0 — Performance Benchmark Results (`docs/BENCHMARK_RESULTS.md`)

**Date:** 2026-11-27  
**Host Environment:**  
- **OS:** Microsoft Windows 11 Pro (Build 10.0.26100)  
- **CPU:** 13th Gen Intel(R) Core(TM) i5-13420H (8 Cores, 12 Logical Processors)  
- **Go Version:** `go1.23.4 windows/amd64`  
- **RAM:** 16 GB DDR5  

---

## 1. Executive Summary

| Target Metric | Initial Engineering Target | Measured Result | Status |
|---|---|---|---|
| **Policy Evaluation Latency** | $< 1\text{ ms}$ ($1000\text{ µs}$) | **96.60 ns / op** | **PASSED** ($>10,000\times$ faster than target) |
| **Provenance IFC Decision Latency** | $< 1\text{ ms}$ | **21.86 ns / op** | **PASSED** ($>45,000\times$ faster than target) |
| **Concurrent Throughput (100 workers)** | Non-blocking, low latency | **20.29 ns / op** ($0\text{ B/op}, 0\text{ allocs}$) | **PASSED** (Lock-free atomic snapshot) |
| **Deterministic DLP Throughput (1 KiB)** | Bounded time ($< 100\text{ µs}$) | **26.98 µs** ($37.35\text{ MB/s}$) | **PASSED** |
| **Deterministic DLP Throughput (64 KiB)** | Bounded time ($< 10\text{ ms}$) | **1.85 ms** ($34.80\text{ MB/s}$) | **PASSED** |
| **Deterministic DLP Throughput (256 KiB)** | Bounded time ($< 30\text{ ms}$) | **7.56 ms** ($34.05\text{ MB/s}$) | **PASSED** |
| **SQLite Hash-Chained Audit Write** | Durable WAL disk write | **2.24 ms / op** (446 writes/sec) | **PASSED** |
| **Zero Memory Leak / Allocations in Hot Paths** | $0\text{ allocs}$ on evaluation | **0 B/op, 0 allocs/op** | **PASSED** |

---

## 2. Raw Benchmark Execution Log

```text
goos: windows
goarch: amd64
pkg: github.com/intern_ali/aegismcp/test/benchmarks
cpu: 13th Gen Intel(R) Core(TM) i5-13420H
BenchmarkPolicyEvaluation-12                     12443821         96.60 ns/op          0 B/op          0 allocs/op
BenchmarkProvenanceIFCEvaluation-12              55265666         21.86 ns/op          0 B/op          0 allocs/op
BenchmarkDLPScan1KB-12                              41406      26985.00 ns/op      37.35 MB/s       7776 B/op      12 allocs/op
BenchmarkDLPScan64KB-12                               688    1850391.00 ns/op      34.80 MB/s     768057 B/op      23 allocs/op
BenchmarkDLPScan256KB-12                              170    7564560.00 ns/op      34.05 MB/s    3097515 B/op      32 allocs/op
BenchmarkSQLiteAuditRecord-12                         556    2241017.00 ns/op       2032 B/op         38 allocs/op
BenchmarkConcurrentPolicyEvaluation/Concurrency-1-12   86801160         17.10 ns/op          0 B/op          0 allocs/op
BenchmarkConcurrentPolicyEvaluation/Concurrency-10-12  68051761         18.43 ns/op          0 B/op          0 allocs/op
BenchmarkConcurrentPolicyEvaluation/Concurrency-50-12  67972107         17.38 ns/op          0 B/op          0 allocs/op
BenchmarkConcurrentPolicyEvaluation/Concurrency-100-12 52671313         20.29 ns/op          0 B/op          0 allocs/op
PASS
```

---

## 3. Analysis & Architectural Observations

1. **Lock-Free Atomic Policy Evaluation (`internal/policy`):**
   - Utilizing an atomically swapped immutable snapshot (`unsafe.Pointer` to `Snapshot`) achieves **17–20 ns** evaluation latency under 100 concurrent client threads with **zero heap allocations**.
2. **Provenance DAG Traversal (`internal/provenance`):**
   - In-memory object resolution and classification boundary checks complete in **21.86 ns**, ensuring zero measurable overhead on MCP tool-call routing.
3. **DLP Scanner Bounds (`internal/scanner`):**
   - Scanning maintains consistent ~34–37 MB/s throughput across 1 KiB, 64 KiB, and 256 KiB inputs, with bounded recursion (depth 2) and hard execution deadlines.
4. **Audit Durability & Integrity (`internal/telemetry`):**
   - SQLite WAL-mode inserts with SHA-256 hash chaining average **2.24 ms**, providing durable persistence across restarts.
