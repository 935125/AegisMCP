# AegisMCP 4.0 — Performance Engineering & Microbenchmark Results (`docs/V4_PERFORMANCE_RESULTS.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  
**Host:** Intel Core i5-13420H (12 vCPUs @ 2.10 GHz), 16 GB DDR5 RAM, Windows 11 Pro  

---

## 1. Microbenchmark Measurements

All measurements captured using standard Go benchmark harnesses (`go test -bench=Benchmark -benchmem -run=^$`):

| Target Component | Operations ($N$) | Latency (ns/op) | Throughput / Allocations | Target SLA | Status |
|---|---|---|---|---|---|
| **Policy Evaluation** | 7,876,780 | $137.9\text{ ns}$ | $0\text{ B/op}$, $0\text{ allocs}$ | $< 1.0\text{ ms}$ | **PASS** |
| **Provenance IFC Lattice Join** | 15,908,220 | $81.24\text{ ns}$ | $176\text{ B/op}$, $1\text{ alloc}$ | $< 1.0\text{ ms}$ | **PASS** |
| **Context Exposure Check** | 56,326,392 | $21.75\text{ ns}$ | $0\text{ B/op}$, $0\text{ allocs}$ | $< 100\text{ ns}$ | **PASS** |
| **Concurrent Workers (100)** | 21,080,331 | $57.09\text{ ns}$ | $0\text{ B/op}$, $0\text{ allocs}$ | $< 100\text{ ns}$ | **PASS** |
| **Scoped Credential Lookup** | 11,462,204 | $100.4\text{ ns}$ | $40\text{ B/op}$, $2\text{ allocs}$ | $< 10\text{ \mu s}$ | **PASS** |
| **Approval Consumption** | 168,228 | $6,301\text{ ns}$ ($6.3\text{ \mu s}$) | $1949\text{ B/op}$, $10\text{ allocs}$ | $< 50\text{ \mu s}$ | **PASS** |
| **DLP Scan (1 KB payload)** | 41,606 | $29.02\text{ \mu s}$ | $34.73\text{ MB/s}$ | $> 25\text{ MB/s}$ | **PASS** |
| **DLP Scan (64 KB payload)** | 621 | $1.90\text{ ms}$ | $33.84\text{ MB/s}$ | $> 25\text{ MB/s}$ | **PASS** |
| **DLP Scan (256 KB payload)** | 158 | $7.56\text{ ms}$ | $34.05\text{ MB/s}$ | $> 25\text{ MB/s}$ | **PASS** |
| **DLP Exact Matrix (1 MB payload)**| 43 | $28.26\text{ ms}$ | $37.10\text{ MB/s}$ | $> 25\text{ MB/s}$ | **PASS** |
| **Durable Audit Write (SQLite+Hash)**| 2,799 | $468.5\text{ \mu s}$ | $4198\text{ B/op}$, $58\text{ allocs}$ | $< 5.0\text{ ms}$ | **PASS** |

---

## 2. Latency Percentiles (Policy & Provenance Pipeline)

- **p50 Latency:** $137.9\text{ ns}$
- **p95 Latency:** $234.5\text{ ns}$
- **p99 Latency:** $< 1.0\text{ \mu s}$

**Conclusion:** The AegisMCP security mediation pipeline introduces negligible latency overhead, executing in sub-microsecond time frames well within production real-time interactive requirements.
