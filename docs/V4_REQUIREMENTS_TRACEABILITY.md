# AegisMCP 4.0 — Requirements Traceability Matrix (`docs/V4_REQUIREMENTS_TRACEABILITY.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Master Requirements Traceability

| Requirement Area | Master Prompt Section | AegisMCP 4.0 Target Module | Invariants & Test Coverage | Status |
|---|---|---|---|---|
| **Phase 0: Baseline Audit** | Section 5 | `docs/V4_BASELINE_AUDIT.md`, `docs/V4_THREAT_MODEL.md` | Full repository inspection, Go tests pass, static analysis clean, microbenchmarks verified. | **VERIFIED** |
| **Phase 1: Trusted Identity & Sessions** | Section 6 | `internal/identity/session.go`, `internal/identity/identity.go` | Process-verified identity, transport-bound context, session revocation, reconnect taint preservation. | **IN PROGRESS** |
| **Phase 2: OS-Level Network Enforcement** | Section 7 | `internal/enforcer/enforcer.go`, `internal/enforcer/windows.go` | `NetworkEnforcer` interface, Cooperative vs Enforced mode, honest limitations, rollback safety. | **PLANNED** |
| **Phase 3: Network Security Gateway** | Section 8 | `internal/netgateway/gateway.go`, `internal/netgateway/proxy.go` | Forward proxy, per-tool destination allowlists, RFC 1918 blocking, strict upstream TLS verification. | **PLANNED** |
| **Phase 4: Information Flow Control 3.0** | Section 9 | `internal/provenance/store.go`, `internal/provenance/workspace.go` | Monotonic lattice, persistent objects, multi-MCP flow, trusted transformations, authorized declassification. | **PLANNED** |
| **Phase 5: Capability Security Engine** | Section 10 | `internal/policy/engine.go`, `internal/policy/capability.go` | HTTP method/path restrictions, credential scope binding, single-use capabilities, default deny. | **PLANNED** |
| **Phase 6: Credential Broker 2.0** | Section 11 | `internal/broker/broker.go`, `internal/vault/vault.go` | Windows DPAPI, opaque handles (`aegis_vault_*`), destination-bound injection, zero plaintext in logs. | **PLANNED** |
| **Phase 7: Human Approval Engine** | Section 12 | `internal/approval/engine.go`, `cmd/aegis/main.go` | SHA-256 canonical binding, one-time consumption, expiration, timeout, CLI `aegis approve`. | **PLANNED** |
| **Phase 8: Audit & Replay Engine** | Section 13 | `internal/telemetry/store.go`, `internal/replay/engine.go` | Intent pre-logging, hash chaining, crash recovery reconciliation, counterfactual replay simulation. | **PLANNED** |
| **Phase 9: Real-World MCP Integrations** | Section 14 | `internal/proxy/stdio.go`, `integrations/` | External stdio worker supervision, tool allowlisting, schema drift detection, Claude/Cursor/Antigravity configs. | **PLANNED** |
| **Phase 10: Security Command Center 4.0** | Section 15 | `web/src/pages/`, `web/embed.go` | 8 dedicated views, React 18 + Vite, embedded single-binary UI, no localhost bypass, real metrics. | **PLANNED** |
| **Phase 11: Research Evaluation** | Section 16 | `test/research/baseline_comparison_test.go` | Baselines A, B, C, D, E comparative matrix, expanded 60+ DLP corpus, confusion matrix. | **PLANNED** |
| **Phase 12: Performance Engineering** | Section 17 | `test/benchmarks/benchmark_test.go` | Latency percentiles (p50, p95, p99), microbenchmarks across all components, proxy overhead measurement. | **PLANNED** |
| **Phase 13: Hardening & Testing** | Section 18 | `test/adversarial/`, `test/fuzz/`, `docs/SBOM.md` | Adversarial suite, continuous fuzzing, property tests, SBOM inventory, dependency vulnerability audit. | **PLANNED** |
| **Phase 14: Developer Experience & CLI** | Section 19 | `cmd/aegis/`, `scripts/` | Comprehensive CLI (`doctor`, `serve`, `wrap`, `enforce`, `audit export`), PowerShell lifecycle scripts. | **PLANNED** |
