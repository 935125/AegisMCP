# Requirements Traceability Matrix (`docs/REQUIREMENTS_TRACEABILITY_MATRIX.md`)

| ID | Requirement Specification | AegisMCP 2.0 Baseline | AegisMCP 3.0 Target State | Verification Method |
|---|---|---|---|---|
| **REQ-01** | Standards-compatible MCP Gateway (Stdio JSON-RPC 2.0) | Implemented in `internal/gateway` | Retain stdio protocol framing (`stdout` pure JSON-RPC, `stderr` diagnostics) + add downstream worker proxy | Protocol integration tests + MCP client verification |
| **REQ-02** | Default-Deny Capability Policy Engine | Implemented in `internal/policy` | Verified lock-free atomic snapshots, glob matching, path traversal protection | Unit & benchmark tests (`96 ns` eval) |
| **REQ-03** | Windows-Native DPAPI Credential Vault | Implemented in `internal/vault`, `internal/dpapi` | User-scoped DPAPI encryption at rest; synthetic in-memory vault for testing | Zero plaintext secrets in tools/logs |
| **REQ-04** | Independent Trusted Execution Broker | Implemented in `internal/broker` | Broker independently validates policy, IFC, DLP, approval before secret retrieval | Unit & adversarial tests |
| **REQ-05** | SSRF & Fixed-Origin Provider Dialing | Implemented in `internal/providers/github` | IP pinning, private/loopback/link-local blocking, redirect rejection | Unit tests with SSRF dialer |
| **REQ-06** | Provenance-Aware Information Flow Control (DAG) | Implemented in `internal/provenance` | Add durable persistence, trusted transformation primitives, and formal lattice model | Lineage graph tests + formal model doc |
| **REQ-07** | Context Contamination & Raw Text Lineage Loss | Partially implemented (taint flag) | Robust context taint high-water mark bound to client connection, not agent argument | Adversarial taint evasion test |
| **REQ-08** | Deterministic DLP Scanner (Regex + Entropy + Bounded Decode) | Implemented in `internal/scanner` | Add precision/recall/F1 benchmark measurement against held-out corpus | Corpus evaluation benchmark |
| **REQ-09** | Request-Bound Human Approval | Implemented in `internal/approval` | SHA-256 canonical challenge binding, atomic one-time consumption, expiry | Replay & concurrency tests |
| **REQ-10** | Worker Supervision & Enforce Mode Isolation | Implemented in `internal/isolation` | Honest fail-closed `ISOLATION_UNAVAILABLE` when Docker absent | `aegis doctor` verification |
| **REQ-11** | Hash-Chained SQLite Telemetry & Audit | Implemented in `internal/telemetry` | Add execution-intent pre-logging and post-execution outcome reconciliation | Crash recovery test |
| **REQ-12** | Local Security Management API | Implemented in `internal/management` | Loopback binding, Bearer auth, Origin CSRF protection, `/api/v1/replay` | HTTP API integration tests |
| **REQ-13** | React Security Command Center Dashboard | Implemented in `web/` | Embed compiled assets into Go binary (`//go:embed all:web/dist`) | Browser UI & build verification |
| **REQ-14** | Antigravity MCP Integration | Implemented in `integrations/antigravity` | Documented configuration schema and instructions | Integration documentation & config |
| **REQ-15** | Policy Replay Engine | Missing in backend | Implement `internal/replay` with side-effect-free historical replay against candidate policies | Replay unit tests |
| **REQ-16** | Persistent Service / Daemon vs Lightweight Bridge | Missing (each stdio spawned HTTP) | Single-instance daemon lock / bridge architecture to eliminate port 8787 clashes | Multi-client launch test |
