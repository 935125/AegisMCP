# AegisMCP 2.0 — Implementation Plan (`docs/IMPLEMENTATION_PLAN.md`)

## 1. Executive Summary

AegisMCP 2.0 is a local capability-based security runtime, credential broker, and provenance-aware Information Flow Control (IFC) firewall for agentic AI and Model Context Protocol (MCP) ecosystems. It runs natively on Windows 11 without requiring Docker for its primary **Observe** and **Broker** modes, while enforcing fail-closed runtime verification for **Enforce** mode.

---

## 2. Phased Implementation Roadmap

### Phase 0: Environment Audit & Architectural Foundations
- Complete workspace and system audit (`docs/ENVIRONMENT_AUDIT.md`).
- Define threat model (`docs/THREAT_MODEL.md`), architecture (`docs/ARCHITECTURE.md`), and explicit security boundaries (`docs/SECURITY_BOUNDARIES.md`).
- Establish progress tracking (`docs/IMPLEMENTATION_STATUS.md`, `docs/DECISIONS.md`) and agent guidance (`AGENTS.md`).
- Provision/verify the Go compiler toolchain and initialize `go.mod`.

### Phase 1: MCP Gateway and Protocol Foundation (`internal/gateway`)
- Implement standards-compatible MCP JSON-RPC 2.0 / SDK stdio transport (`initialize`, `notifications/initialized`, `tools/list`, `tools/call`, `ping`).
- Strictly reserve `stdout` for MCP protocol framing; route all structured diagnostics to `stderr`.
- Enforce bounded message size, JSON schema validation, request timeouts, and explicit application-level authorization context handling.
- Implement deterministic demonstration and security introspection tools (`aegis_security_status`, `aegis_list_capabilities`, `aegis_read_document`, `aegis_publish_issue`, `aegis_explain_block`, `aegis_audit_query`) with explicit `mock: true` markers on simulated external actions.

### Phase 2: Capability-Based Authorization Engine (`internal/policy`, `internal/identity`)
- Implement deterministic, default-deny YAML policy engine with strict schema validation (rejecting unknown fields, ambiguous rules, and unsafe wildcards).
- Evaluate principal identity, authorization context, tool identity, provider, action, normalized resource, data classification, time constraints, token-bucket rate limits, and approval flags.
- Support immutable policy snapshots, atomic activation, explicit deny precedence, and machine-readable decision codes (`DEFAULT_DENY`, `ACTION_NOT_ALLOWED`, `RESOURCE_NOT_ALLOWED`, `DATA_FLOW_DENIED`, `APPROVAL_REQUIRED`, etc.).

### Phase 3: Credential Vault and Trusted Provider Broker (`internal/vault`, `internal/broker`, `internal/providers`)
- Implement Windows-native secure credential storage (Windows DPAPI / Credential Manager wrapper) alongside an in-memory vault for deterministic testing.
- Enforce strict secret isolation: never expose credentials via MCP tools, CLI arguments, worker environments, or telemetry logs.
- Implement the trusted `Broker` that independently re-verifies authorization at the execution boundary before credential lookup.
- Build fixed-origin, SSRF-hardened (blocking loopback/private/link-local/reserved IPs for untrusted upstreams and disabling automatic credential-bearing redirects) provider adapters for `mockapi` and `github`.

### Phase 4: Provenance-Aware Information Flow Control (`internal/provenance`)
- Implement a Directed Acyclic Graph (DAG) provenance store managing opaque cryptographic handles (`data_<random>`).
- Support security lattice classifications: `Public` < `Internal` < `Confidential` < `Restricted` (plus non-exportable `Secret`).
- Enforce monotone classification inheritance across multi-object combinations and trusted transformations (`max(parent_classifications)`).
- Prevent cross-context handle access, handle expiration bypass, and unauthorized declassification.
- Enforce source-to-destination flow policy before credential access or external transmission.

### Phase 5: Data Loss Prevention Engine (`internal/scanner`)
- Implement bounded outbound inspection combining:
  - Exact & normalized registered-secret matching.
  - Known credential signatures (GitHub PAT/fine-grained tokens, AWS keys, Slack tokens, PEM private keys, Bearer headers).
  - Context-aware Shannon entropy scanning.
  - Bounded Base64 and URL decoding (strict depth, byte size, and execution timeout limits).
- Never persist matched plaintext secrets in audit logs; emit redacted evidence and classification.
- Evaluate true positives, false positives, and false negatives against a benign corpus (UUIDs, SHA hashes, source code) and synthetic secrets.

### Phase 6: Request-Bound Human Approval (`internal/approval`)
- Generate cryptographic SHA-256 request-bound challenges binding: principal, auth context, tool, provider, action, normalized resource, canonical JSON arguments, managed object IDs + content hashes, policy version, expiration timestamp, and unique cryptographic nonce.
- Implement atomic one-time consumption (`sync.Mutex` + persistent state) and immediate policy re-verification prior to execution.
- Expose approval resolution exclusively through the authenticated Management API and human CLI (`aegis approve`), never as an agent-callable MCP tool.

### Phase 7: Worker Supervision and Enforced Isolation (`internal/isolation`)
- Implement trusted worker manifest validation (fixed executable paths, explicit argument lists, sanitized minimal environment, bounded output, execution timeouts).
- Implement Docker Linux container supervisor (`--network none`, non-root `--user`, `--read-only`, `--cap-drop ALL`, `--security-opt no-new-privileges`, `--pids-limit`, CPU/memory quotas, no Docker socket mounts).
- Enforce fail-closed startup check: when `mode: enforce` is requested and Docker/WSL is unavailable, refuse execution with `ISOLATION_UNAVAILABLE`.

### Phase 8: Secure Telemetry and Audit Persistence (`internal/telemetry`)
- Implement SQLite-backed durable audit storage with pre-persistence redaction, execution-intent pre-logging for sensitive writes, and post-execution outcome reconciliation.
- Support optional SHA-256 hash-chained tamper-evident audit records (`prev_hash` -> `record_hash`) with an integrity verification routine.
- Stream live redacted events via authenticated Server-Sent Events (SSE).

### Phase 9: Security Management API (`internal/management`)
- Bind to `127.0.0.1` by default with token authentication (`Authorization: Bearer` / session header), Origin/CSRF verification, security headers, and bounded payloads.
- Implement all required `/api/v1/*` endpoints and OpenAPI 3.0 specification (`schemas/openapi.yaml`).

### Phase 10: Frontend Security Command Center (`web/`)
- Build a high-density dark-themed React + TypeScript + Vite + Tailwind CSS + Lucide + interactive SVG/Canvas DAG Flow dashboard.
- Implement all 9 operational views backed strictly by live backend APIs: Overview, Live Security Events, Information Flow Graph, Capability Policy Manager, Approval Center, Credential Vault, Worker Management, Policy Replay, and Settings & Diagnostics.

### Phase 11: Antigravity & MCP Client Integration (`integrations/`)
- Generate verified MCP configuration templates for Google Antigravity, Claude Code, and Cursor using `aegis.exe serve --transport stdio`.
- Provide documentation, health check instructions, and end-to-end verification scripts.

### Phase 12: Policy Learning and Historical Replay (`internal/replay`)
- Aggregate observed tool calls in Observe/Learn mode into candidate least-privilege capability rules requiring human confirmation.
- Replay historical normalized audit decision inputs against proposed YAML policies completely side-effect-free, categorizing diffs (`allowed_to_denied`, `denied_to_allowed`, `unchanged`, `indeterminate`).

### Phase 13–15: Adversarial Testing, Fuzzing, Benchmarking & Packaging
- Execute synthetic adversarial test suite (`test/adversarial`), Go fuzz targets (`test/fuzz`), and latency/throughput benchmarks (`test/benchmarks`).
- Build full CLI (`aegis version|init|doctor|up|down|status|serve|vault|policy|learn|audit|approve|replay|bench`) and PowerShell lifecycle scripts (`scripts/*.ps1`).
