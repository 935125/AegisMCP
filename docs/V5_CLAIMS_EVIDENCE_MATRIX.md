# AegisMCP 5.0 — Security Claims vs. Reproducible Evidence Matrix

## 1. Classification Taxonomy

Every architectural claim made across AegisMCP 1.0 through 4.0 is classified under one of the following evidence levels:

- **`VERIFIED_REAL_EXECUTION`**: Proven by inspecting live running processes, production Windows binaries, or OS kernel interactions.
- **`VERIFIED_UNIT_TEST`**: Proven by deterministic, reproducible automated Go/Node unit tests in the repository.
- **`VERIFIED_INTEGRATION_TEST`**: Proven by end-to-end integration tests involving client-server communication.
- **`SIMULATED`**: Implemented using synthetic fixtures, mock servers, or simulated network environments.
- **`IMPLEMENTATION_STUB`**: Code interface or data structure exists, but the underlying enforcement engine is minimal or placeholder.
- **`UNVERIFIED_CLAIM`**: Claimed in documentation or specifications but lacking executable code or tests.
- **`FALSIFIED`**: Directly contradicted by source code inspection or runtime behavior.

---

## 2. Comprehensive Claims & Evidence Table

| ID | Feature / Security Claim | Reported AegisMCP 4.0 Status | Audited V5.0 Evidence Classification | Actual Code Location & Verification Notes |
|:---|:---|:---|:---|:---|
| **C-01** | Capability-Based Access Control | Enforced default-deny on all MCP tools | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/policy/engine.go:132`. Every tool invocation requires an explicit capability grant matching agent, action, resource, and constraints. Fails closed. |
| **C-02** | Stdio MCP Protocol Proxying | Pure JSON-RPC 2.0 frames on stdout, diagnostics on stderr | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_INTEGRATION_TEST`** | `cmd/aegis/main.go:88`, `internal/proxy/stdio.go`. Stdout carries 0 diagnostic text. Verified with `scripts/Demo-Aegis.ps1`. |
| **C-03** | Downstream MCP Proxying & Tool Namespacing | Multiplexes downstream servers with `server__tool` naming | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/proxy/proxy.go:115`. Namespaces tools deterministically, strips namespace on forward dispatch. |
| **C-04** | Tool Schema SHA-256 Tamper Proofing | Hashes tool schema at discovery, detects dynamic modification | **`VERIFIED_UNIT_TEST`** | `internal/proxy/schema.go:42`, `internal/proxy/security_test.go:45`. Throws `SCHEMA_TAMPERED` if downstream modifies schema. |
| **C-05** | Transport-Bound Identity Context | Caller-supplied session ID ignored on transport binding | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/gateway/gateway.go:185`. Replaces client-supplied ID with server-minted session ID. |
| **C-06** | Information Flow Control (IFC) Lattice | Monotonic taint join: `Public` $\rightarrow$ `Internal` $\rightarrow$ `Confidential` $\rightarrow$ `Restricted` | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/provenance/store.go:95`, `internal/provenance/workspace.go`. Lattice join is strictly monotonic and associative. |
| **C-07** | Cross-Tool Exfiltration Prevention | Reading confidential doc prevents sending to public destination | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_INTEGRATION_TEST`** | `test/adversarial/security_test.go:50`. Taint propagation prevents confidential data from exiting via public sink. |
| **C-08** | Persistent Provenance Graph in SQLite | Graph stored in SQLite WAL mode with causal parent tracking | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/provenance/persistence.go:65`. Schema creates nodes and edges tables with parent hashes. |
| **C-09** | Deterministic DLP Scanner | Regex, high-entropy Shannon calculation, registered secret matching | **`VERIFIED_UNIT_TEST`** | `internal/scanner/scanner.go:85`. Shannon entropy threshold (4.2 bits), regex token matching, zero-leakage vault comparison. |
| **C-10** | DLP Quantitative Benchmark | Precision, Recall, F1 $\ge 90\%$ | **`SIMULATED`** (Small 60-item corpus, unsplit) | `test/benchmarks/dlp_eval_test.go:85`. Passes on 60 curated items. Lacks dev/val/test split and statistical power. Needs Phase 6 upgrade. |
| **C-11** | Windows DPAPI Secret Vaulting | Master key protected with Windows DPAPI `CryptProtectData` | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/dpapi/dpapi_windows.go:45`, `internal/vault/vault.go`. Calls native `CryptProtectData` and `CryptUnprotectData` on Windows. |
| **C-12** | Request-Bound Approvals | Single-use approval token bound to exact request hash | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/approval/engine.go:120`. Token consumed immediately upon verification. Expired after TTL or use. |
| **C-13** | No Self-Approval by AI Agents | Gateway exposes no tool allowing approval consumption | **`VERIFIED_REAL_EXECUTION`** | Audited tool list in `internal/gateway/gateway.go`. Approvals only accessible via authenticated Management API. |
| **C-14** | OS-Level Windows Network Firewall | Windows Job Object blocks raw socket network egress | **`IMPLEMENTATION_STUB`** / **`FALSIFIED`** (as "Firewall") | `internal/enforcer/windows.go:59`. Uses `CreateJobObjectW`. Job Objects manage process limits, NOT raw network sockets. Corrected in V5. |
| **C-15** | Outbound Network Gateway Proxy | Mediates outbound HTTP/HTTPS traffic with TLS intercept | **`VERIFIED_UNIT_TEST`** | `internal/netgateway/gateway.go:138`. Operates as forward proxy with private IP blocking and domain allowlisting. Requires client routing. |
| **C-16** | Container Isolation (Enforce Mode) | Supervised Docker execution with `--network none` | **`VERIFIED_REAL_EXECUTION`** (Fail-closed refusal) | `internal/isolation/supervisor.go:87`. If Docker is absent, honestly refuses activation with `ISOLATION_UNAVAILABLE`. |
| **C-17** | Tamper-Evident Hash-Chained Telemetry | HMAC-SHA256 chained audit logs in SQLite | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/telemetry/store.go:110`. Every log entry embeds previous record hash and computes running HMAC. |
| **C-18** | Counterfactual Policy Replay | Replays historical decisions against candidate policy | **`VERIFIED_REAL_EXECUTION`** & **`VERIFIED_UNIT_TEST`** | `internal/replay/engine.go:68`. Evaluates past requests against new candidate rules without re-executing actions. |
| **C-19** | React Security Command Center UI | Embedded SPA with live policy, telemetry, and approvals | **`VERIFIED_REAL_EXECUTION`** | `web/src/App.tsx`, `web/embed.go`. Embedded directly into Windows binary, serves on `/`. |
| **C-20** | Canary Secret Leakage Defense | Synthetic canary secrets injected to detect exfiltration | **`IMPLEMENTATION_STUB`** | Vault has synthetic tokens, but formal end-to-end canary tracing across all telemetry, stderr, and returns is unintegrated. |

---

## 3. High-Priority Remediation Targets for V5.0
1. **Clarify OS Enforcement (C-14):** Replace claims of "Windows Firewall" with exact delineation: Boundary A (Gateway), Boundary B (Broker), Boundary C (Container), Boundary D (Host Process / Cooperative).
2. **Elevate DLP Evaluation (C-10):** Upgrade from 60 unsplit items to a 1,000+ item stratified corpus with separate train/dev, validation, and held-out test sets.
3. **Session Reconnection Integrity (C-05):** Add HMAC-SHA256 session resumption tickets to prevent session hijacking.
4. **Active Canary Secret Tracing (C-20):** Implement canary tracking that scans all audit exports, error payloads, and stderr streams for synthetic canary values.
