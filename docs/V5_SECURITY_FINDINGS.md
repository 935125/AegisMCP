# AegisMCP 5.0 — Security Findings & Vulnerability Analysis

## 1. Overview and Assessment Scope

This document details security vulnerabilities, architectural overclaims, and methodological weaknesses discovered during the zero-trust independent baseline audit of AegisMCP 4.0 (commit `1222bf9`).

Each finding includes:
- **Severity Classification** (Critical, High, Medium, Low, Informational)
- **Affected Components & Source Paths**
- **Vulnerability Description & Root Cause**
- **Exploitation Scenario / Threat Vector**
- **Remediation Specification for AegisMCP 5.0**

---

## 2. Detailed Findings

### FINDING-01 [HIGH]: OS Egress Enforcement Semantic Ambiguity
- **Severity:** High
- **Components:** `internal/enforcer/windows.go`, `internal/enforcer/enforcer.go`, `docs/V4_ENFORCEMENT_MODEL.md`
- **Root Cause:** The Windows enforcer uses `kernel32.dll` Job Objects (`CreateJobObjectW`, `AssignProcessToJobObject`). While Job Objects enforce process tree termination and resource ceilings (memory, CPU, active process count), they **do not inspect or drop raw IP packets** emitted by managed processes. An agent running on the host (Boundary D) that bypasses the MCP gateway and opens a direct raw TCP socket (e.g., via `net.Dial` or `curl`) would not be intercepted by a Job Object alone.
- **Threat Vector:** If an agent escapes the MCP protocol gateway and runs malicious native code on the host, it could bypass the outbound HTTP proxy if unprivileged and not mediated by Windows Filtering Platform (WFP) or AppContainers.
- **Remediation for V5.0:**
  1. Clearly delineate the four protection boundaries: Boundary A (Gateway), Boundary B (Broker), Boundary C (Isolated Container), and Boundary D (Host Agent).
  2. In unprivileged Windows environments without WFP drivers or AppContainer tokens, report OS enforcement status as `COOPERATIVE`, not `ENFORCED`.
  3. Never claim network packet filtering for Boundary D unless OS-level socket filtering is cryptographically and operationally verified.

---

### FINDING-02 [MEDIUM]: DLP Evaluation Corpus Lacks Experimental Separation
- **Severity:** Medium
- **Components:** `test/benchmarks/dlp_eval_test.go`
- **Root Cause:** The quantitative evaluation corpus in `dlp_eval_test.go` evaluates 60 statically hand-curated items (30 sensitive, 30 benign) in a single test function without separate development, validation, and held-out test splits.
- **Threat Vector:** Methodological vulnerability to data leakage, pattern overfitting, and lack of statistical significance. A small 60-item corpus cannot provide defensible 95% confidence intervals or measure false positive rates across complex modern codebases.
- **Remediation for V5.0:**
  1. Construct a rigorous, stratified synthetic evaluation suite of $\ge 1,000$ samples:
     - Development Set: 300+ samples.
     - Validation Set: 200+ samples.
     - Frozen Held-Out Test Set: 500+ samples.
  2. Implement fixed generation seeds and independent generator templates to prevent cross-set leakage.
  3. Benchmark 5 detector variants: Regex-only, Entropy-only, Signature/Vault-only, Existing AegisMCP 4.0, and Refined AegisMCP 5.0 Context-Aware Scanner.
  4. Calculate Precision, Recall, F1, Specificity, FPR, and FNR with Wilson score confidence intervals.

---

### FINDING-03 [MEDIUM]: Session Reconnection Lacks Cryptographic Resumption Token
- **Severity:** Medium
- **Components:** `internal/identity/session.go`, `internal/gateway/gateway.go`
- **Root Cause:** While initial session creation generates a high-entropy `ses_<32hex>` identifier and binds it to the transport stream, session reconnect handling does not require an authenticated cryptographic ticket (e.g., HMAC-SHA256 resumption token) proving ownership of the disconnected session.
- **Threat Vector:** In multi-client or loopback environments where session IDs might be observed in logs or process memory, an unauthorized client could attempt to reconnect to an existing session without proving possession of a secret authentication key.
- **Remediation for V5.0:**
  1. Introduce `SessionResumptionToken` — a signed HMAC-SHA256 ticket minted at session creation and given exclusively to the authorized transport client.
  2. Require verification of this resumption ticket before re-attaching taint context across reconnects.
  3. Maintain strict taint continuity across reconnects while preventing cross-session spoofing.

---

### FINDING-04 [MEDIUM]: Protection Boundaries A/B/C/D Not Formally Propagated
- **Severity:** Medium
- **Components:** `internal/telemetry/store.go`, `internal/gateway/gateway.go`, `web/src/types.ts`
- **Root Cause:** Audit logs, telemetry events, and management dashboard views do not explicitly tag which protection boundary mediated each decision (Boundary A: Gateway, Boundary B: Broker, Boundary C: Container, Boundary D: Host).
- **Threat Vector:** Security operators and auditors cannot easily determine whether an operation was protected by strict container isolation, gateway protocol mediation, or cooperative process monitoring.
- **Remediation for V5.0:**
  1. Add `ProtectionBoundary` enum (`BOUNDARY_A_GATEWAY`, `BOUNDARY_B_BROKER`, `BOUNDARY_C_CONTAINER`, `BOUNDARY_D_HOST`) to all audit records, policy evaluation results, and telemetry schemas.
  2. Display clear boundary visual indicators in the React Security Command Center.

---

### FINDING-05 [LOW]: Incomplete Canary Secret Registration Across Channel Sinks
- **Severity:** Low
- **Components:** `internal/vault/vault.go`, `internal/scanner/scanner.go`, `internal/telemetry/store.go`
- **Root Cause:** The credential vault contains synthetic test tokens, but does not provide an automated Canary Secret Tracing subsystem that registers canary values and scans all diagnostic channels (stderr, JSON-RPC errors, audit log exports) for unintentional canary leakage.
- **Threat Vector:** If a downstream tool or internal error leaks a vaulted token into an unredacted log or error payload, it might not trigger an immediate security alert.
- **Remediation for V5.0:**
  1. Implement automated Canary Secret Registration in `internal/vault`.
  2. Implement a canary verification test asserting zero leakage across logs, stderr, errors, and tool outputs.

---

### FINDING-06 [LOW]: Lack of Full-Pipeline End-to-End Latency Benchmarks
- **Severity:** Low
- **Components:** `test/benchmarks/benchmark_test.go`, `test/benchmarks/pipeline_test.go`
- **Root Cause:** Existing benchmarks evaluate individual micro-operations (DLP scan, IFC join, HMAC computation) or small synthetic pipelines, but have not measured the complete 9-stage pipeline under high payload volumes (1KB, 64KB, 256KB, 1MB) and concurrent sessions (1, 10, 50, 100).
- **Remediation for V5.0:**
  1. Implement comprehensive whole-pipeline end-to-end performance benchmarks in `test/benchmarks/pipeline_test.go`.
  2. Measure p50, p95, p99 latency across payload tiers and concurrency levels.
