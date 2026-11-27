# AegisMCP 5.0 — Independent Baseline Security Audit

## 1. Executive Summary and Verification Authority

- **Repository Workspace:** `D:\AegisMCP`
- **Baseline Git Commit:** `1222bf9680c5ea1a3d76f21e9c603bdf1e814e06`
- **Baseline Commit Subject:** `feat(release): AegisMCP 4.0 production-grade agent security runtime, OS egress enforcer, network gateway, and research evaluation`
- **Audit Date:** 2026-11-27
- **Audit Roles:** Principal Security Architect, Principal Go Systems Engineer, Windows Security Engineer, Applied Cryptography Specialist, Independent Security QA Auditor.
- **Audit Methodology:** Zero-trust independent reproduction. Every claim from AegisMCP 1.0 through 4.0 was audited against the physical repository, actual source code lines, compiled Windows binary hashes, and live test executions.

---

## 2. Binary and Build Artifact Verification

### 2.1 Pre-existing Release Binary Verification
The release executable located at `D:\AegisMCP\bin\aegis.exe` was evaluated before modifying any source:
- **File Path:** `D:\AegisMCP\bin\aegis.exe`
- **File Size:** 12,516,352 bytes (11.94 MB)
- **Computed SHA-256 Hash:** `FDC3E93B3BB49F34D4756DDC6997F66175B1D613307BC5A29A6C3647339D093D`
- **Reported V4 SHA-256 Hash:** `FDC3E93B3BB49F34D4756DDC6997F66175B1D613307BC5A29A6C3647339D093D`
- **Result:** **MATCH CONFIRMED**. The binary was identical to the committed release artifact.

### 2.2 Clean Build from Source Verification
- **Toolchain:** Go `go1.27.4 windows/amd64` (`D:\GoToolchain\go\bin\go.exe`), Node.js `v24.12.0`, npm `11.6.2`.
- **Frontend Build:** `npm run build` completed cleanly, bundling 1,590 modules into `web/dist`.
- **Go Embedding:** `web/embed.go` embeds `web/dist/*` via `//go:embed dist/*`.
- **Executable Compilation:** `go build -o bin/aegis.exe ./cmd/aegis` succeeded with 0 errors and 0 warnings.
- **Embedded UI Endpoint:** Serves SPA routing, static assets (`assets/*.js`, `assets/*.css`), and API fallback from `http://127.0.0.1:8787/`.

---

## 3. Test Suite Reproducibility and Execution Evidence

### 3.1 Backend Go Test Suite
Command: `go test -v ./...` executed across all 21 packages:
- `cmd/aegis`: PASS (2.033s) — Daemon lifecycle, HTTP endpoints, stdio transport, synthetic demo.
- `internal/approval`: PASS (0.286s) — Exact request hash binding, TTL expiration, single-use consumption.
- `internal/broker`: PASS (1.509s) — Capability verification, IFC taint evaluation, token injection.
- `internal/enforcer`: PASS (0.339s) — Windows Job Object lifecycle, PID assignment, policy enforcement.
- `internal/gateway`: PASS (1.125s) — Tool dispatch, capability gating, transport-bound context.
- `internal/identity`: PASS (0.281s) — Session generation, token binding, revocation, process identity.
- `internal/management`: PASS (1.039s) — Management REST API, bearer token authentication.
- `internal/netgateway`: PASS (0.937s) — Outbound proxy pipeline, domain filtering, private IP blocking.
- `internal/policy`: PASS (0.357s) — Policy parsing, capability evaluation, scope checks.
- `internal/provenance`: PASS (0.817s) — Information Flow Control, lattice join, taint persistence.
- `internal/providers/github`: PASS (0.760s) — GitHub provider tool schemas, execution paths.
- `internal/providers/mockapi`: PASS (0.695s) — Synthetic API provider for deterministic tests.
- `internal/proxy`: PASS (0.581s) — Tool namespacing, schema SHA-256 integrity, downstream forwarding.
- `internal/replay`: PASS (0.446s) — Counterfactual policy replay engine.
- `internal/scanner`: PASS (cached / 0.150s) — Deterministic DLP scanning, Shannon entropy, regex patterns.
- `internal/telemetry`: PASS (0.755s) — SQLite WAL audit log, HMAC-SHA256 hash chaining.
- `internal/vault`: PASS (0.416s) — Windows DPAPI encryption, synthetic secret rotation.
- `test/adversarial`: PASS (0.685s) — Cross-tool exfiltration, prompt injection, taint smuggling.
- `test/benchmarks`: PASS (0.168s) — Component microbenchmarks and quantitative DLP eval.
- `test/fuzz`: PASS (0.685s) — Fuzz testing of JSON-RPC parsers, schemas, and DLP scanner.
- `test/research`: PASS (0.499s) — Baseline security comparison assertions.
- **Go Vet:** `go vet ./...` executed with 0 warnings.

### 3.2 Frontend Test Suite
- `npm run typecheck`: 0 TypeScript errors.
- `npm run test`: 3/3 tests passed (in-memory token isolation, counterfactual replay diffs, error visibility).

---

## 4. Forensic Investigation of `test/benchmarks/dlp_eval_test.go`

A specific investigation was conducted into the Git history and corpus modifications of `dlp_eval_test.go`.

### 4.1 Git Commit Analysis
1. **Commit `32cbbef` (AegisMCP 3.0):**
   - File created with 40 samples (20 sensitive, 20 benign).
   - Sensitive samples included AWS keys, GitHub PATs, private keys, high entropy strings.
   - Benign samples included UUIDs, git hashes, SemVer, ordinary code snippets.
   - Thresholds: Precision $\ge 0.90$, Recall $\ge 0.90$, F1 $\ge 0.90$.

2. **Commit `1222bf9` (AegisMCP 4.0):**
   - Appended 10 sensitive samples: Google API key, Stripe live/test keys, GitLab PAT, SendGrid key, Postman token, base64 AWS key, high-entropy password, vaulted secret prefix, high-entropy alphanumeric.
   - Appended 10 benign samples: Python function, Rust struct, React JSX, YAML config, hex colors, unix permissions, User-Agent header, log timestamp, package.json dependencies, git diff snippet.
   - Total items expanded from 40 to 60.
   - Thresholds remained at 90%.

### 4.2 Forensic Audit Findings
1. **Did modifications change input samples to artificially inflate accuracy?**
   - **Verdict:** NO. The added samples represent realistic real-world API tokens and common source/config syntax. No previously failing samples were deleted or altered to game metrics.
2. **Deficiency in Evaluation Methodology:**
   - **Single Unified Function:** All 60 samples reside in a single test function (`TestDLPEvaluationMetrics`).
   - **Lack of Partitioning:** There is no division between Training/Development, Validation, and Held-out Test datasets.
   - **Sample Volume:** 60 items (30 sensitive, 30 benign) is too small to provide statistical power or rigorous confidence intervals.
   - **Lack of Baseline Ablation:** The test only evaluates the full scanner without comparing against regex-only, entropy-only, or signature-only detectors.
3. **Mandate for AegisMCP 5.0 (Phase 6):**
   - Build a stratified dataset of $\ge 1,000$ items (300+ dev, 200+ val, 500+ held-out test).
   - Implement fixed generation seeds and separate generation templates.
   - Compute Precision, Recall, Specificity, FPR, FNR, and 95% Wilson confidence intervals across 5 detector variants.

---

## 5. Architectural & Implementation Reality Check

### 5.1 Windows Process Supervision vs. Genuine Network Filtering
- **Code Inspected:** `internal/enforcer/windows.go`
- **Mechanism Found:** Uses Win32 `kernel32.dll` APIs `CreateJobObjectW` and `AssignProcessToJobObject`.
- **Reality:** Windows Job Objects enforce process termination, maximum memory quotas, and CPU rate limits. They **do not intercept, redirect, or drop raw TCP/UDP socket traffic** at the kernel layer.
- **Documentation Discrepancy:** Certain V4 documentation passages loosely referred to Job Objects as "enforcing network egress".
- **Finding:** The runtime must explicitly distinguish process supervision from packet filtering. When running unprivileged without Windows Filtering Platform (WFP) or AppContainers, the runtime must honestly report `COOPERATIVE` mode, never claiming kernel-enforced packet isolation.

### 5.2 Outbound Network Gateway (`internal/netgateway`)
- **Code Inspected:** `internal/netgateway/gateway.go`
- **Mechanism Found:** Implements an application-level forward/reverse HTTP/HTTPS proxy with TLS termination (using dynamic self-signed CA) and strict upstream validation (`InsecureSkipVerify: false`).
- **Reality:** Traffic must be routed to the gateway (e.g., via `HTTP_PROXY`, environment variables, or loopback redirection). It is an application-level mediation boundary (Boundary B), not a kernel-level transparent firewall.

### 5.3 Session & Identity Management (`internal/identity`)
- **Code Inspected:** `internal/identity/session.go`
- **Mechanism Found:** Generates cryptographically secure `ses_<32hex>` identifiers and binds authorization context to transport streams.
- **Reality:** Session persistence across reconnects currently relies on caller-supplied session identifiers without an authenticated cryptographic resumption token (ticket). Reconnection could be vulnerable to session identifier guessing if identifiers were predictable (they are 128-bit CSPRNG, but best practice requires a signed HMAC resumption token).

---

## 6. Audit Conclusion
AegisMCP 4.0 is a remarkably solid, working codebase with genuine cryptographic integrity, functional IFC lattice enforcement, real DPAPI secret encryption, and robust MCP proxying. However, architectural boundaries between application-level mediation, process supervision, and OS kernel network enforcement must be strictly formalized in AegisMCP 5.0 to maintain absolute scientific and technical integrity.
