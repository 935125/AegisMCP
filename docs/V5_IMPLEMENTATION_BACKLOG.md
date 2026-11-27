# AegisMCP 5.0 — Implementation Backlog & Engineering Roadmap

## 1. Overview and Engineering Methodology

This backlog operationalizes the remediation of all audit findings and implements the core objectives of AegisMCP 5.0.

The implementation is structured into 10 cohesive, verified phases:
- **Phase 0:** Independent Baseline Audit (COMPLETED)
- **Phase 1:** Formalize Protection Boundaries (A, B, C, D)
- **Phase 2:** Genuine Windows Security Enforcement & Transparent Mode Reporting
- **Phase 3:** Identity & Session Hardening with Cryptographic Resumption
- **Phase 4:** Formal IFC 4.0 & Lattice Monotonicity Proofs
- **Phase 5:** Credential Broker Hardening & Canary Secret Tracing
- **Phase 6:** Scientifically Valid DLP Evaluation (1,000+ Stratified Samples)
- **Phase 7:** Whole-Pipeline End-to-End Performance Benchmarking
- **Phase 8:** Real MCP & Antigravity Client Integration
- **Phase 9:** Frontend Security Command Center V5 & UI Enhancements
- **Phase 10:** Final Verification, Comprehensive Documentation & Release Packaging

---

## 2. Phase-by-Phase Backlog

### Phase 1: Formalize Protection Boundaries (A, B, C, D)
- **Objective:** Explicitly define and tag the four protection boundaries across data structures, telemetry, and policy evaluations.
- **Tasks:**
  1. Add `ProtectionBoundary` type in `internal/policy` and `internal/telemetry`:
     - `BoundaryA` (`BOUNDARY_A_GATEWAY`): Gateway-mediated MCP tool calls.
     - `BoundaryB` (`BOUNDARY_B_BROKER`): Broker-mediated external API access.
     - `BoundaryC` (`BOUNDARY_C_CONTAINER`): Supervised container worker execution.
     - `BoundaryD` (`BOUNDARY_D_HOST`): Host process execution (cooperative only).
  2. Update `AuditEvent` schema in `internal/telemetry/store.go` to record `protection_boundary`.
  3. Update `internal/gateway/gateway.go` and `internal/broker/broker.go` to stamp appropriate boundary tags.
  4. Unit test: Verify boundary tags are populated in all audit events and API responses.

### Phase 2: Genuine Windows Security Enforcement & Transparent Mode Reporting
- **Objective:** Separate process supervision from network socket isolation and report honest enforcement state.
- **Tasks:**
  1. Refactor `internal/enforcer/windows.go`:
     - Differentiate Job Object process quota/lifecycle supervision from network filtering.
     - Check for Administrator privileges and report `COOPERATIVE` mode when unprivileged.
     - Provide explicit status explaining that raw sockets are not intercepted without WFP/AppContainers.
  2. Implement AppContainer / Restricted Token capability probing if elevated.
  3. Ensure failure to enforce kernel-level isolation when `enforced` is required returns `ENFORCEMENT_UNAVAILABLE`.
  4. Write `docs/V5_WINDOWS_ENFORCEMENT.md`.

### Phase 3: Identity & Session Hardening with Cryptographic Resumption
- **Objective:** Prevent session hijacking across reconnects with HMAC-SHA256 session resumption tickets.
- **Tasks:**
  1. Update `internal/identity/session.go`:
     - Generate a cryptographically random 256-bit `ResumptionSecret` per session.
     - Mint `ResumptionTicket` containing HMAC-SHA256 signature of `session_id + agent_id + created_at`.
     - Implement `ResumeSession(sessionID, ticket string)` verifying HMAC before allowing session reattachment.
  2. Update `internal/gateway/gateway.go` to handle session resumption tickets during handshake.
  3. Add unit and adversarial tests verifying that invalid tickets or stolen session IDs are rejected.

### Phase 4: Formal IFC 4.0 & Lattice Monotonicity
- **Objective:** Mathematically specify and experimentally verify the Information Flow Control lattice properties.
- **Tasks:**
  1. Implement property-based tests in `internal/provenance`:
     - Monotonicity: $\forall a, b: a \le a \sqcup b$.
     - Commutativity: $a \sqcup b = b \sqcup a$.
     - Associativity: $(a \sqcup b) \sqcup c = a \sqcup (b \sqcup c)$.
     - Idempotence: $a \sqcup a = a$.
  2. Add formal verification assertions covering confidential declassification and workspace boundaries.
  3. Create `docs/V5_IFC_FORMAL_MODEL.md`.

### Phase 5: Credential Broker Hardening & Canary Secret Tracing
- **Objective:** Eliminate credential leakage and implement automated canary secret tracing.
- **Tasks:**
  1. Add URL canonicalization (scheme, port, path, punycode normalization) to `internal/broker/broker.go`.
  2. Implement Canary Secret Tracing in `internal/vault/vault.go` and `internal/scanner/scanner.go`:
     - Register synthetic canary secrets.
     - Implement canary auditing scanner verifying zero leakage across stderr, stdout, error messages, and audit exports.
  3. Create `docs/V5_CREDENTIAL_SECURITY.md`.

### Phase 6: Scientifically Valid DLP Evaluation (1,000+ Stratified Samples)
- **Objective:** Replace the 60-item corpus with a scientifically defensible, stratified 1,000+ sample evaluation framework.
- **Tasks:**
  1. Generate stratified synthetic datasets in `test/benchmarks/testdata/`:
     - Development set: 300+ items.
     - Validation set: 200+ items.
     - Frozen held-out test set: 500+ items.
  2. Benchmark 5 detector variants: Regex-only, Entropy-only, Signature-only, AegisMCP 4.0 scanner, and Refined AegisMCP 5.0 scanner.
  3. Calculate Precision, Recall, Specificity, FPR, FNR, and Wilson score 95% confidence intervals.
  4. Create `docs/V5_DLP_DATASET_METHODOLOGY.md` and `docs/V5_DLP_EVALUATION.md`.

### Phase 7: Whole-Pipeline End-to-End Performance Benchmarking
- **Objective:** Measure real-world latency and throughput across the complete 9-stage security pipeline.
- **Tasks:**
  1. Implement end-to-end benchmark in `test/benchmarks/pipeline_test.go`:
     - Payload sizes: 1KB, 64KB, 256KB, 1MB.
     - Concurrency levels: 1, 10, 50, 100 concurrent sessions.
     - Record p50, p95, p99 latencies, allocations, and operations per second.
  2. Create `docs/V5_END_TO_END_BENCHMARKS.md` and `docs/V5_ABLATION_RESULTS.md`.

### Phase 8: Real MCP & Antigravity Client Integration
- **Objective:** Verify seamless integration with standard MCP clients and Google Antigravity.
- **Tasks:**
  1. Verify JSON-RPC 2.0 handshake, schema discovery, and tool execution.
  2. Validate crash recovery and state reconstruction.
  3. Create `docs/V5_REAL_MCP_INTEGRATION.md` and `docs/V5_CRASH_RECOVERY.md`.

### Phase 9: Frontend Security Command Center V5
- **Objective:** Expose protection boundaries, empirical evaluation metrics, and session resumption in the React UI.
- **Tasks:**
  1. Update UI types and state in `web/src/types.ts`.
  2. Add Protection Boundary badges (A, B, C, D) to telemetry and policy screens.
  3. Render scientific DLP evaluation charts and confidence intervals.
  4. Verify build and run tests (`npm run typecheck && npm run test && npm run build`).

### Phase 10: Final Verification, Comprehensive Documentation & Release Packaging
- **Objective:** Produce final specification documents, run full test suite, build release binary, and verify SHA-256 integrity.
- **Tasks:**
  1. Write `docs/V5_THREAT_MODEL.md`, `docs/V5_SECURITY_LIMITATIONS.md`, `docs/V5_RELEASE_READINESS.md`.
  2. Execute `Build-Aegis.ps1` and `Test-Aegis.ps1`.
  3. Verify release binary SHA-256 and confirm 100% test pass rate.
