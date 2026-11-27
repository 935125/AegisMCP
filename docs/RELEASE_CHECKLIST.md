# AegisMCP 3.0 — Release Checklist (`docs/RELEASE_CHECKLIST.md`)

## Pre-Release Verification & Acceptance Gates

### 1. Independent Audit & Traceability
- [x] **Independent Implementation Audit Complete** (`docs/INDEPENDENT_IMPLEMENTATION_AUDIT.md`)
- [x] **Requirements Traceability Matrix Complete** (`docs/REQUIREMENTS_TRACEABILITY_MATRIX.md`)
- [x] **Security Gap Analysis Catalogued & Resolved** (`docs/SECURITY_GAP_ANALYSIS.md`, `docs/REMEDIATION_BACKLOG.md`)
- [x] **Baseline Verification Documented** (`docs/BASELINE_VERIFICATION.md`)

### 2. Trust Boundaries & Security Invariants
- [x] **Connection-Bound Context Enforcement** (Transport lifecycle isolates context; prevents session reset taint evasion)
- [x] **Default Deny & Fail-Closed Behavior** (All unmapped tools, actions, and invalid contexts fail closed)
- [x] **Stdio Protocol Separation Verified** (Stdout reserved exclusively for JSON-RPC 2.0 frames; diagnostics to stderr)
- [x] **Zero Credential Exposure** (Windows DPAPI vault; synthetic test tokens only; secrets never logged or exposed)
- [x] **Fail-Closed Enforce Mode** (`ISOLATION_UNAVAILABLE` triggered honestly when Docker/Linux isolation absent)

### 3. Downstream MCP Proxying & Schema Integrity
- [x] **Tool Namespace Prefixing Enforced** (`<worker>__<tool>` separation prevents name collisions)
- [x] **Tool Allowlisting Verified** (Only explicit allowlisted tools are registered and surfaced)
- [x] **Tool Schema Drift Detection Active** (SHA-256 schema hashing detects alterations and fails closed)
- [x] **Provenance Assigned to Downstream Responses** (All downstream outputs receive opaque handles and lattice labels)

### 4. Provenance-Aware Information Flow Control 2.0
- [x] **Formal IFC Lattice Model Documented** (`docs/IFC_FORMAL_MODEL.md`)
- [x] **Provenance Security Invariants Verified** (`docs/PROVENANCE_SECURITY_INVARIANTS.md`)
- [x] **Trusted Transformations Implemented** (`CONCAT`, `PROJECT`, `REDACT`, `FILTER`, `METADATA`, `SUMMARIZE`)
- [x] **Redaction Monotonicity Invariant Verified** (Redaction preserves classification; cannot declassify without authorized declassification)
- [x] **Lineage Loss & Context Exposure Analyzed** (`docs/LINEAGE_LOSS_AND_CONTEXT_EXPOSURE.md`, `docs/IFC_LIMITATIONS.md`)

### 5. Telemetry, Audit & Replay Simulation
- [x] **Durable Intent Pre-Logging Verified** (`RecordIntent` logs pre-write intent before provider execution)
- [x] **Crash Recovery Reconciled** (Orphaned pending intents automatically marked `INDETERMINATE` upon restart)
- [x] **SHA-256 Hash Chaining Verified** (Audit log tamper-evidence verified from genesis)
- [x] **Counterfactual Policy Replay Implemented** (`internal/replay` simulates decisions side-effect-free)

### 6. Build, Test, Benchmark & Research Verification
- [x] **Backend Compiles Cleanly** (`go build ./...` zero errors, CGO_ENABLED=0)
- [x] **`go vet` Clean** (Zero warnings across entire codebase)
- [x] **Unit & Integration Tests Pass** (`go test ./...` 100% pass across all 11 packages)
- [x] **Adversarial Security Test Suite Passes** (`test/adversarial` 10/10 tests passed)
- [x] **Fuzz Testing Passes** (>580,000 executions with zero panics)
- [x] **Quantitative DLP Evaluation Meets Targets** (Precision: 90.5%, Recall: 95.0%, F1: 92.7% across 40 items)
- [x] **Sub-Millisecond Performance Benchmarks Met** (Policy eval 96 ns; IFC eval 21 ns; 100 concurrent workers 20 ns)
- [x] **Comparative Research Evaluation Matrix Passes** (`test/research` verifies Baselines A, B, C, D across 4 scenarios)
- [x] **Research Methodology & Threats to Validity Documented** (`docs/RESEARCH_CONTRIBUTION.md`, `docs/EXPERIMENTAL_METHODOLOGY.md`, `docs/BASELINE_COMPARISON.md`, `docs/EXPERIMENTAL_RESULTS.md`, `docs/THREATS_TO_VALIDITY.md`)

### 7. Packaging, UI & Release Engineering
- [x] **Frontend Builds & Passes Typechecking** (`npm run typecheck`, `npm run build` zero errors)
- [x] **Embedded Web UI Verified** (Compiled `web/dist` embedded into `bin/aegis.exe` via `web/embed.go`, served on `/`)
- [x] **Deterministic E2E Demo Script Verified** (`scripts/Demo-Aegis.ps1` runs clean stdio JSON-RPC simulation)
- [x] **Lifecycle PowerShell Scripts Verified** (`Build-Aegis.ps1`, `Test-Aegis.ps1`, `Start-Aegis.ps1`, `Stop-Aegis.ps1`)
- [x] **Software Bill of Materials & Dependency Inventory Documented** (`docs/SBOM.md`, `docs/DEPENDENCY_INVENTORY.md`)
- [x] **Antigravity MCP Integration Documented & Configured** (`integrations/antigravity/`)
