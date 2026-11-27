# Remediation Backlog (`docs/REMEDIATION_BACKLOG.md`)

| Priority | Task ID | Description | Affected Packages | Target Phase | Status |
|---|---|---|---|---|---|
| **P0** | **REM-01** | Eliminate caller-supplied `session_id` taint evasion; bind context to transport connection | `internal/identity`, `internal/gateway` | Phase 1 | IN PROGRESS |
| **P0** | **REM-02** | Coordinate single-instance daemon vs stdio bridge to eliminate port 8787 clashes | `cmd/aegis`, `internal/management` | Phase 1 | IN PROGRESS |
| **P1** | **REM-03** | Implement downstream synthetic MCP worker proxy with schema hashing & drift detection | `internal/gateway`, `internal/proxy` | Phase 2 | PENDING |
| **P1** | **REM-04** | Formalize IFC lattice and context contamination for unmanaged raw content | `internal/provenance`, `internal/identity` | Phase 3 | PENDING |
| **P1** | **REM-05** | Add SQLite persistence to provenance store for durable lineage across restarts | `internal/provenance`, `internal/telemetry` | Phase 3 | PENDING |
| **P1** | **REM-06** | Implement execution-intent pre-logging and crash reconciliation in telemetry | `internal/telemetry`, `internal/broker` | Phase 8 | PENDING |
| **P1** | **REM-07** | Implement backend Policy Replay Engine (`internal/replay`) and `/api/v1/replay` | `internal/replay`, `internal/management` | Phase 9 | PENDING |
| **P1** | **REM-08** | Implement formal DLP evaluation benchmark (Precision, Recall, F1 against evaluation corpus) | `test/benchmarks`, `internal/scanner` | Phase 5 | PENDING |
| **P2** | **REM-09** | Embed compiled React frontend into `aegis.exe` using `//go:embed` | `cmd/aegis`, `internal/management` | Phase 10 | PENDING |
| **P2** | **REM-10** | Implement research baseline comparative evaluation harness (Baselines A, B, C, D) | `test/research` | Phase 13 | PENDING |
