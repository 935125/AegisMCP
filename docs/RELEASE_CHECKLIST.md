# AegisMCP 2.0 — Release Checklist (`docs/RELEASE_CHECKLIST.md`)

## Pre-Release Verification

- [x] **Repository Audit Complete** (`docs/ENVIRONMENT_AUDIT.md`)
- [x] **Threat Model & Security Perimeter Documented** (`docs/THREAT_MODEL.md`, `docs/SECURITY_BOUNDARIES.md`)
- [x] **Architecture Documented** (`docs/ARCHITECTURE.md`)
- [x] **Implementation Decisions Tracked** (`docs/DECISIONS.md`)
- [x] **Backend Compiles Cleanly** (`go build ./...` zero errors, CGO_ENABLED=0)
- [x] **`go vet` Clean** (zero warnings)
- [x] **Unit & Integration Tests Pass** (`go test ./...` 100% pass)
- [x] **Adversarial Security Test Suite Passes** (`test/adversarial` 10/10 tests passed)
- [x] **Fuzzing Passes** (>580,000 executions with zero panics)
- [x] **Performance Benchmarks Met** (Policy eval 96 ns vs 1 ms target; IFC eval 21 ns)
- [x] **React Security Dashboard Builds** (`npm run build` zero errors)
- [x] **Windows Executable Generated** (`bin/aegis.exe`, 14.3 MB)
- [x] **Lifecycle PowerShell Scripts Verified** (`Build-Aegis.ps1`, `Test-Aegis.ps1`, `Start-Aegis.ps1`, `Stop-Aegis.ps1`)
- [x] **Antigravity MCP Integration Documented & Configured** (`integrations/antigravity/`)
- [x] **Zero Hardcoded Secrets / Synthetic Mock Fixtures Only**
- [x] **Fail-Closed Enforce Mode Verified** (`ISOLATION_UNAVAILABLE` triggered when Docker absent)
