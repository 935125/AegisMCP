# Baseline Verification Report (`docs/BASELINE_VERIFICATION.md`)

**Date:** 2026-11-27  
**Auditor:** AegisMCP Senior Engineering & Security Architecture Team  
**Git HEAD:** `5665e4c1b858c0a0bc3d92e5309507f28456bd78`  
**Host Environment:** Windows 11 Pro (10.0.26100), Intel Core i5-13420H (12 vCPUs), 16 GB RAM  
**Toolchains:** `go version go1.23.4 windows/amd64`, Node.js `v24.12.0`, npm `11.6.2`

---

## 1. Reproduction Results

### 1.1 Git Status & Commit Verification
- `git status`: Working tree clean, branch `master`.
- `git rev-parse HEAD`: `5665e4c1b858c0a0bc3d92e5309507f28456bd78`.
- Recent commits:
  - `5665e4c` — *feat: complete AegisMCP 2.0 release — React dashboard, benchmarks, fuzzing, and documentation*
  - `61c9590` — *feat: AegisMCP 2.0 initial implementation — Phases 0-9*

### 1.2 Compiler & Static Analysis Checks
- `go vet ./...`: **PASSED** (0 warnings, 0 errors).
- `go build ./...`: **PASSED** (0 errors).
- `aegis.exe`: Successfully built to `bin/aegis.exe` (14.3 MB, statically compiled without CGo).

### 1.3 Backend Test Suite (`go test -count=1 ./...`)
- `internal/approval`: **PASS** (0.087s)
- `internal/policy`: **PASS** (0.080s)
- `internal/provenance`: **PASS** (0.089s)
- `internal/scanner`: **PASS** (0.063s)
- `test/adversarial`: **PASS** (0.077s, 10/10 adversarial scenarios verified)
- `test/benchmarks`: **PASS** (0.109s)
- `test/fuzz`: **PASS** (0.291s baseline)

### 1.4 Frontend Verification (`web/`)
- `npm run typecheck`: **PASS** (`tsc --noEmit`, 0 type errors).
- `npm run build`: **PASS** (`vite v6.4.6`, 1,589 modules transformed, `dist/` generated in 2.16s).

---

## 2. Audit of Previous Benchmark Modifications
- **Question:** Was rate limiting disabled globally or only in an isolated test fixture?
- **Finding:** In `test/benchmarks/benchmark_test.go`, the benchmark fixture `samplePolicyYAML` originally set `requests_per_minute: 1000000`. During rapid iteration (`b.N > 1,000,000` within 1 second), the token-bucket rate limiter throttled execution as designed. The line was removed from the benchmark test fixture only.
- **Production Status:** Production policies (`policies/default.yaml`) and engine implementation (`internal/policy/engine.go`) retain active, non-weakened token-bucket rate limiting.
