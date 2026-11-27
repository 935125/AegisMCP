# AGENTS.md — AI Coding Assistant & Autonomous Agent Guidelines for AegisMCP

## 1. Repository Overview

**AegisMCP** is a security infrastructure runtime providing Capability-Based Access Control, Credential Brokering, Provenance-Aware Information Flow Control (IFC), Deterministic DLP, and Request-Bound Human Approvals for Model Context Protocol (MCP) ecosystems.

---

## 2. Non-Negotiable Security Invariants for Contributors & Agents

1. **Default Deny & Fail-Closed:**
   - Every policy check, provenance flow evaluation, DLP inspection, approval verification, audit write, and isolation runtime check MUST fail closed. Never return `true` or `Allowed` on an error path.
2. **Stdio Protocol Separation:**
   - When running `aegis serve --transport stdio`, `os.Stdout` is strictly reserved for MCP JSON-RPC 2.0 frames. All diagnostic logging MUST write to `os.Stderr` or file logs.
3. **Zero Credential Leakage:**
   - Never log, print, return via MCP tools, or pass via environment variables any secret value stored in `internal/vault`.
   - Never hardcode real API tokens in code, tests, fixtures, or scripts. All automated tests must use synthetic test tokens clearly labeled as mock fixtures.
4. **Independent Broker Verification:**
   - `internal/broker` must always re-verify capability authorization, provenance flow clearance, DLP clearance, and one-time approval consumption before retrieving a secret from `internal/vault`.
5. **No Self-Approval Tools:**
   - Never expose an MCP tool that allows an AI agent to approve a pending approval challenge or activate a security policy. Approvals and policy activation belong exclusively to the authenticated human Management API (`internal/management`) and human CLI (`aegis approve`).
6. **Honest Execution Modes:**
   - If `mode: enforce` is requested and Docker/Linux container isolation is unavailable, immediately refuse activation with `ISOLATION_UNAVAILABLE`. Never silently fall back to `broker` or `observe` mode.

---

## 3. Build, Test, and Verification Commands

### Backend (Go)
```powershell
go build -o bin/aegis.exe ./cmd/aegis
go vet ./...
go test -v ./...
```

### Frontend (`web/`)
```powershell
cd web
npm run typecheck
npm run test
npm run build
```

### Lifecycle Scripts
```powershell
.\scripts\Build-Aegis.ps1
.\scripts\Test-Aegis.ps1
.\scripts\Start-Aegis.ps1
.\scripts\Stop-Aegis.ps1
```
