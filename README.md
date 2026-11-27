# AegisMCP 2.0 — README

[![Build](https://github.com/intern_ali/aegismcp/actions/workflows/build.yml/badge.svg)](https://github.com/intern_ali/aegismcp/actions)

## Overview

**AegisMCP** is a local capability-based security runtime, credential broker, and provenance-aware Information Flow Control (IFC) firewall for agentic AI and Model Context Protocol (MCP) ecosystems.

It runs natively on **Windows 11** without requiring Docker for its primary Observe and Broker operating modes.

## Security Problem Solved

AI agents increasingly operate on confidential documents, then use external tools (GitHub, APIs, files). Existing authorization mechanisms approve each operation individually — but fail to prevent cross-tool exfiltration, such as:

> **Read a confidential salary spreadsheet → Post its contents to a public GitHub issue**

AegisMCP prevents this by tracking the provenance lineage of every data object through a DAG and enforcing information-flow control at every outbound transmission boundary.

## Three Execution Modes

| Mode | Description | Windows Native |
|---|---|---|
| **Observe** | Monitor and log all MCP operations, simulate decisions, suggest policies | ✅ |
| **Broker** | Credential-isolated, policy-enforced, IFC + DLP protected API execution | ✅ (default) |
| **Enforce** | Adds Docker Linux container isolation for untrusted MCP workers | ❌ Requires Docker |

## Quick Start

```powershell
# 1. Build
.\scripts\Build-Aegis.ps1

# 2. Health check
.\bin\aegis.exe doctor

# 3. Configure Antigravity (or other MCP client) with:
#    integrations\antigravity\mcp-config.json

# 4. Start
.\scripts\Start-Aegis.ps1
```

## Architecture

```
MCP Client (Antigravity / Claude Code / Cursor)
    │  stdio JSON-RPC 2.0
    ▼
AegisMCP Gateway
    │ Principal Resolution → Schema Validation → Capability Authorization
    │ Provenance IFC → DLP Scanning → Approval Verification
    ▼
Trusted Execution Broker ─── Credential Vault (Windows DPAPI)
    │                               │
    ▼                               ▼
Provider Adapters (MockAPI, GitHub)  Authorized Upstream APIs
```

## Security Features

- ✅ **Default deny** capability-based access control (YAML policy)
- ✅ **Provenance-aware IFC** — data objects track lineage in a DAG, classification inherits via `max(parents)`
- ✅ **Deterministic DLP** — registered-secret matching, known token signatures, entropy analysis, bounded Base64/URL decode
- ✅ **Request-bound human approval** — SHA-256 binding to principal, action, resource, arguments, nonce, policy version
- ✅ **Credential isolation** — Windows DPAPI vault, broker re-verifies before secret retrieval
- ✅ **SSRF protection** — fixed provider origins, resolved-IP validation, no credential-bearing redirects
- ✅ **Hash-chained audit log** — SQLite, pre-persistence redaction, SSE live streaming
- ✅ **Fail-closed Enforce mode** — refuses to start without verified Docker isolation

## Known Limitations

See [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md) for the complete security scope and explicitly declared non-guarantees, including:
- AegisMCP only mediates operations routed through its MCP gateway
- Same-user Windows processes share DPAPI scope
- LLM-internal paraphrase tracking is handled via opaque handles and context taint, not perfect neural taint tracking
- Enforce mode (Docker container isolation) requires Docker Desktop on Windows

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md)
- [`docs/SECURITY_BOUNDARIES.md`](docs/SECURITY_BOUNDARIES.md)
- [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md)
- [`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md)
- [`docs/DECISIONS.md`](docs/DECISIONS.md)
- [`SECURITY.md`](SECURITY.md)
