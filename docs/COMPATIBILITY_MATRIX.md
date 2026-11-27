# AegisMCP 2.0 — Compatibility Matrix (`docs/COMPATIBILITY_MATRIX.md`)

**Date:** 2026-11-27

---

## 1. Operating System Compatibility

| OS | Observe Mode | Broker Mode | Enforce Mode | Notes |
|---|---|---|---|---|
| **Windows 11 (Host Baseline)** | ✅ Fully Supported | ✅ Fully Supported (DPAPI) | ⚠️ Blocked if Docker absent (Fail-Closed) | Tested on Windows 11 Pro 10.0.26100. Uses native DPAPI + pure-Go SQLite. |
| **Windows 10** | ✅ Fully Supported | ✅ Fully Supported (DPAPI) | ⚠️ Blocked if Docker absent (Fail-Closed) | Same DPAPI / user-scoped key model as Windows 11. |
| **Linux (Ubuntu 22.04+)** | ✅ Supported | ✅ Supported (In-Memory / Vault Adapter) | ✅ Supported (Docker / Rootless Podman) | Container isolation fully supported when Docker/container runtime present. |
| **macOS (13+ Ventura/Sonoma)** | ✅ Supported | ✅ Supported (In-Memory / Keychain) | ⚠️ Requires Docker Desktop | Native stdio gateway and broker supported. |

---

## 2. MCP Client Integrations

| Client / Environment | Transport | Integration File | Verified Tools | Notes |
|---|---|---|---|---|
| **Google Antigravity** | `stdio` | `integrations/antigravity/mcp-config.json` | 6 security tools | Verified schema: command + args. Dedicated integration guide available in `integrations/antigravity/README.md`. |
| **Claude Code (Anthropic)** | `stdio` | `integrations/claude-code/mcp-config.json` | 6 security tools | Same stdio JSON-RPC 2.0 protocol format. |
| **Cursor** | `stdio` | `integrations/cursor/mcp-config.json` | 6 security tools | Cursor MCP settings compatible. |
| **Official MCP Inspector** | `stdio` | CLI invocation | Full protocol suite | Version `2024-11-05` compatible. |

---

## 3. Execution Mode Capability Mapping

| Security Capability | Observe (`Mode A`) | Broker (`Mode B`, Default) | Enforce (`Mode C`) |
|---|---|---|---|
| MCP Request Inspection | ✅ | ✅ | ✅ |
| Simulation & Policy Learning | ✅ | ✅ | ✅ |
| Credential Vault Isolation | ❌ (Pass-through) | ✅ (DPAPI / Broker) | ✅ (DPAPI / Broker) |
| Provenance-Aware IFC | ⚠️ (Alert only) | ✅ (Strict Block) | ✅ (Strict Block) |
| Deterministic DLP | ⚠️ (Alert only) | ✅ (Strict Block) | ✅ (Strict Block) |
| Human Approval Enforcement | ⚠️ (Simulated) | ✅ (Strict Block) | ✅ (Strict Block) |
| Supervised Process Environment | ❌ | ✅ (Allowlisted Env) | ✅ (Sanitized Env) |
| Linux Container Isolation (`--network none`) | ❌ | ❌ | ✅ (Mandatory; fails closed if Docker missing) |
