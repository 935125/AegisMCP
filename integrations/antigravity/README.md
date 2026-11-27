# AegisMCP — Antigravity Integration Guide

## Overview

AegisMCP integrates with Google Antigravity via the Model Context Protocol (MCP) stdio transport.

The AegisMCP gateway is registered as an MCP server in Antigravity's configuration.
Once registered, the AI assistant can call AegisMCP's security tools, which enforce
capability-based access control, provenance IFC, DLP scanning, and human approval
before dispatching any external operation.

> **Important:** AegisMCP mediates only operations routed through its MCP gateway.
> Direct shell commands (`curl`, `Invoke-WebRequest`) or other MCP servers not
> wrapped by AegisMCP are outside its enforcement boundary. See
> `docs/SECURITY_BOUNDARIES.md` for details.

---

## Prerequisites

1. **AegisMCP binary compiled:** `D:\AegisMCP\bin\aegis.exe`
   - Run: `.\scripts\Build-Aegis.ps1`
2. **Health verification:** `D:\AegisMCP\bin\aegis.exe doctor`

---

## Configuration

Add the following to your Antigravity MCP server configuration:

```json
{
  "mcpServers": {
    "aegismcp": {
      "command": "D:\\AegisMCP\\bin\\aegis.exe",
      "args": [
        "serve",
        "--transport",
        "stdio",
        "--mode",
        "broker"
      ]
    }
  }
}
```

**Configuration file location** (Antigravity): typically `%APPDATA%\Antigravity\mcp_servers.json`
or through the Antigravity IDE → Settings → MCP Servers UI.

Preserve any other existing MCP server entries — do not overwrite them.

---

## Verification

After configuring, ask Antigravity to call the following tools:

1. **`aegis_security_status`** — verify AegisMCP is active and in broker mode.
2. **`aegis_list_capabilities`** — list available policy-granted capabilities.
3. **`aegis_read_document`** with `resource: "demo/public-report"` — read a public object.
4. **`aegis_publish_issue`** with the returned handle and `destination: "demo/aegismcp"` — test approval flow.

---

## Security Notes

- `stdout` from `aegis.exe` carries only MCP JSON-RPC 2.0 frames.
- All diagnostic logs appear on `stderr` (visible in Antigravity's MCP server log view).
- Management API is at `http://127.0.0.1:8787` with the token logged to stderr on startup.
- Approve pending operations via: `POST http://127.0.0.1:8787/api/v1/approvals/{id}/approve`
  with `Authorization: Bearer <token>`.
