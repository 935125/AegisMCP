# AegisMCP 4.0 — Real-World MCP & Agent Integration Guide (`docs/V4_INTEGRATION_GUIDE.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Supported Ecosystems & MCP Clients

AegisMCP 4.0 acts as a universal Model Context Protocol (MCP) gateway, mediating interactions between client agents and downstream worker tools.

### Supported Client Agents
- **Google Antigravity IDE:** Native stdio integration (`integrations/antigravity/`)
- **Claude Code (Anthropic):** Stdio JSON-RPC integration (`integrations/claude-code/`)
- **Cursor IDE (Composer):** Stdio JSON-RPC integration (`integrations/cursor/`)
- **Generic MCP Clients:** Any standard JSON-RPC 2.0 client conforming to the 2024-11-05 MCP specification.

---

## 2. Downstream Worker Process Supervision

AegisMCP 4.0 provides process-level supervision for external downstream MCP servers (e.g. filesystem MCP, sqlite MCP, github MCP):

1. **Environment Sanitization:** Downstream child processes inherit only essential OS variables (`SystemRoot`, `WINDIR`, `TEMP`). No tokens, secrets, or parent environment variables are leaked.
2. **Tool Namespacing:** Tools are registered with prefix `<worker>__<tool>` to eliminate namespace collisions and prompt confusion.
3. **Schema Integrity:** Tool schemas are hashed with SHA-256 upon registration. If a worker alters its schema dynamically, AegisMCP detects the drift (`SCHEMA_DRIFT_DETECTED`) and immediately fails closed.
4. **Provenance Attachment:** Every output returned by a downstream worker is wrapped in an opaque provenance handle (`data_*`) with its calculated lattice classification before reaching the agent.
