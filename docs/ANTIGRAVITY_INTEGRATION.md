# AegisMCP 6.0 — Google Antigravity IDE Integration Guide

## 1. Overview & Architecture

AegisMCP 6.0 integrates natively with **Google Antigravity IDE** and standard Model Context Protocol (MCP) clients by acting as a local security reference monitor and credential broker.

```text
+-----------------------------------------------------------------------------------+
|  GOOGLE ANTIGRAVITY IDE / AI CODING ASSISTANT                                     |
|  - Agent runs prompts and tool calls                                              |
|  - Connects to AegisMCP via stdio MCP JSON-RPC 2.0 transport                      |
+-----------------------------------------------------------------------------------+
                                   │  (stdio JSON-RPC frames: stdin/stdout)
                                   ▼
+-----------------------------------------------------------------------------------+
|  AEGISMCP 6.0 RUNTIME (Reference Monitor & Gateway)                               |
|  - Identity Resolution -> Context Taint Tracking                                  |
|  - Capability Authorization (Default-Deny)                                        |
|  - Information Flow Control (Join-Semilattice Monotonicity)                       |
|  - Deterministic Context-Aware DLP Scanner                                        |
|  - Request-Bound Human Approval Challenges                                        |
|  - SQLite Persistent Causal Security Graph & Hash-Chained Telemetry               |
+-----------------------------------------------------------------------------------+
             │                                              │
             ▼                                              ▼
+-----------------------------+               +-------------------------------------+
|  TRUSTED BROKER & VAULT     |               |  DOWNSTREAM MCP WORKER PROXIES      |
|  - Windows DPAPI Vault      |               |  - Strict Namespacing (<wk>__<tool>)|
|  - Scoped Credential Leasing|               |  - SHA-256 Schema Drift Prevention  |
|  - SSRF-Hardened Egress     |               |  - Workspace-Confined Filesystem    |
|  - Providers (GitHub, etc.) |               |  - Read-Only SQLite Worker          |
+-----------------------------+               +-------------------------------------+
```

---

## 2. Guided 8-Step Developer Onboarding Flow

### Step 1: Start the Local AegisMCP Service
Launch the background daemon using PowerShell:
```powershell
.\scripts\Start-Aegis.ps1 -Mode broker
```
Or directly via the CLI:
```powershell
.\bin\aegis.exe up --mode broker
```
*Output confirms listener on `127.0.0.1:8787` and generates local session tokens in `C:\Users\<user>\.aegismcp`.*

### Step 2: Verify Backend Readiness
Run the comprehensive runtime diagnostic suite:
```powershell
.\bin\aegis.exe doctor
```
Ensure all checks report `PASS` or `READY`:
- Host Platform: Windows amd64
- Policy Verification: Secure default-deny policy loaded
- SQLite Telemetry Store: Schema active and hash-chain intact
- DPAPI Vault: Key storage ready
- Windows Job Objects: Process supervision active

### Step 3: Register Approved Downstream Workers
Register representative managed workers using the registry:
```powershell
# Register read-only SQLite database worker
.\bin\aegis.exe mcp register --name database --transport local --capability cap-db

# Register workspace-confined filesystem worker
.\bin\aegis.exe mcp register --name filesystem --transport local --capability cap-fs --workspace "D:\AegisMCP\demo-workspace"
```

### Step 4: Generate Client Configuration
Generate the exact JSON configuration snippet for Antigravity or Gemini CLI:
```powershell
.\bin\aegis.exe mcp config
```
This produces:
```json
{
  "mcpServers": {
    "aegismcp": {
      "command": "D:\\AegisMCP\\bin\\aegis.exe",
      "args": ["serve", "--transport", "stdio"],
      "env": {}
    }
  }
}
```

### Step 5: Connect MCP Client in Antigravity
Open Antigravity IDE configuration or settings (`~/.gemini/antigravity/settings.json` or project MCP config) and add the `aegismcp` entry from Step 4.

### Step 6: Discover Managed Tools
When Antigravity initializes, AegisMCP exposes:
- **Built-in Security Tools:**
  - `aegis_security_status` — Inspect active context taint and policy version.
  - `aegis_list_capabilities` — View active capabilities permitted for this session.
  - `aegis_explain_block` — Query causal explanations for blocked actions.
  - `aegis_audit_query` — Query personal audit log events.
- **Managed Provenance Tools:**
  - `aegis_read_document` — Read documents into provenance-tracked opaque handles (`data_*`).
  - `aegis_transform_document` — Perform authorized transformations (project, redact, concat).
  - `aegis_publish_issue` — Publish content to external endpoints through the credential broker.
- **Namespaced Downstream Worker Tools:**
  - `database__query` — Run strictly read-only SQL queries.
  - `filesystem__read_file` — Read files strictly within the authorized workspace root.
  - `filesystem__list_directory` — List files within the authorized workspace root.

### Step 7: Execute a Normal Development Operation
In the Antigravity chat prompt, instruct the assistant:
> "Query the database worker to find the top 5 records."

The assistant invokes `database__query`:
1. AegisMCP verifies capability `cap-db`.
2. Inspects arguments via DLP scanner.
3. Forwards to the read-only SQLite worker.
4. Wraps results in an opaque provenance handle.
5. Records the causal trace in SQLite.

### Step 8: Inspect Real-Time Decision in Command Center
Open the Security Command Center in your browser at:
`http://127.0.0.1:8787`
Authenticate with the loopback token displayed in terminal or stored in `.aegismcp/mgmt.token`.
- **Live Operation Inspector:** Inspect the completed `database__query` event.
- **Causal Graph:** View the node connections (`Agent` $\to$ `Context` $\to$ `Tool` $\to$ `Decision`).

---

## 3. Explicit Protection Boundaries & Non-Claims

> [!IMPORTANT]
> **What AegisMCP 6.0 Mediates:**
> All tool calls, provider invocations, and MCP RPC frames routed through the AegisMCP gateway stdio transport.

> [!WARNING]
> **What AegisMCP Broker Mode Does NOT Mediate:**
> 1. Raw shell commands run by the user or agent in unrelated terminal tabs outside the MCP stdio pipe.
> 2. Direct network connections opened by unisolated third-party binaries that bypass HTTP proxy environment variables (requires Administrator WFP in Enforce mode).
> 3. Same-user process memory inspection on Windows desktop sessions (standard OS user-mode limitation).

---

## 4. Verification Checklist

To verify your Antigravity integration independently:
```powershell
# Run the full automated end-to-end integration test
go test -v -run TestDaemonEndToEnd ./cmd/aegis
```
If Antigravity IDE UI automation is not available in the current terminal, manual verification through Steps 1–8 confirms full system operability.
