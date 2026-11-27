# AegisMCP Integration for Cursor

## 1. Overview
This integration enables Cursor's Composer and Agent Mode to access tools through AegisMCP's capability authorization and information flow control gateway.

## 2. Configuration
Navigate to `Cursor Settings -> Features -> MCP`, click `Add New MCP Server`, and configure:
- **Name:** `aegismcp`
- **Type:** `stdio`
- **Command:** `D:\AegisMCP\bin\aegis.exe serve --transport stdio --mode broker`

Or edit `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "aegismcp": {
      "command": "D:\\AegisMCP\\bin\\aegis.exe",
      "args": ["serve", "--transport", "stdio", "--mode", "broker"]
    }
  }
}
```

## 3. Verified Security Invariants
- Protocol separation: JSON-RPC frames on `stdout`, diagnostics on `stderr`.
- Request-bound human approval challenges for sensitive write tools.
- Downstream tool namespacing (`<worker>__<tool>`) with SHA-256 schema drift detection.
