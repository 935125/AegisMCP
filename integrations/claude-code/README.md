# AegisMCP Integration for Claude Code

## 1. Overview
This integration configures Anthropic's Claude Code CLI to communicate with AegisMCP as its security mediation gateway over standard I/O (stdio).

## 2. Configuration
Add the following entry to your `~/.claude/claude_desktop_config.json` or project `.claude.json`:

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

## 3. Verified Capabilities
- Automatic capability authorization matching against `policies/default.yaml`.
- Context taint accumulation when reading confidential documents (`expose_raw: true`).
- Provenance enforcement preventing exfiltration of confidential handles into public pull requests or issues.
- Zero credential leakage: credentials stay in Windows DPAPI vault.
