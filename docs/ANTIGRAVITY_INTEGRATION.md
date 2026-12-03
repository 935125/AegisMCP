# Antigravity and MCP integration

Status: **MANUAL_VERIFICATION_REQUIRED**. Installed metadata reports Antigravity IDE 2.9.0, editor core 1.107.0, commit `021820754b38bd33967f549fa46e3962c493e320`. The supported CLI independently reports the core version and commit. The automated executable/browser fixture uses the official TypeScript MCP SDK. It does not control or prove behavior of the installed Antigravity IDE. Existing IDE configurations have not been modified.

AegisMCP implements the legacy MCP lifecycle through revision 2025-11-25. Modern 2026 lifecycle support is not implemented. A compatible client must accept the negotiated legacy revision. See the [official protocol lifecycle documentation](https://go.sdk.modelcontextprotocol.io/protocol/).

## Isolated synthetic onboarding

From the repository root, build and start a dedicated demonstration runtime:

```powershell
.\scripts\Build-Aegis.ps1
$state = Join-Path (Get-Location) 'artifacts\antigravity-demo'
.\scripts\Start-Aegis.ps1 -Mode broker -Demo -DataDir $state
$config = Join-Path $state 'config.yaml'
.\bin\aegis.exe config check --config $config
.\bin\aegis.exe mcp config --config $config
```

The last command prints a credential-free entry containing this executable and the selected configuration. It does not edit any IDE file. Preserve all existing entries when merging it.

Google documents custom IDE server configuration through the agent side-panel menu, **MCP Servers → Manage MCP Servers → View raw config**. Its current documentation identifies global and workspace `mcp_config.json` locations. Use the location shown by your installed client and preserve its existing contents. [Official Antigravity MCP setup](https://antigravity.google/docs/ide-mcp).

The dashboard address is printed by startup. Open this synthetic directory's `mgmt.token` in your editor and enter it manually into the dashboard. Do not put that token or the separate agent token in IDE JSON or screenshots. The bridge reads its own local transport token from the chosen configuration's directory.

## Manual verification that remains required

1. Record the executable version/source, IDE version and chosen configuration path without token values.
2. Reload the AegisMCP server in the IDE. Inspect its actual connection log and negotiated protocol; do not assume registration establishes connectivity.
3. Discover tools and confirm `aegis_approve` and policy-activation tools are absent.
4. Call `aegis_read_document` with `resource: "demo/public-document"`. Keep its returned handle.
5. Call `aegis_publish_issue` with that handle and `destination: "demo/repo"`. Confirm it returns an approval challenge without execution.
6. Review the exact challenge in the independently authenticated dashboard and approve it there.
7. Repeat the original publication with the exact `challenge_id`. Confirm a synthetic publication event; repeat again and confirm replay denial.
8. Read `demo/confidential-document`, transform its handle using `redact` with a literal from that synthetic document, and confirm the derived classification stays Confidential.
9. Attempt to publish the derived handle. Confirm denial and inspect the audit, graph and Network Inspector. A mock success is not network transmission.
10. Reconnect and restart using the same directory; inspect persisted provenance/audit and conservative exposure. Capture only sanitized evidence.
11. Explicitly record which IDE operations traversed AegisMCP. Native IDE tools, shell commands and model-provider connections remain outside the boundary.

```powershell
.\scripts\Stop-Aegis.ps1 -DataDir $state
```

## Reviewed local workers

Use a dedicated workspace and synthetic SQLite database. With an ordinary non-demo configuration, create an explicitly reviewed policy capability for the worker's provider, actions and namespaced resource. Then register:

```powershell
.\bin\aegis.exe mcp register --config $config filesystem filesystem 'D:\DedicatedWorkspace' cap-filesystem
.\bin\aegis.exe mcp register --config $config database sqlite 'D:\DedicatedWorkspace\synthetic.db' cap-database
```

These paths must already represent the intended dedicated resources. Registration alone does not grant authorization. Restart validates the persisted schema fingerprint, workspace and capability before activation. Inspect actual inventory using:

```powershell
.\bin\aegis.exe mcp list --config $config
```

Filesystem and SQLite responses are classified Restricted. They are not automatically declassified for external publication. Arbitrary executables and broad filesystem/network grants are not enabled to make onboarding succeed.

GitHub's typed tool supports repository metadata, issues, pull requests, README inspection and issue creation at the fixed GitHub origin. Automated verification uses controlled local TLS and nonfunctional credentials, not a live account. Real credential provisioning uses redirected stdin with the daemon stopped, followed by an exact authenticated human authority grant. See [the engineering report](V7_ENGINEERING_REPORT.md).
