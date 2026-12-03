# AegisMCP

A Windows developer runtime combining capability authorization, provenance-aware information flow, AgentVault credential brokering and mediated provider execution for MCP workflows.

**DEVELOPMENT_BUILD / RELEASE_BLOCKED. Native Enforce is unavailable.** The [independent engineering report](docs/V7_ENGINEERING_REPORT.md) records executed checks, fixes, limitations, and release gates. A passing build does not establish production readiness.

AegisMCP protects operations routed through its gateway. It does not intercept arbitrary IDE tools, shell commands, model connections, or other applications. DPAPI protects credentials at rest within the Windows user boundary; hostile processes with equivalent user authority remain outside the protected threat model.

## Runtime architecture

```mermaid
flowchart LR
    A["Agent / MCP client"] --> B["Stdio bridge / authenticated local IPC"]
    B --> C["Trusted context / reference monitor"]
    C --> D["Capability / IFC / DLP / approval"]
    D --> E["Independent credential broker"]
    D --> W["Reviewed local worker"]
    E --> F["Typed provider operation"]
    C -.-> G["Durable audit / security graph"]
    E -.-> G
    W -.-> G
    G --> H["Authenticated dashboard / replay"]
```

Ordinary derived data retains the maximum applicable parent classification:

```mermaid
flowchart LR
    P["Public"] --> I["Internal"] --> C["Confidential"] --> R["Restricted"] --> S["Secret"]
```

Redaction and summarization preserve classification. Raw exposure raises the shared context's taint; restart restores a conservative Restricted exposure checkpoint. Declassification is refused because a complete verified authorization path is not implemented.

## AgentVault credential security

Development milestone: `7.2.0-dev`. AgentVault extends the existing vault, broker, approval engine, audit database and dashboard. Credentials remain within supported trusted execution paths; credential-use authority does not grant credential possession. [Implementation inventory and remaining work](docs/AGENTVAULT.md).

```mermaid
flowchart LR
    A[Trusted context] --> B[Policy / IFC / DLP] --> C[Exact human approval]
    C --> D[AgentVault authority] --> E[Atomic durable intent] --> F[Version-bound resolution] --> G[Typed provider]
```

```mermaid
flowchart LR
    A[Human provisioning] --> B[DPAPI protected current version] --> C[Local rotation] --> D[New credential version]
    B --> E[Local revocation tombstone]
    D --> E
```

```mermaid
flowchart LR
    A[Canonical operation] --> B[Policy and credential checks] --> C[Exact approval if required]
    C --> D[Single-dispatch reservation consumed] --> E[Dispatch] --> F[Reconciled or indeterminate]
```

```mermaid
flowchart LR
    A[Managed data / context exposure] --> B[Information-flow clearance]
    C[Credential / capability / version] --> D[Credential-use clearance]
    B --> E[Both required before trusted execution]
    D --> E
```

Use `aegis agentvault set`, `authorize`, `rotate` and `revoke` through the human CLI. Provisioning supports hidden Windows console input and bounded redirected stdin. No agent-facing credential retrieval or self-approval is added. Offline rotation/revocation require the daemon stopped. Local revocation does not revoke the provider token remotely.

The AgentVault page shows actual credential versions, policy/capability bindings, finite grant budgets, human grant revocation and durable consumed execution reservations. Human authorization defaults to one use; `--max-uses` sets an explicit budget and `--capability` selects an exact capability. `aegis agentvault grants list|revoke` uses the authenticated management API. Rotation does not reset exhausted budgets. Complete credential-specific policy constraints, credential-expiry metadata and automatic management bearer expiry remain incomplete. DPAPI does not isolate against equivalent-user native processes. Historical credential provenance still blocks publication; native Enforce remains unavailable.

![AgentVault showing a synthetic DPAPI-backed credential and measured grant usage](docs/screenshots/agentvault.png)

## Supported operations

| Interface | Current behavior |
| --- | --- |
| MCP stdio | Legacy lifecycle revisions through 2025-11-25; initialize, discovery, tool calls, cancellation and error handling |
| GitHub | Five typed operations at the fixed API origin; exact credential authority and independent broker verification |
| Local filesystem | Reviewed registration; rooted, bounded file reads and directory listing |
| Local SQLite | Reviewed registration; read-only connection, query-only mode, bounded statements, values and results |
| Synthetic demonstration | Managed read, trusted transform, exact human approval and mock publication |
| Dashboard | Actual audit events, approvals, MCP inventory, provenance, incident inspection, destination operations, coverage and policy replay |

Native network isolation is unavailable. Job Object process supervision is component-tested; production worker assignment is unverified. The optional generic HTTP gateway is a tested component, not an installed system-wide proxy.

## Build and start

Use Windows 11, the Go version declared in [go.mod](go.mod), Node.js/npm compatible with [web/package-lock.json](web/package-lock.json), Git and PowerShell. Ordinary Broker usage requires neither administrator privileges nor Docker.

```powershell
.\scripts\Build-Aegis.ps1
.\bin\aegis.exe version
.\scripts\Start-Aegis.ps1 -Mode broker
```

The startup script validates configuration, authenticates management, checks the embedded dashboard, and performs MCP initialization and discovery. A new ordinary installation starts with default-deny policy. Review the policy and register only the required local resources before enabling development operations.

The dashboard address and selected configuration are printed at startup. Open the local `mgmt.token` file in your editor and enter its value in the dashboard; keep it private. Agent transport and management tokens are separate. Tokens and vault values must not enter IDE configuration, screenshots, logs or Git.

For an isolated demonstration using synthetic data only:

```powershell
$state = Join-Path (Get-Location) 'artifacts\demo-runtime'
.\scripts\Start-Aegis.ps1 -Mode broker -Demo -DataDir $state
.\bin\aegis.exe mcp config --config (Join-Path $state 'config.yaml')
```

Merge the generated `aegismcp` entry into the MCP client's existing configuration. It contains the executable, selected configuration, transport and mode, without credentials. Preserve other entries. Follow the [Antigravity manual verification procedure](docs/ANTIGRAVITY_INTEGRATION.md); actual IDE execution remains unverified.

```powershell
.\scripts\Stop-Aegis.ps1 -DataDir $state
```

A fresh directory is required when first enabling `-Demo`; existing configuration is preserved. Use the same directory to restart. The [integration guide](docs/ANTIGRAVITY_INTEGRATION.md) documents reviewed worker registration and capability setup.

## Reproduce verification

```powershell
.\scripts\Test-Aegis.ps1
.\scripts\Demo-Aegis.ps1
```

Frontend commands, from `web/`:

```powershell
npm.cmd run typecheck
npm.cmd run test
npm.cmd run build
npm.cmd run test:e2e
```

Playwright requires its Chromium installation. Set `AEGIS_E2E_BINARY` to the compiled executable when selecting a particular artifact. Browser tests create only isolated synthetic runtime state.

Additional security and workload checks:

```powershell
go test -count=1 -v ./test/research ./test/formal
go test '-run=^$' '-fuzz=^FuzzKnownPatternPrefilterPreservesMatches$' -fuzztime=20s ./internal/scanner
$env:AEGIS_RUN_PERFORMANCE='1'
go test -count=1 -v -run TestProtectedPipelinePerformanceMatrix ./test/benchmarks
```

The broker matrix is a component workload; the separate `web/scripts/full-app-performance.mjs` drives the executable through the official MCP SDK. Set `AEGIS_PERF_MATRIX=1` for its filesystem response matrix. Offered load above admission limits can fail, and errors remain reported. Neither experiment measures live external API latency.

`Scan-Secrets.ps1 -GitleaksPath <verified executable>` scans source and reachable Git history with fully redacted reports. The current gate fails on historical candidates and a public dependency-checksum candidate; no broad suppression or Push Protection bypass is used.

## Observed dashboard

Actual Playwright captures from a synthetic local daemon:

![Observed destination operations](docs/screenshots/network-inspector.png)

![Declared security coverage](docs/screenshots/security-coverage.png)

These show requested destinations and confirmed receipts. Tool argument bytes are not network wire sizes. Missing method, protocol or size evidence is explicitly labeled.

## Documentation and release boundary

- [Engineering report and findings](docs/V7_ENGINEERING_REPORT.md)
- [Architecture](docs/ARCHITECTURE.md), [threat model](docs/THREAT_MODEL.md), [security boundaries](docs/SECURITY_BOUNDARIES.md)
- [Verification](docs/SECURITY_TEST_RESULTS.md), [performance](docs/BENCHMARK_RESULTS.md), [research](docs/RESEARCH_RESULTS.md)
- [Release readiness](docs/RELEASE_READINESS.md), [security reporting](SECURITY.md), [contributor invariants](AGENTS.md)

Release blockers include unresolved historical secret findings, missing independent race evidence, actual Antigravity interaction, the remaining partial-secret DLP miss, and incomplete independent coverage/retention validation. Bounded model checking is an abstraction rather than a proof of the Go implementation. No verified OS isolation or universal credential non-disclosure guarantee is claimed.
