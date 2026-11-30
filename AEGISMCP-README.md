# AegisMCP

**Capability-based authorization, credential-brokered execution, and provenance-aware information flow control for AI agents and MCP tools.**

[![Go](https://img.shields.io/badge/Go-Backend-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![MCP](https://img.shields.io/badge/Protocol-MCP-333333)](https://modelcontextprotocol.io/)
[![React](https://img.shields.io/badge/React-Dashboard-087EA4?logo=react&logoColor=white)](https://react.dev/)
[![SQLite](https://img.shields.io/badge/SQLite-Audit-003B57?logo=sqlite&logoColor=white)](https://sqlite.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2011-0078D4?logo=windows&logoColor=white)](https://github.com/935125/AegisMCP)

[Architecture](#architecture) · [Security model](#security-model) · [Quick start](#quick-start) · [Integrations](#mcp-integrations) · [Research](#research-and-validation) · [Limitations](#security-boundaries-and-limitations)

---

## Overview

AegisMCP is a local security runtime designed to mediate interactions between AI coding assistants, Model Context Protocol (MCP) tools, managed data, credentials, and external APIs.

As agents gain access to multiple tools, authorizing each tool independently is not enough to control how information moves between them. An agent may be permitted to read confidential content and separately permitted to publish content to an external service, while the combination of those operations creates an unauthorized disclosure path.

AegisMCP addresses this problem by combining **capability authorization**, **information flow control (IFC)**, and **credential-brokered execution**. Its goal is to make mediated operations attributable, policy-controlled, and auditable without handing raw provider credentials to the agent through its supported interfaces.

> **Security scope:** AegisMCP is not a whole-device firewall. Broker-mode controls apply to operations that actually pass through the runtime. Native OS-level network isolation is a separate capability and must be independently verified before it is treated as enforced.

## Core capabilities

| Capability | Purpose |
| :--- | :--- |
| Capability-based authorization | Restrict tools, actions, resources, destinations, and credential-use scopes. |
| Provenance-aware IFC | Track managed data lineage and enforce classification-based transfer restrictions. |
| Context exposure tracking | Conservatively restrict subsequent mediated operations after classified raw data is exposed. |
| Credential broker | Use scoped credentials on behalf of authorized requests; expose aliases rather than raw secrets through agent-facing interfaces. |
| Outbound security gateway | Validate destinations, inspect supported traffic, and enforce applicable request policies. |
| Data loss prevention (DLP) | Detect supported credential patterns and registered-secret representations within inspected payloads. |
| Request-bound approvals | Require independent administrative authorization for sensitive operations and reject approval reuse. |
| Security observability | Inspect security decisions, execution outcomes, audit records, and managed provenance. |
| Counterfactual policy replay | Evaluate historical decisions under candidate policies without executing the original operation. |

## Architecture

The logical architecture separates the untrusted agent interface, security decision pipeline, and trusted execution boundary. The diagram describes the intended flow for mediated operations; complete production-path coverage must be established by integration tests.

```mermaid
flowchart LR
    A["AI coding assistant<br/>MCP client"] --> B["MCP gateway<br/>Trusted context"]
    B --> C["Capability policy<br/>Canonical operation"]
    C --> D["IFC · DLP<br/>Destination checks"]
    D --> E["Approval<br/>Execution reservation"]
    E --> F["Trusted executor<br/>Credential broker"]
    F --> G["Authorized API<br/>or managed MCP tool"]
    D -. "denied" .-> H["Audit and decision trace"]
    E -. "durable intent" .-> H
    F -. "outcome" .-> H
    H --> I["Security dashboard<br/>Policy replay"]

    classDef client fill:#E8F0FE,stroke:#3B82F6,color:#172554;
    classDef control fill:#E0F2FE,stroke:#0284C7,color:#0C4A6E;
    classDef execution fill:#DCFCE7,stroke:#16A34A,color:#14532D;
    classDef evidence fill:#F1F5F9,stroke:#64748B,color:#1E293B;
    class A,B client;
    class C,D,E control;
    class F,G execution;
    class H,I evidence;
```

### Request lifecycle

A security envelope binds an operation to its trusted context and canonical request data. The runtime is designed to authorize the operation, evaluate its information flow and destination, inspect applicable payloads, validate any required approval, record durable execution intent, and reconcile the outcome.

A denied operation should not reach the protected executor. An interrupted operation whose upstream outcome cannot be established must be treated as indeterminate rather than silently retried.

## Security model

### 1. Capability-based authorization

A capability expresses what a principal may do: the permitted action, resource, workspace, destination, and credential scope. Single-use grants, execution quotas, and revocation narrow the authorization boundary. Possession of a tool name or opaque credential reference is not sufficient authorization.

### 2. Provenance-aware information flow control

Managed objects carry trusted confidentiality labels and parent references. The classification of an ordinary derived object is the join of its relevant input classifications. In the current ordered lattice, the join is the maximum classification.

```mermaid
flowchart LR
    P["Public"] --> I["Internal"] --> C["Confidential"] --> R["Restricted"] --> S["Secret"]
    classDef low fill:#DCFCE7,stroke:#16A34A,color:#14532D;
    classDef mid fill:#FEF3C7,stroke:#D97706,color:#78350F;
    classDef high fill:#FEE2E2,stroke:#DC2626,color:#7F1D1D;
    class P,I low;
    class C mid;
    class R,S high;
```

A managed transfer requires the destination to have sufficient clearance for the effective classification, in addition to satisfying all other authorization checks. Ordinary redaction or summarization does not automatically authorize declassification.

```mermaid
flowchart LR
    A["Confidential<br/>source object"] --> B["Trusted<br/>transformation"]
    B --> C["Derived object<br/>Confidential"]
    C --> D{"Destination<br/>clearance"}
    D -->|Sufficient| E["Continue remaining<br/>security checks"]
    D -->|Insufficient| F["Deny transfer<br/>Record reason"]
    classDef source fill:#FEF3C7,stroke:#D97706,color:#78350F;
    classDef control fill:#E0F2FE,stroke:#0284C7,color:#0C4A6E;
    classDef allow fill:#DCFCE7,stroke:#16A34A,color:#14532D;
    classDef deny fill:#FEE2E2,stroke:#DC2626,color:#7F1D1D;
    class A,C source;
    class B,D control;
    class E allow;
    class F deny;
```

If classified raw content is released into a model's context, AegisMCP uses conservative exposure tracking for subsequent mediated operations. This is not exact semantic tracking of arbitrary LLM-generated text or protection of independent, unmanaged sessions.

### 3. Credential-brokered execution

The agent requests an authorized provider operation rather than retrieving a provider token. The trusted broker resolves an opaque credential reference, applies its scope, and performs the authorized request. Windows DPAPI provides encryption at rest for the native vault implementation; it does not alone establish isolation against arbitrary processes operating with equivalent Windows user privileges.

### 4. Audit and approval

Sensitive operations can require a request-bound, one-time approval. Durable execution intent and recorded outcomes support incident reconstruction. Hash chaining provides tamper-evidence under the stated integrity assumptions; a local chain alone does not prove completeness against an attacker able to replace or truncate all local audit state.

## Technology stack

| Layer | Technology |
| :--- | :--- |
| Runtime and CLI | Go |
| Agent interface | MCP / JSON-RPC over supported transports |
| Authorization and IFC | Deterministic Go policy and provenance engines |
| Credential storage | Windows DPAPI-backed vault |
| Persistence | SQLite |
| Management UI | React, TypeScript, Vite |
| Packaging | Native Windows executable with embedded frontend |
| Build and developer tooling | PowerShell, Go tooling, npm, GitHub Actions |

## Quick start

The current documented development environment is Windows 11 (`amd64`). Use the Go version declared in `go.mod`, Node.js/npm compatible with the frontend lockfile, Git, and PowerShell. Inspect the build script for any additional prerequisites.

```powershell
git clone https://github.com/935125/AegisMCP.git
Set-Location AegisMCP
```

Build using the repository's release script:

```powershell
.\scripts\Build-Aegis.ps1
```

Check the resulting executable and local environment:

```powershell
.\bin\aegis.exe version
.\bin\aegis.exe doctor
```

Review the service lifecycle and demo script parameters before running them:

```powershell
Get-Help .\scripts\Start-Aegis.ps1 -Full
Get-Help .\scripts\Demo-Aegis.ps1 -Full
Get-Help .\scripts\Stop-Aegis.ps1 -Full
```

Use the startup script with the configuration required by the current checkout. Follow its local dashboard and authentication instructions. Do not commit runtime credentials, vault data, or generated certificate private keys.

The primary Broker workflow is intended to run without installing a root CA, kernel driver, or globally modifying host firewall rules. Optional enforcement capabilities have separate platform prerequisites.

## MCP integrations

Integration configuration and setup notes are maintained for the following clients. The existence of a configuration template does not establish verified compatibility with every client version.

| Client | Setup guide |
| :--- | :--- |
| Google Antigravity | [Integration guide](integrations/antigravity/README.md) |
| Claude Code | [Integration guide](integrations/claude-code/README.md) |
| Cursor | [Integration guide](integrations/cursor/README.md) |

For Antigravity, start AegisMCP, review the repository's MCP configuration template, and register the local bridge using the IDE's supported MCP configuration workflow. Preserve existing settings and verify tool discovery and a benign mediated tool call before relying on the integration. Unmanaged IDE tools, terminal commands, and model-provider connections remain outside this registration boundary.

## Security dashboard

The embedded management interface is intended to provide a local view of security operations, approval requests, credential metadata, policies, causal relationships, and research results. It is a management interface, not an independent network enforcement mechanism. Graph and experimental data should be interpreted according to the current persistence and validation status of each implementation.

## Repository structure

```text
AegisMCP/
├── cmd/aegis/          CLI and runtime entry points
├── internal/
│   ├── pipeline/       Security envelope, reference monitor, causal graph
│   ├── gateway/        Agent-facing gateway
│   ├── netgateway/     Outbound HTTP/TLS gateway and destination checks
│   ├── policy/         Capability authorization
│   ├── provenance/     Managed information flow and lineage
│   ├── identity/       Runtime identity and session lifecycle
│   ├── broker/         Scoped credential execution
│   ├── vault/          Credential storage and rotation
│   ├── approval/       Request-bound approval lifecycle
│   ├── scanner/        DLP and secret detection
│   ├── proxy/          Downstream MCP mediation
│   ├── enforcer/       Platform enforcement abstraction
│   ├── isolation/      Worker supervision
│   ├── providers/      Provider-specific adapters
│   ├── telemetry/      Audit persistence
│   ├── replay/         Counterfactual policy replay
│   └── management/     Administrative API
├── web/                Embedded React management dashboard
├── policies/           Example security policies
├── integrations/       MCP client configuration guides
├── scripts/            Build, lifecycle and demo automation
├── test/               Security, performance and research tests
└── docs/               Architecture, threat model and validation evidence
```

## Research and validation

The central research question is whether combining managed-object provenance, conservative context exposure tracking, scoped credential execution, and capability authorization can reduce unauthorized cross-tool disclosures while retaining useful agent workflows.

Evaluation should distinguish DLP detection accuracy, transfer-prevention effectiveness, legitimate workflow completion, and end-to-end overhead. Component benchmarks are not equivalent to full application latency measurements, and invariant regression tests are not a formal proof of the implementation.

Run the backend checks from the repository root after preparing embedded frontend assets through the build workflow:

```powershell
go test -count=1 ./...
go vet ./...
```

Run the frontend verification from `web/`:

```powershell
npm ci
npm run typecheck
npm test
npm run build
```

See the repository's recorded evidence for the applicable commit, corpus, execution conditions, and known gaps:

- [Security test results](docs/SECURITY_TEST_RESULTS.md)
- [Research results](docs/RESEARCH_RESULTS.md)
- [Benchmark results](docs/BENCHMARK_RESULTS.md)
- [Release readiness](docs/RELEASE_READINESS.md)

## Security boundaries and limitations

| Boundary | Scope |
| :--- | :--- |
| Broker-mediated operations | Authorization and information flow checks on supported runtime execution paths. |
| Cooperative workers | Process supervision and configured mediation; direct network bypass is not prevented by cooperation alone. |
| OS-enforced workers | Requires an actual supported isolation mechanism and successful platform-specific verification. Windows Job Objects alone do not block network access. |
| Unmanaged host activity | Outside the protection scope of MCP registration and Broker mode. |

Additional limitations include incomplete detection of arbitrary secrets or semantic paraphrases, residual same-user credential risks, unsupported protocol or traffic inspection, and the limitations of local audit integrity. Optional TLS interception requires explicit trust configuration and must not be equated with universal HTTPS inspection.

Refer to [Threat model](docs/THREAT_MODEL.md), [Security boundaries](docs/SECURITY_BOUNDARIES.md), and [Implementation status](docs/IMPLEMENTATION_STATUS.md) before using AegisMCP to protect sensitive production workflows.

## Documentation

- [System architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Security boundaries](docs/SECURITY_BOUNDARIES.md)
- [Implementation status](docs/IMPLEMENTATION_STATUS.md)
- [Security policy and vulnerability reporting](SECURITY.md)

## Contributing

Contributions should include reproducible tests for new security behavior, explicit changes to trust boundaries, and evidence for new enforcement claims. Use only synthetic credentials and authorized local test services. Follow the repository's security reporting guidance for vulnerability disclosures rather than publishing sensitive exploit details in public issues.

---

**AegisMCP** · Secure the operation, constrain the information flow, and make the decision auditable.
