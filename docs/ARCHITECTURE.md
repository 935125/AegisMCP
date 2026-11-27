# AegisMCP 3.0 development architecture

This describes the reviewed working tree, not a production readiness assertion. Verification status and source hashes belong to the final engineering report. Earlier 2.0 architecture and benchmark claims are superseded where they conflict with this document.

## Processes and trust

```mermaid
flowchart LR
  Agent[Untrusted MCP client / model] --> Bridge[Lightweight stdio bridge]
  Bridge -->|Agent role token; local authenticated NDJSON| Service[Persistent trusted daemon]
  Human[Human browser / administrator] -->|Separate management read or mutation token| Management[Management API]
  Management --> Service
  Service --> Gateway[MCP gateway and bound identity]
  Gateway --> Controls[Policy / provenance / DLP / approvals]
  Controls --> Broker[Independent execution broker]
  Broker --> Vault[Credential vault]
  Broker --> Adapter[Typed trusted provider adapter]
  Adapter --> Provider[External provider or synthetic fixture]
  Gateway --> Proxy[Approved worker proxy]
  Proxy -->|Credential-free stdio; pinned schema| Worker[Separate synthetic MCP worker process]
  Service --> Audit[Durable audit / intent / outcome SQLite]
  Controls --> Objects[DPAPI-encrypted managed content / verified DAG]
```

The bridge reads the agent transport key and forwards MCP traffic to the daemon; it does not start another policy engine, vault, management server or approval store. The service owns those shared components. Management credentials and the agent transport key represent different roles. Loopback binding supplies locality, not authentication or exclusion of a hostile process under the same Windows account.

The trusted computing base includes the executable, configuration, identity resolver, policy engine, provenance and transformation code, scanner, approval verifier, execution broker, trusted provider adapters, management handlers, persistence code and relevant OS/runtime facilities. Worker descriptions, results and model arguments are untrusted data. Native workers remain outside a verified OS sandbox in Broker mode.

## Identity and exposure

The daemon binds clients to its application-controlled `developer` principal and one shared authorization context. Tool arguments cannot select a trusted principal, reset `session_id`, establish source classification or upgrade a public destination. Shared tool execution is serialized so raw exposure and a public write cannot race across clients.

The context identity is persisted. A checkpoint written before serving clients makes a later startup restore RESTRICTED exposure, even if the earlier session might have stayed public. This conservative recovery policy does not implement an automatic clean-context reset. Approvals are in memory: a restart invalidates outstanding approval authority rather than preserving an executable grant.

## Mediation paths

Provider execution independently checks bound identity, normalized operation, live policy, managed object ownership/content and flow, context exposure, outbound DLP and exact one-time approval. A durable execution intent precedes credential resolution and dispatch; outcomes are recorded separately. Unknown execution outcomes require reconciliation and must not be retried automatically. Credentials are retrieved only by provider/action scope and inserted by a trusted typed adapter.

The shipped daemon registers MockAPI only when synthetic demonstration mode is enabled. The GitHub adapter exists as library code with controlled fixture tests; live provider registration/configuration and real credentialed GitHub execution are not demonstrated. Disabling the demo does not automatically configure a production provider.

The public publication tool derives its body from immutable managed bytes. An unrelated body cannot be paired with a public handle. Caller destination labels cannot raise sink trust. The broker currently requires managed outbound content; clean unmanaged text is not implicitly public.

The worker proxy independently checks authorization and DLP, explicit allowlists, approved argument schemas and live schema hashes. It records intent, calls the worker with a deadline, validates bounded JSON/text output, scans it, assigns managed provenance, records exposure and reconciles the outcome. The demonstration registers a separate executable process exposing `database__query` with the pinned `synthetic_records` table fixture. Discovery is never automatic permission approval.

## MCP compatibility

The gateway is a custom JSON-RPC implementation, not the official Go SDK. Supported legacy initialization revisions are 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25. The client sends `notifications/initialized`; tool results contain MCP text content and structured content. Frames, concurrent requests, active IDs, schema validation and cancellation are bounded. The 2026 stateless lifecycle, arbitrary JSON Schema, general multimodal worker results and arbitrary downstream server registration are unsupported.

The schema validator deliberately accepts a finite subset: primitive types, object properties/required fields, boolean additionalProperties, enums, array items and numeric/length/item bounds. Unknown schema keywords fail registration. Worker output is capped at 1 MiB; the synthetic worker accepts bounded 64 KiB input. The service currently bounds local streams to eight and each gateway to sixteen active tool requests.

Protocol decisions were checked against the official [legacy lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle), [stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) and [Go SDK lifecycle](https://go.sdk.modelcontextprotocol.io/protocol/) documentation. This does not establish compatibility with every IDE or client revision.

## Persistence and modes

Audit SQLite writes use durable transactions and an append-only hash chain; authorization intent and execution outcome are separate records. Managed objects use a separate SQLite store with DPAPI-encrypted content/metadata envelopes and verified parent relationships on load. Database-only metadata substitution or legacy incomplete records fail closed. Whole-store replacement by a sufficiently privileged actor remains outside the local hash-chain guarantee.

Broker mode mediates protected provider calls on Windows. Observe mode has only the visibility of routed requests and grants no system-wide blocking guarantee. Enforce mode activation is refused with ISOLATION_UNAVAILABLE because verified isolated gateway-worker integration is unavailable; constructing Docker arguments is not runtime isolation verification. Neither registering AegisMCP nor future container support automatically mediates unrelated shell commands or MCP servers.

See [security boundaries](SECURITY_BOUNDARIES.md), [IFC model](IFC_FORMAL_MODEL.md) and [limitations](IFC_LIMITATIONS.md). Reproduced process integration evidence is in [daemon-real-worker.txt](../artifacts/verification/daemon-real-worker.txt) and [mcp-daemon-worker-targeted.txt](../artifacts/verification/mcp-daemon-worker-targeted.txt).
