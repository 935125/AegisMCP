# Runtime architecture and observed execution paths

This describes inspected wiring, not universal protection. The [current independent engineering report](V7_ENGINEERING_REPORT.md) records evidence and release gates; [entrypoints.v6.json](entrypoints.v6.json) retains the operation inventory established during the previous checkpoint.

```mermaid
flowchart LR
  Client[MCP client] --> Bridge[aegis serve: stdio to authenticated local IPC]
  Bridge --> Daemon[Persistent daemon: trusted shared context]
  Daemon --> Gateway[Gateway framing, schemas and canonicalization]
  Gateway --> Monitor[Shared ReferenceMonitor]
  Monitor --> Read[Managed mock document read]
  Read --> Broker[Independent broker checks]
  Monitor --> Transform[Trusted managed transformation]
  Monitor --> Prepare[Typed publication preparation]
  Prepare --> Approval[Create challenge or verify exact binding]
  Approval --> Broker
  Broker --> Intent[Durable intent]
  Intent --> Vault[Exact authority and version-bound credential acquisition]
  Vault --> Provider[Trusted provider execution]
  Monitor --> Proxy[Downstream proxy: independent checks and intent]
  Proxy --> Worker[Approved executor]
  Monitor --> Graph[Shared SQLite causal graph]
  Human[Authenticated human management API] --> Approval
  Human --> Graph
  Human --> Grant[Principal, context, workspace, origin and resource grant]
  Grant --> Vault
  Broker --> GitHub[Registered typed GitHub adapter]
  Proxy --> Local[Reviewed filesystem and SQLite adapters]
```

The daemon creates one monitor and graph before accepting clients. Management uses the same graph. Gateway connections share an execution mutex and trusted exposure context. Reconnects preserve taint; restart restoration conservatively raises it to Restricted.

The monitor requires trusted identity, policy, provenance, scanner, approval and audit dependencies. It snapshots operation bytes/handles, applies a deadline, authorizes the actual requested resource, computes trusted classification, checks destination metadata and DLP, then records intent before executor entry. Generic approved callbacks consume a bound approval before execution. Publication preparation returns typed operation data after initial checks; it does not receive credentials or dispatch authority. The broker independently repeats authorization, IFC, DLP, exact approval verification/consumption and durable intent before credential acquisition.

Approvals bind principal, context, tool, provider, action, resource, canonical provider arguments, object IDs/hashes, policy/capability, credential alias/version, expiry and nonce. The broker checks credential version again atomically during resolution. Removal retains a version tombstone so alias recreation cannot revive old approvals.

Final broker, transform and worker paths retain independent policy checks and version holds. Already-dispatched calls finish under their held policy; revocation does not recall transmitted bytes. Preflight uses Preview. The monitor owns final admission for local metadata callbacks; broker, worker and transform dispatch use a service-selected delegated path and consume their own rate budget once. Caller metadata cannot select that route. Rate limiters are keyed by policy version and capability, so stricter reloads do not inherit broader old budgets.

| Protected surface | Route or limitation |
| --- | --- |
| Status, capabilities, explain, audit query | Gateway → monitor → local read |
| Managed content | Gateway → monitor → broker → synthetic provider → provenance |
| Transform/exposure | Gateway → monitor → trusted transform → provenance/taint |
| Publication | Gateway → monitor → typed preparation → broker → provider |
| Downstream tool | Gateway → monitor → proxy → approved executor |
| Credentials | Broker → version-checked vault; startup DLP enrollment is trusted initialization |
| GitHub HTTP | aegis_github reaches five typed fixed-origin operations through monitor preparation and independent broker checks; local TLS integration evidence exists |
| Generic HTTP | netgateway has separate checks; no daemon route instantiates it; complete mediation is not claimed |
| Human approvals | Authenticated management API/CLI; no self-approval MCP tool |
| Policy activation | CLI startup loading; management validation/replay; reviewed activation incomplete |
| Worker launch | Synthetic daemon worker plus persisted, reviewed filesystem/SQLite activation; arbitrary registered executables are not activated |
| Declassification | Unsupported; ordinary transforms cannot downgrade |

Graph transactions complete synchronously and fail visibly. Edges describe observed references and requested destinations. Executor success alone does not assert credential use or transmission. Workspace-filtered queries and transactional count retention are implemented. External integrity checkpoints, archival policy and complete causal lineage in every incident remain open. The dashboard labels recorded argument bytes separately from unrecorded network wire sizes.

Managed objects have independent random identities, owner, classification, parents and expiry. Equal immutable content shares in-memory bytes after hash and byte comparison; authority is never merged. Durable recovery verifies each bound object before rebuilding storage sharing. The 32 MiB unique-content limit and object-count limit remain intact; transactionally expired content can be reclaimed on admission pressure.

The legacy BrokerManager opaque-handle secret resolver refuses operation because caller strings cannot establish independent broker authorization. The actual broker uses exact operation-bound credential authority. The standalone workspace helper also rejects missing registrations and classification/clearance violations; it is not the daemon's identity boundary.

Broker mode covers supported mediated operations. Unrelated IDE tools, shells, remote-service internals and hostile same-user processes remain outside its isolation boundary. DPAPI encrypts at rest; it does not isolate equivalent users. Job Objects supervise processes and are not a firewall. Enforce is refused even with administrator membership because no verified network filter is installed. [Microsoft AppContainer documentation](https://learn.microsoft.com/en-us/windows/win32/secauthz/appcontainer-isolation) describes a possible future boundary, not an implemented feature.

TLS verification remains enabled. Generic transport redirects require independent authorization and environment proxies are disabled. See [Go HTTP transport semantics](https://pkg.go.dev/net/http).


## V7.2 update

AgentVault reuses the existing production call graph and database. See [AGENTVAULT.md](AGENTVAULT.md) for current authority, private storage, lifecycle, consumed reservation and dashboard behavior.
