# AegisMCP 6.0 Complete Mediation & Resilient Agent Security Architecture

## 1. Architectural Philosophy & Engineering Objective

AegisMCP 6.0 operates as an authoritative, complete-mediation security reference monitor governing interactions between AI coding agents (such as Google Antigravity, Claude Code, Cursor), Model Context Protocol (MCP) clients, local data stores, credentials, and external network destinations.

In accordance with complete mediation principles, **every single protected operation passes through a single authoritative, deterministic pipeline** (`internal/pipeline.ReferenceMonitor`) regardless of whether it originates from:
- A direct MCP tool invocation (`internal/gateway.Gateway.callTool`)
- A downstream proxied MCP worker (`internal/proxy.DownstreamProxy`)
- A credentialed broker request (`internal/broker.Broker.Execute`)

```text
AI Agent / MCP Client / Antigravity Gateway
                  │
     [Gateway Transport Normalization]
                  │
                  ▼
┌────────────────────────────────────────────────────────┐
│        ReferenceMonitor.Execute(ctx, env, exec)        │
│                                                        │
│  Stage 1:  Trusted Identity Resolution                 │
│  Stage 2:  Request Normalization & Digesting (ArgsHash)│
│  Stage 3:  Capability Authorization (Default Deny)     │
│  Stage 4:  Provenance & Context Evaluation (Lattice ⊔) │
│  Stage 5:  Destination Security & Dial-Time IP Pinning │
│  Stage 6:  Payload Inspection (Deterministic DLP)      │
│  Stage 7:  Human Approval Verification (One-Time)      │
│  Stage 8:  Atomic Intent Pre-Logging (SQLite)          │
│  Stage 9:  Scoped Credential Acquisition (DPAPI Vault) │
│  Stage 10: Trusted Operation Execution (Provider/Proxy)│
│  Stage 11: Response Security Processing (Outbound DLP) │
│  Stage 12: Audit Reconciliation & Causal Graph Update  │
└────────────────────────────────────────────────────────┘
                  │
        ┌─────────┴─────────┐
        ▼                   ▼
[Trusted Provider]   [Downstream Worker]
  (GitHub, Mock)    (Filesystem, SQLite)
```

Zero bypass paths exist. Denied requests yield **zero side-effects**: no provider dispatches, zero credential lookups, zero outbound network transmissions, and zero downstream worker subprocess executions.

---

## 2. Unified Operation Security Envelope

All security decisions evaluate a typed, immutable `SecurityEnvelope` (`internal/pipeline/envelope.go`). Callers cannot bypass security by supplying untrusted metadata or modifying arguments post-authorization.

```mermaid
stateDiagram-v2
    [*] --> RECEIVED
    RECEIVED --> VALIDATED : Normalized & Hashed
    RECEIVED --> DENIED : Parse / Normalization Error
    VALIDATED --> AUTHORIZED : Capability Granted
    VALIDATED --> APPROVAL_REQUIRED : Sensitive Operation
    VALIDATED --> DENIED : Default Deny / Explicit Deny
    APPROVAL_REQUIRED --> APPROVED : Human Review
    APPROVAL_REQUIRED --> DENIED : Rejected / Timeout
    APPROVED --> INTENT_RECORDED : Pre-Logging in SQLite
    AUTHORIZED --> INTENT_RECORDED : Pre-Logging in SQLite
    INTENT_RECORDED --> DISPATCHED : Dispatched to Broker
    INTENT_RECORDED --> FAILED : Pre-Dispatch Failure
    DISPATCHED --> SUCCEEDED : Completed
    DISPATCHED --> FAILED : Execution Error
    DISPATCHED --> INDETERMINATE : Interrupted / Crashed
    SUCCEEDED --> [*]
    FAILED --> [*]
    DENIED --> [*]
    INDETERMINATE --> [*]
```

### 2.1 Envelope Fields
- **Identification:** `OperationID`, `CorrelationID`, `CreatedAt`, `ExecutionDeadline`
- **Identity & Context:** `TrustedPrincipal`, `LogicalAgentIdentity`, `VerifiedWorkerIdentity`, `WorkspaceIdentity`, `AuthorizationContextID`, `ContextClassification`
- **Operation:** `ToolIdentity`, `Provider`, `Action`, `Resource`, `HTTPMethod`, `VerifiedDestination`
- **Payload & Integrity:** `CanonicalArgs`, `ArgsHash` (SHA-256)
- **Lineage:** `DataObjectRefs`, `EffectiveClassification`
- **Policy & Approval:** `CredentialCapability`, `PolicyVersion`, `ApprovalReference`
- **Cryptographic Binding:** Deterministic SHA-256 hash across canonical parameters guaranteeing argument invariance across stages.

---

## 3. Persistent Causal Security Graph in SQLite

In AegisMCP 6.0, the runtime security lineage graph (`internal/pipeline.SecurityGraph`) is backed by persistent relational tables in SQLite (`telemetry.db`), surviving daemon restarts and enabling audit forensics across sessions:

1. **`causal_graph_nodes`**: Tracks every actor, operation envelope, and data object.
   - `id` (TEXT PRIMARY KEY), `label` (TEXT), `classification` (TEXT), `node_type` (TEXT), `created_at` (DATETIME).
2. **`causal_graph_edges`**: Directed, typed edges establishing causality and data lineage.
   - `from_node` (TEXT), `to_node` (TEXT), `edge_type` (TEXT: `ACTOR_INVOKED`, `CONSUMED_DATA`, `PRODUCED_DATA`, `EVALUATED_BY`), `created_at` (DATETIME).
3. **`causal_incidents`**: Security policy violations and containment actions.
   - `id` (TEXT PRIMARY KEY), `operation_id` (TEXT), `violation_type` (TEXT), `severity` (TEXT), `details` (TEXT), `created_at` (DATETIME).

### 3.1 Restart Recovery
Upon startup, `SecurityGraph.AttachStore(db)` executes queries against these tables, reconstructing the in-memory graph so that historical taints and ancestor relationships are preserved across process recycles.

---

## 4. Authoritative Network & SSRF Defenses

AegisMCP 6.0 implements an authoritative network gateway (`internal/netgateway`) enforcing:

1. **Dial-Time IP Pinning (Anti-DNS Rebinding):**
   - Resolves hostnames during destination validation and pins the exact IP address.
   - Custom `DialContext` connects strictly to the validated IP, preventing Time-of-Check to Time-of-Use (TOCTOU) DNS rebinding attacks.
2. **IPv4-Mapped IPv6 Unmapping:**
   - Evaluates `netip.Addr.Unmap()` to normalize dual-stack addresses (e.g., `::ffff:127.0.0.1` and `::ffff:169.254.169.254`) to their native IPv4 representation before evaluating loopback, link-local, or private CIDR blocklist.
3. **Restricted Redirects & Credential Stripping:**
   - Redirect chain limited to a maximum of 5 hops.
   - Outbound `Authorization` and `Proxy-Authorization` headers are stripped on redirect hops to prevent credential leakage across origins.

---

## 5. Downstream MCP Server Registry & Representative Workers

To safely integrate downstream tools, AegisMCP 6.0 provides:

1. **`ServerRegistry` (`internal/proxy/registry.go`):**
   - Durable JSON-backed configuration storing registered MCP servers.
   - Schema fingerprinting (SHA-256) detecting unexpected tool modifications or schema injection.
   - Resource quotas (max concurrent executions, timeouts).
2. **Built-in Conconfined Workers (`internal/proxy/builtin_workers.go`):**
   - **`FilesystemWorker`:** Confined strictly to a specified workspace directory. Path traversal attempts (`..`, alternate drives) fail closed with `PATH_TRAVERSAL_DENIED`.
   - **`SQLiteWorker`:** Confined strictly to read-only SQL queries (`SELECT`, `PRAGMA`, `EXPLAIN`). Mutation keywords (`INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `CREATE`) are rejected with `MUTATION_DENIED`.

---

## 6. Protection Boundaries (A–D)

- **Boundary A (Gateway):** Mediates MCP JSON-RPC protocol frames, schema validation, transport-bound context taint, and stdio protocol separation.
- **Boundary B (Broker):** Mediates DPAPI credentials, request-bound human approvals, and typed provider adapters.
- **Boundary C (Container / Worker):** Supervises child worker processes and enforces strict argument schema validation and workspace sandboxing.
- **Boundary D (Host / OS):** Windows Job Objects enforce process tree lifecycle management and clean termination on exit (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
