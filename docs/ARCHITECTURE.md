# AegisMCP 5.0 Unified Reference Monitor Architecture

## 1. Architectural Philosophy & Engineering Objective

AegisMCP 5.0 operates as a **unified security reference monitor** mediating interactions between AI coding agents, Model Context Protocol (MCP) clients, local data stores, credentials, and external network destinations.

In accordance with Sections 3 and 4 of the AegisMCP 5.0 Engineering Mandate, every protected operation passes through a single authoritative, deterministic pipeline:

```text
AI Agent / MCP Client / Wrapped Worker
                  |
         Trusted Identity Resolution
                  |
          Request Normalization
                  |
         Capability Authorization
                  |
     Provenance and Context Evaluation
                  |
       Destination Security Validation
                  |
            Payload Inspection
                  |
         Human Approval Verification
                  |
       Atomic Execution Authorization
                  |
          Durable Intent Recording
                  |
       Scoped Credential Acquisition
                  |
          Trusted Operation Execution
                  |
       Response Security Processing
                  |
       Audit Reconciliation and Metrics
```

---

## 2. Unified Operation Security Envelope

All security decisions evaluate a typed, immutable `SecurityEnvelope` (`internal/pipeline/envelope.go`). Callers cannot bypass security by supplying untrusted metadata or changing arguments post-authorization.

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
- **Cryptographic Digest:** Deterministic hash over critical fields preventing parameter substitution.

---

## 3. The 12-Stage Security Pipeline

1. **Trusted Identity Resolution:** Resolves transport-bound context; enforces HMAC resumption tickets.
2. **Request Normalization:** Canonicalizes JSON arguments and locks in `ArgsHash`.
3. **Capability Authorization:** Default-deny evaluation against active compiled policy snapshot.
4. **Provenance & Context Evaluation:** Computes least-upper-bound lattice join $\sqcup$; enforces cross-workspace boundaries.
5. **Destination Security Validation:** Validates destination URL scheme, normalizes host, and blocks SSRF loopback/private IP ranges.
6. **Payload Inspection:** Deterministic DLP scan against registered vaulted fixtures, entropy thresholds, and regex signatures.
7. **Human Approval Verification:** Atomic one-time verification and consumption of request-bound approval challenges.
8. **Atomic Intent Recording:** Pre-execution durable logging into SQLite with protection boundary tagging before provider dispatch.
9. **Scoped Credential Acquisition:** Scoped credential leasing via DPAPI vault broker. Secrets are never passed to agents or workers.
10. **Trusted Operation Execution:** Execution via typed provider adapter (`internal/providers/github`, `mockapi`) or MCP worker proxy.
11. **Response Security Processing:** Outbound DLP scanning and provenance tracking of output objects.
12. **Audit Reconciliation:** Final outcome logging (`COMPLETED`, `FAILED`, or `INDETERMINATE`) with hash-chain integrity update.

---

## 4. Protection Boundaries (A–D)

- **Boundary A (Gateway):** Mediates MCP JSON-RPC protocol frames, schema validation, and transport-bound context taint.
- **Boundary B (Broker):** Manages DPAPI credentials, request-bound human approvals, and typed provider dispatch.
- **Boundary C (Container / Worker):** Supervises child worker processes and enforces arguments schema validation.
- **Boundary D (Host / OS):** Windows Job Objects enforce process tree lifecycle management and clean termination on exit.
