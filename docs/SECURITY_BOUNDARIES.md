# AegisMCP 5.0 — Protection Boundaries & Security Invariants

## 1. Declared Protection Boundaries (A–D)

AegisMCP 5.0 formally structures its reference monitor around four explicit, tagged security boundaries. Every security audit event in SQLite records its origin boundary (`protection_boundary`).

```text
+-------------------------------------------------------------------------------+
|  BOUNDARY D: HOST & OPERATING SYSTEM                                          |
|  - Windows Job Objects (Kill-on-Job-Close process tree supervision)           |
|  - Windows DPAPI user-scope master encryption key                             |
|  - Cooperative network loopback binding / Optional WFP kernel driver          |
|                                                                               |
|   +-----------------------------------------------------------------------+   |
|   |  BOUNDARY A: MCP PROTOCOL GATEWAY                                     |   |
|   |  - MCP JSON-RPC 2.0 stdio message framing (os.Stdout reserved)       |   |
|   |  - Connection-bound Authorization Context (HMAC session resumption)   |   |
|   |  - Strict tool schema SHA-256 fingerprint validation                  |   |
|   |  - Payload size budgeting & input canonicalization                    |   |
|   |                                                                       |   |
|   |   +---------------------------------------------------------------+   |   |
|   |   |  BOUNDARY B: CREDENTIAL BROKER & REFERENCE MONITOR            |   |   |
|   |   |  - Default-deny capability authorization engine               |   |   |
|   |   |  - Join-Semilattice Information Flow Control (LUB monotonicity)|  |   |
|   |   |  - Deterministic context-aware DLP scanner                    |   |   |
|   |   |  - Request-bound human approval verification                  |   |   |
|   |   |  - Durable execution intent pre-logging                       |   |   |
|   |   |  - Scoped credential leasing (secrets never released to agent)|   |   |
|   |   |  - SSRF destination validation & loopback blocking            |   |   |
|   |   +---------------------------------------------------------------+   |   |
|   |                                                                       |   |
|   |   +---------------------------------------------------------------+   |   |
|   |   |  BOUNDARY C: WORKER & CONTAINER RUNTIME                       |   |   |
|   |   |  - Namespaced tool proxying (<worker>__<tool>)                |   |   |
|   |   |  - Subprocess execution with sanitized environment            |   |   |
|   |   |  - Fail-closed schema drift detection (SCHEMA_DRIFT_DETECTED)  |   |   |
|   |   +---------------------------------------------------------------+   |   |
|   +-----------------------------------------------------------------------+   |
+-------------------------------------------------------------------------------+
```

---

## 2. Boundary Invariants

### Boundary A (Gateway)
1. **Stdio Protocol Separation:** `os.Stdout` is strictly reserved for MCP JSON-RPC 2.0 frames. All diagnostic logging MUST write to `os.Stderr`.
2. **Transport-Bound Identity:** Authorization contexts are bound to the underlying connection lifecycle. Untrusted requests cannot spoof trusted principals or clear taint state.
3. **Session Resumption Cryptography:** Session resumption tickets are authenticated using HMAC-SHA256 with 256-bit CSPRNG keys.

### Boundary B (Broker & Reference Monitor)
1. **Default-Deny:** Every capability check, flow evaluation, DLP inspection, and approval check fails closed on errors.
2. **Lattice Monotonicity:** Output objects inherit the least upper bound ($\sqcup$) of all parent classifications: $\mathcal{L}_{out} = \bigsqcup \mathcal{L}_{parents}$.
3. **Zero Secret Leakage:** Stored vault credentials are never returned via MCP tools, management APIs, or log frames.
4. **Independent Broker Verification:** The broker independently re-verifies authorization, flow clearance, and one-time approval consumption before leasing a secret.
5. **No Self-Approval Tools:** The AI agent is never provided a tool to approve its own challenges. Approvals belong exclusively to authenticated humans.

### Boundary C (Worker / Container)
1. **Tool Namespacing:** Downstream MCP tools are strictly namespaced under `<worker>__<tool>`.
2. **Schema Drift Guard:** Downstream schemas are fingerprinted via SHA-256; unauthorized modifications fail closed with `SCHEMA_DRIFT_DETECTED`.

### Boundary D (Host / OS)
1. **Process Tree Termination:** Windows Job Objects configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000` ensure orphaned worker processes are terminated upon runtime exit.
2. **Honest Execution Modes:** In the absence of Administrator privileges for WFP, AegisMCP reports `mode: cooperative` and refuses `mode: enforce` with `ENFORCEMENT_UNAVAILABLE`.
