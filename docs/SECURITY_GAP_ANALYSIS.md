# Security Gap Analysis (`docs/SECURITY_GAP_ANALYSIS.md`)

## Severity Classification
- **P0:** Critical security or trust-boundary failure.
- **P1:** High-impact functional or security deficiency.
- **P2:** Reliability, compatibility or operational deficiency.
- **P3:** Maintainability and documentation improvement.

---

## Identified Findings

### [P0-1] Agent-Controllable `session_id` Enables Context Taint Evasion
- **Location:** `internal/gateway/gateway.go:extractSessionID()`, `internal/identity/identity.go:Resolve()`
- **Vulnerability:** An agent calling `aegis_read_document` with `expose_raw: true` elevates its session taint to `confidential`. On its next call (`aegis_publish_issue`), if it supplies `"session_id": "fresh-session-123"`, the resolver instantiates a brand new untainted context, bypassing context exposure restrictions.
- **Remediation:** Bind `AuthorizationContext` to the trusted transport connection (process lifecycle / bridge token / connection descriptor), never accepting caller-supplied session identifiers from untrusted tool arguments.

### [P0-2] Multi-Instance Port Conflict & Decentralized State
- **Location:** `cmd/aegis/main.go:cmdServe()`
- **Vulnerability:** Every invocation of `aegis serve --transport stdio` starts an HTTP server on `127.0.0.1:8787`. Connecting multiple IDEs or subagents causes port collisions (`bind: address already in use`). Additionally, approvals and provenance objects in one client are in-memory and not shared with the management daemon.
- **Remediation:** Implement single-instance service coordination: the first process binds `127.0.0.1:8787` and creates the daemon; subsequent stdio invocations detect the running service and act as a lightweight bridge, or bind an ephemeral/configurable port if standalone.

### [P1-1] Missing Downstream MCP Worker Proxy
- **Location:** `internal/gateway/gateway.go`
- **Deficiency:** Gateway only dispatches 6 built-in tools. Third-party MCP servers cannot be registered, proxied, or subjected to schema hashing and response provenance tagging.
- **Remediation:** Implement downstream worker proxying with namespace separation (`workername__toolname`), schema hashing, drift detection, and automated provenance tagging of worker responses.

### [P1-2] In-Memory Provenance Objects Lost on Restart
- **Location:** `internal/provenance/store.go`
- **Deficiency:** Objects registered during session execution are stored in `map[string]*Object` and lost upon process termination.
- **Remediation:** Back provenance metadata with SQLite persistence so object lineage survives service restarts.

### [P1-3] Audit Missing Pre-Execution Intent Records & Reconciliation
- **Location:** `internal/telemetry/store.go`, `internal/gateway/gateway.go`
- **Deficiency:** Events are recorded only once. If an external write crashes mid-execution, no durable intent record exists to detect indeterminate state.
- **Remediation:** Introduce an `INTENT` event prior to sensitive broker writes and reconcile with an `OUTCOME` record.

### [P1-4] Missing Backend Policy Replay Engine
- **Location:** `internal/replay/`
- **Deficiency:** The replay package was not implemented in Go; the frontend simulated replay with client-side mock logic.
- **Remediation:** Implement `internal/replay/replay.go` and expose `POST /api/v1/replay` to evaluate historical audit events against proposed YAML policies side-effect-free.

### [P2-1] Frontend Assets Not Embedded in Executable
- **Location:** `cmd/aegis/main.go`
- **Deficiency:** Running `aegis.exe` does not serve the compiled frontend from `web/dist`, requiring separate Node/Vite hosting.
- **Remediation:** Use Go 1.16+ `//go:embed` to embed `web/dist` directly into the binary and serve at `/`.
