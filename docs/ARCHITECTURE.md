# AegisMCP 2.0 — System Architecture (`docs/ARCHITECTURE.md`)

## 1. Architectural Overview

AegisMCP separates the **Control Plane** (Policy Engine, Provenance IFC, Approval Engine, Management API, Audit Engine) from the **Execution Plane** (Trusted Credential Broker, Provider Adapters, Supervised/Isolated Workers).

```mermaid
flowchart TD
    Clients["Antigravity / Claude Code / Cursor / MCP Clients"]
    Transport["MCP Transport (Stdio JSON-RPC 2.0)"]
    Gateway["AegisMCP Gateway (internal/gateway)"]
    Identity["Principal & Context Resolution (internal/identity)"]
    Schema["Tool Schema & Payload Size Validation"]
    CapAuth["Capability Authorization Engine (internal/policy)"]
    IFC["Provenance & Information Flow Engine (internal/provenance)"]
    DLP["Deterministic DLP & Risk Scanner (internal/scanner)"]
    Approval["Request-Bound Approval Verifier (internal/approval)"]
    Router["Trusted Execution Router"]
    Broker["Credential Broker (internal/broker)"]
    Supervisor["Worker Supervisor (internal/isolation)"]
    Providers["Provider Adapters: GitHub / MockAPI (internal/providers)"]
    Workers["Supervised / Container-Isolated Workers"]
    APIs["Verified Upstream TLS APIs"]

    Vault["Credential Vault - DPAPI / Memory (internal/vault)"]
    Audit["SQLite Hash-Chained Audit Store (internal/telemetry)"]
    Mgmt["Management API & Replay Engine (internal/management, internal/replay)"]
    Dashboard["React Security Command Center (web/)"]

    Clients --> Transport --> Gateway --> Identity --> Schema --> CapAuth --> IFC --> DLP --> Approval --> Router
    Router --> Broker --> Providers --> APIs
    Router --> Supervisor --> Workers
    Broker -. "Independent Re-Verification & Secret Lookup" .-> Vault
    Broker -. "Re-Check Policy" .-> CapAuth
    Gateway -. "Intent & Outcome Audit" .-> Audit
    Mgmt --> CapAuth
    Mgmt --> Approval
    Mgmt --> Audit
    Mgmt --> IFC
    Dashboard --> Mgmt
```

---

## 2. Core Components and Responsibilities

### 2.1 MCP Gateway (`internal/gateway`)
- Speaks JSON-RPC 2.0 over `stdio` (and optional local bridge to the persistent daemon).
- Enforces strict protocol framing: `stdout` carries exclusively JSON-RPC messages; `stderr` carries structured operational logs.
- Enforces message size limits (`MaxPayloadBytes`), JSON schema validation, and request cancellation/timeouts.

### 2.2 Principal & Context Resolution (`internal/identity`)
- Resolves the authenticated principal and explicit `AuthorizationContext` (`context_id`, session metadata, taint state).
- Rejects forged identity or classification claims embedded inside agent tool arguments.

### 2.3 Capability Authorization Engine (`internal/policy`)
- Evaluates immutable YAML policy snapshots (`version`, `default: deny`, `capabilities`, `explicit_denies`, `flow_rules`).
- Enforces explicit deny precedence, canonical resource normalization (preventing path traversal or case/slash bypasses), time validity windows, and per-capability token-bucket rate limits.
- Emits deterministic decision structs containing machine-readable `DecisionCode`, `PolicyVersion`, `Allowed`, and `RedactedReason`.

### 2.4 Provenance Store & Information Flow Control (`internal/provenance`)
- Maintains a bounded in-memory and SQLite-backed Directed Acyclic Graph (DAG) of gateway-managed data objects.
- Issues cryptographically random opaque handles (`data_<128-bit-hex>`).
- Implements the 4-tier sensitivity lattice (`public` = 0, `internal` = 1, `confidential` = 2, `restricted` = 3) plus non-exportable `secret` = 4.
- Computes derived classification for transformations and multi-handle combinations as:
  $$\text{Classification}(O_{\text{derived}}) = \max_{p \in \text{Parents}} \text{Classification}(p)$$
- Tracks context taint (`ModelExposedClassification`) when raw sensitive data is returned to the LLM context, restricting subsequent unapproved external writes from that context.

### 2.5 Deterministic DLP Engine (`internal/scanner`)
- Performs bounded multi-layer content scanning across structured JSON arguments, headers, and URLs:
  1. **Registered Secret Matching:** Compares against vaulted secrets (exact and bounded Base64/URL-decoded representations) without exposing secret values to the caller.
  2. **Signature Matching:** Detects GitHub tokens (`ghp_`, `github_pat_`, `gho_`, `ghs_`), AWS Access Keys (`AKIA...`), Slack tokens (`xox[baprs]-`), Private Keys (`-----BEGIN ... PRIVATE KEY-----`), and Bearer authorizations.
  3. **Context-Aware Entropy Analysis:** Computes Shannon entropy over candidate token strings while filtering out benign patterns (UUIDv4, 40-char/64-char hex Git/SHA hashes, standard file paths).

### 2.6 Request-Bound Human Approval Engine (`internal/approval`)
- Creates pending approval challenges when a capability or flow rule specifies `requires_approval: true`.
- Computes a deterministic binding digest:
  $$H = \text{SHA256}(\text{Principal} \parallel \text{ContextID} \parallel \text{Tool} \parallel \text{Provider} \parallel \text{Action} \parallel \text{Resource} \parallel \text{CanonArgs} \parallel \text{ObjHashes} \parallel \text{PolicyVer} \parallel \text{ExpiresAt} \parallel \text{Nonce})$$
- Ensures atomic one-time consumption (`Consumed` state transition) and re-evaluates the active policy immediately before execution.

### 2.7 Credential Vault & Trusted Execution Broker (`internal/vault`, `internal/broker`, `internal/providers`)
- **Vault:** Supports Windows Data Protection API (`CryptProtectData` / DPAPI encrypted file store) and an in-memory vault for tests. Never exposes secret listing values—only metadata (`alias`, `provider`, `scope`, `created_at`, `last_used_at`, `rotation_status`).
- **Broker:** Independently re-runs policy, provenance flow, DLP, and approval verification before retrieving the secret from the Vault and invoking the Provider Adapter.
- **Providers:** Fixed-origin HTTPS/mock adapters (`github`, `mockapi`) with custom `http.Transport` dialers that prohibit SSRF to private/loopback addresses (except explicitly configured local mock servers in test mode) and disable automatic redirects.

### 2.8 Worker Supervisor & Isolation Runtime (`internal/isolation`)
- Manages child MCP worker processes from immutable YAML/JSON manifests.
- Sanitizes environment variables (stripping credentials and host sensitive vars).
- In **Enforce** mode, constructs locked-down Docker containers (`--network none`, `--read-only`, `--cap-drop=ALL`, `--user 65534:65534`, `--pids-limit 64`, `--memory 256m`, `--cpus 0.5`). Fails closed if Docker is unavailable.

### 2.9 Audit Engine & Policy Replay (`internal/telemetry`, `internal/replay`)
- Persists redacted security events to SQLite with SHA-256 hash chaining (`prev_hash`, `event_hash`).
- Broadcasts live events to authenticated SSE subscribers (`/api/v1/events/stream`).
- Stores normalized, redacted decision inputs allowing the **Policy Replay Engine** to simulate candidate YAML policies against historical traffic with zero external side effects.
