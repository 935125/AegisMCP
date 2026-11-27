# AegisMCP 4.0 — Trust Boundaries & Isolation Architecture (`docs/V4_TRUST_BOUNDARIES.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Architectural Trust Domains

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                           UNTRUSTED DOMAIN (External)                           │
│  - External SaaS APIs (GitHub, Slack, MockAPI)                                  │
│  - Public Internet Destinations                                                 │
│  - Third-party Downstream MCP Workers & Dynamic Tool Schemas                    │
└───────────────────────────────────────▲─────────────────────────────────────────┘
                                        │ (Mediated via Security Gateway)
┌───────────────────────────────────────▼─────────────────────────────────────────┐
│                      SEMI-TRUSTED DOMAIN (Agent Execution)                      │
│  - AI Coding Assistant / Agent Context (Antigravity, Claude Code, Cursor)       │
│  - Agent LLM Prompt & Reasoning Engine                                          │
│  - Client-controlled Arguments & Tool Requests                                  │
└───────────────────────────────────────▲─────────────────────────────────────────┘
                                        │ (JSON-RPC stdio / HTTP Gateway Boundary)
┌───────────────────────────────────────▼─────────────────────────────────────────┐
│                         TRUSTED RUNTIME DOMAIN (AegisMCP)                       │
│  - Connection Context & Identity Manager (`internal/identity`)                  │
│  - Capability Authorization Engine (`internal/policy`)                          │
│  - Provenance & Lattice Store (`internal/provenance`)                           │
│  - Deterministic DLP Scanner (`internal/scanner`)                               │
│  - Human Approval Engine (`internal/approval`)                                  │
│  - Credential Vault & Broker (`internal/vault`, `internal/broker`)              │
│  - Outbound Network Security Gateway (`internal/gateway`, `internal/proxy`)     │
│  - Hash-Chained Audit & Intent Store (`internal/telemetry`)                     │
└───────────────────────────────────────▲─────────────────────────────────────────┘
                                        │ (Local IPC / Loopback Bearer Auth)
┌───────────────────────────────────────▼─────────────────────────────────────────┐
│                   ADMINISTRATIVE & HUMAN INTERFACE DOMAIN                       │
│  - Human Security Officer (CLI `aegis approve`, Management UI)                  │
│  - Persistent Management Token (`~/.aegismcp/mgmt.token`)                       │
│  - React Security Command Center (`127.0.0.1:8787`)                             │
│  - Windows DPAPI Cryptographic Subsystem                                        │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Explicit Trust Boundary Invariants

1. **Agent Boundary (Semi-Trusted $\to$ Trusted):**
   - No claim made in an agent request (session ID, principal name, classification tag, permission assertion) is trusted.
   - The Gateway derives authorization context strictly from verified transport parameters (connection lifecycle, OS process identity, persistent configuration).
   - Agent tool requests are completely mediated; unmapped tools or undeclared actions fail closed (`DEFAULT_DENY`).

2. **Downstream MCP Server Boundary (Untrusted $\to$ Trusted):**
   - Downstream workers run in isolated processes.
   - Tool names are strictly prefixed (`<worker>__<tool>`) to prevent namespace shadowing.
   - Tool schemas are hashed with SHA-256 at registration. Dynamic modifications trigger `SCHEMA_DRIFT_DETECTED` and immediately halt execution.
   - Downstream tool responses receive opaque provenance handles (`data_*`) and classification tags before being surfaced.

3. **Vault & Broker Boundary (Trusted $\to$ Untrusted):**
   - The Credential Vault stores secrets encrypted via Windows DPAPI under the user's login session.
   - The Broker *never* returns plaintext credentials to the agent, the gateway tool output, or audit logs.
   - Secrets are injected directly into approved outbound network requests only after capability authorization, provenance IFC flow clearance, and human approval verification succeed.

4. **Network Gateway Boundary (Trusted Runtime $\to$ External):**
   - Outbound requests pass through destination allowlists, RFC 1918 private network validation, and method/path filters.
   - Upstream TLS certificates are strictly verified (no `InsecureSkipVerify`).
   - Redirects (`301`/`302`) re-evaluate destination authorization to prevent credential capture via open redirectors.

5. **Human Approval Boundary (Administrative $\to$ Runtime):**
   - Approval challenges are cryptographically bound to the canonical tuple:
     $$\text{BindingDigest} = \text{SHA-256}(\text{Principal} \parallel \text{ContextID} \parallel \text{Tool} \parallel \text{Provider} \parallel \text{Action} \parallel \text{Resource} \parallel \text{CanonArgs} \parallel \text{Objects} \parallel \text{PolicyVersion} \parallel \text{Nonce})$$
   - Agents *never* possess tools or permissions to approve their own challenges. Approvals belong exclusively to authenticated human interfaces.
   - Challenges can be consumed exactly once; replaying a consumed challenge fails closed.

6. **Process & OS Boundary (Runtime $\to$ OS):**
   - In **Cooperative Mode**, network mediation relies on application-layer proxying and transparent redirection.
   - In **Enforced Mode**, OS-level controls (Windows Firewall rules / WFP / Job Objects) enforce that worker processes cannot make direct unauthorized network connections.
   - When OS-level isolation is unavailable, the runtime reports `ENFORCEMENT_UNAVAILABLE` honestly and never claims false isolation guarantees.
