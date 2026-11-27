# AegisMCP 4.0 — System Architecture & Trust Boundary Model (`docs/V4_SYSTEM_ARCHITECTURE.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. High-Level Architectural Topology

```
┌────────────────────────────────────────────────────────────────────────┐
│                        AI AGENT & MCP CLIENT                           │
│              (Google Antigravity, Claude Code, Cursor)                 │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ stdio JSON-RPC 2.0 (Strict Separation)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                       AEGISMCP SECURITY RUNTIME                        │
│                                                                        │
│  ┌───────────────────────┐             ┌────────────────────────────┐  │
│  │ Connection Context    │             │ Capability Policy Engine   │  │
│  │ & Session Manager     │             │ - Method & Path Filtering  │  │
│  │ - Monotonic Taint     │             │ - Single-Use / Quotas      │  │
│  │ - Session Revocation  │             │ - Default Deny Precedence  │  │
│  └───────────┬───────────┘             └─────────────┬──────────────┘  │
│              │                                       │                 │
│              ▼                                       ▼                 │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │            Information Flow Control & Provenance 3.0             │  │
│  │   - Monotonic Classification Lattice: Pub < Int < Conf < Res < Sec│
│  │   - Trusted Transforms: Concat, Project, Redact, Filter, Summarize│  │
│  │   - Non-Declassifying Redaction & Authorized Declassification    │  │
│  │   - Workspace Boundaries & Cross-MCP Lineage Graph               │  │
│  └──────────────────────────────────┬───────────────────────────────┘  │
│                                     │                                  │
│              ┌──────────────────────┴──────────────────────┐           │
│              ▼                                             ▼           │
│  ┌────────────────────────┐                   ┌──────────────────────┐ │
│  │ Deterministic DLP      │                   │ Request-Bound Human  │ │
│  │ Scanner (37 MB/s)      │                   │ Approval Engine      │ │
│  │ - 96.6% Precision      │                   │ - SHA-256 Digest     │ │
│  │ - Zero Secret Leakage  │                   │ - One-Time Burn      │ │
│  └───────────┬────────────┘                   └──────────┬───────────┘ │
│              │                                           │             │
│              ▼                                           ▼             │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │                     Credential Broker 2.0                        │  │
│  │   - Windows DPAPI Vault (At-Rest Encryption)                     │  │
│  │   - Opaque References: aegis_vault_*                             │  │
│  │   - Destination-Bound Injection (Never Exposed to Agent)         │  │
│  │   - Key Rotation, Revocation, and Usage History                  │  │
│  └──────────────────────────────────┬───────────────────────────────┘  │
│                                     │                                  │
│              ┌──────────────────────┴──────────────────────┐           │
│              ▼                                             ▼           │
│  ┌────────────────────────┐                   ┌──────────────────────┐ │
│  │ Outbound Security      │                   │ Downstream MCP Proxy │ │
│  │ Gateway (HTTP Forward) │                   │ - Tool Namespacing   │ │
│  │ - Private IP Blocking  │                   │ - SHA-256 Schema     │ │
│  │ - Destination Whitelist│                   │   Drift Detection    │ │
│  │ - Strict Upstream TLS  │                   │ - Stdio Supervision  │ │
│  └───────────┬────────────┘                   └──────────┬───────────┘ │
│              │                                           │             │
│              ▼                                           ▼             │
│  ┌──────────────────────────────────────────────────────────────────┐  │
│  │            Tamper-Evident Hash-Chained SQLite Telemetry           │  │
│  │   - Durable Pre-Write Intent Logging (RecordIntent)              │  │
│  │   - Crash Recovery Reconciliation (PENDING -> INDETERMINATE)     │  │
│  │   - Unbroken Genesis SHA-256 Hash Chaining                       │  │
│  │   - Side-Effect-Free Counterfactual Policy Replay Simulation     │  │
│  └──────────────────────────────────────────────────────────────────┘  │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
       ┌────────────────────────────┴───────────────────────────┐
       ▼                                                        ▼
┌───────────────────────────────┐              ┌─────────────────────────────────┐
│     EXTERNAL SAAS / DEST      │              │      MANAGEMENT & OPERATOR      │
│  - GitHub API / Cloud Endpoints│              │  - React Security Command Center│
│  - Downstream MCP Workers     │              │  - CLI: aegis approve / doctor  │
└───────────────────────────────┘              └─────────────────────────────────┘
```
