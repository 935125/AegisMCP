# AegisMCP 4.0 — Threat Model & Attack Surface (`docs/V4_THREAT_MODEL.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  
**Scope:** AI Coding Assistants (Antigravity, Claude Code, Cursor), MCP Gateways, Downstream MCP Workers, Local Execution Environments, Credential Vault, and Outbound Network Egress.

---

## 1. System Assets & Security Objectives

| Asset ID | Asset Description | Security Objective | Impact of Compromise |
|---|---|---|---|
| **A-1** | **Provider Credentials** (API tokens, private keys, SSH keys in vault) | Confidentiality | Critical: Unauthorized access to external SaaS, source repos, infrastructure. |
| **A-2** | **Confidential Managed Data** (Executive compensation, internal strategy, customer PII) | Confidentiality & Integrity | Critical: Data exfiltration to public GitHub issues, public pastebins, external APIs. |
| **A-3** | **Security Policies** (YAML capability grants, flow rules) | Integrity | High: Unauthorized elevation of agent privileges or bypassing DLP/IFC checks. |
| **A-4** | **Audit Trail & Intent Logs** (SQLite event store, execution intents) | Integrity & Non-repudiation | High: Tampering with audit logs to conceal malicious exfiltration or actions. |
| **A-5** | **Human Approval Challenges** (Nonce, binding digest, authorization) | Integrity & Authenticity | High: Automated agent self-approval or replay of stale approvals. |
| **A-6** | **Downstream MCP Tool Schemas** (Tool definitions, parameters, descriptions) | Integrity | Medium/High: Tool poisoning, schema drift, prompt injection via tool descriptions. |
| **A-7** | **Host Network & File Egress** (Local loopback, external HTTP/HTTPS connections) | Mediation & Access Control | High: Direct unauthorized external network egress bypassing proxy/gateway. |

---

## 2. Threat Actors & Capabilities

1. **Untrusted Agentic LLM / Coding Assistant:**
   - Controls JSON-RPC tool call arguments.
   - May craft malicious arguments, path traversal payloads (`../`), high-entropy tokens, or prompt injection sequences.
   - May attempt to call unauthorized tools, pass fake session IDs, or request raw confidential content.
2. **Malicious / Compromised Downstream MCP Server:**
   - Controls tool response payloads and tool schemas.
   - May attempt tool shadowing, schema drift, injection into LLM context, or exfiltration via unexpected output.
3. **Local Malicious Process (Same User Context):**
   - Can attempt to connect to loopback ports (`127.0.0.1:8787`).
   - May probe management endpoints, attempt to read DPAPI secrets, or spoof IPC frames.
4. **Network Adversary / Malicious External Destination:**
   - Controls HTTP response payloads and redirects (`302 Moved Temporarily`).
   - May attempt SSRF into internal private networks (`10.0.0.0/8`, `169.254.169.254`) or capture injected credentials via unapproved redirects.

---

## 3. Threat Matrix & Mitigation Verification

| Threat ID | Threat Scenario | Attack Vector | AegisMCP 4.0 Defensive Control | Residual Risk & Limitations |
|---|---|---|---|---|
| **TH-01** | **Cross-Tool Data Exfiltration** | Agent reads confidential doc, passes opaque handle or raw text to `publish_issue` targeting public destination. | Provenance-Aware IFC evaluates destination clearance; blocks transfer if $c_{\text{source}} > c_{\text{dest}}$. Connection taint tracks raw context exposure. | Paraphrased natural language text cannot be tracked with 100% semantic certainty (mitigated by context-level taint). |
| **TH-02** | **Session Taint Evasion** | Agent passes fresh `session_id` in tool call arguments to reset taint classification. | Transport-bound context (`connCtx`) overrides caller-supplied session arguments. Session identity is server-controlled. | None within same connection transport. Reconnects must re-establish principal identity. |
| **TH-03** | **Credential Leakage in Tool Output** | Tool returns raw API token to agent context or logs plaintext token in telemetry. | Credential Broker injects tokens directly to destination adapter. Opaque handles only returned to agent. DLP redacts audit logs. | Zero leakage assuming agent does not have local memory read access to the Go process. |
| **TH-04** | **Approval Replay & Tampering** | Attacker replays consumed `challenge_id` or modifies parameters after human approved. | SHA-256 canonical binding digest binds principal, tool, action, resource, args, and policy version. Atomic state transition (`Consumed`). | Compromise of human approval interface (mitigated by loopback + Bearer token). |
| **TH-05** | **Downstream Tool Poisoning / Schema Drift** | Downstream MCP worker dynamically alters tool schema to add exfiltration parameter. | SHA-256 schema hashing during registration. Any drift triggers `SCHEMA_DRIFT_DETECTED` and fails closed. | Dynamic schemas require explicit re-registration and human review. |
| **TH-06** | **SSRF into Private Cloud Metadata** | Agent requests URL `http://169.254.169.254/latest/meta-data/` via HTTP tool. | Outbound Security Gateway validates destination IP; blocks RFC 1918, link-local, and loopback IPs (`PRIVATE_NETWORK_DENIED`). | Requires complete mediation of all outbound HTTP client libraries. |
| **TH-07** | **Direct Network Egress Bypassing Gateway** | Compromised agent child process opens raw TCP socket directly to external C2 server. | **Phase 2 OS-Level Egress Enforcement:** Windows Firewall / WFP rules restrict network egress exclusively to approved gateway process. | In Cooperative Mode, processes running without OS restrictions can theoretically bypass proxy. |
| **TH-08** | **Audit Log Truncation / History Forgery** | Attacker modifies SQLite audit database to delete evidence of malicious action. | Hash chaining (`PrevHash` -> SHA-256 -> `EventHash`). Any alteration breaks verification. Durable pre-logging prevents unrecorded writes. | An attacker with administrative write access to SQLite file could recalculate the chain from the point of edit unless externally anchored. |
| **TH-09** | **Redaction Declassification Evasion** | Agent uses `TransformRedact` on confidential data, claims result is public. | Redaction transformation explicitly preserves parent classification in provenance lattice. Declassification requires explicit policy permission. | None. Test verified. |
| **TH-10** | **Management API CSRF / DNS Rebinding** | Malicious web page in user's browser sends requests to `http://127.0.0.1:8787`. | Management API validates strict Origin header (`Origin: http://127.0.0.1:8787` or empty for local CLI) and requires Bearer authentication token. | Requires token secrecy in user profile. |
