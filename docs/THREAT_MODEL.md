# AegisMCP 2.0 — Threat Model (`docs/THREAT_MODEL.md`)

## 1. System Scope and Assets

AegisMCP mediates interactions between untrusted or semi-trusted AI agents (LLM coding assistants, autonomous MCP clients) and sensitive tools, local data objects, external APIs, and third-party MCP workers.

### High-Value Assets
1. **Provider Credentials & API Tokens:** GitHub PATs, enterprise API keys stored in the AegisMCP Credential Vault.
2. **Confidential & Restricted Data Objects:** Local documents, source code secrets, and internal records read into the agent workflow.
3. **Authorization Policy Integrity:** Active capability YAML rules and approval challenge states.
4. **Audit Trail Integrity:** Durable SQLite records of all authorization decisions, intent logs, and provenance graphs.
5. **Host Operating System Resources:** CPU, memory, local network services (`127.0.0.1`), and host filesystem outside authorized scopes.

---

## 2. Adversary Profiles

1. **Prompt-Injected / Compromised AI Agent (Primary Threat):**
   - An agent processing untrusted external content (e.g., an issue body, web page, or README containing indirect prompt injection) attempts to exfiltrate confidential data to an external sink (e.g., public GitHub issue) or escalate privileges.
2. **Malicious or Vulnerable Third-Party MCP Worker:**
   - A community MCP server invoked by the agent attempts to read environment secrets, make unauthorized outbound network connections, or return poisoned payloads.
3. **Cross-Origin Browser Attacker (Localhost CSRF/DNS Rebinding):**
   - A malicious webpage opened in the user's browser attempts to invoke the local AegisMCP Management API (`127.0.0.1:8787`) to approve requests or alter security policies.
4. **Local Same-User Process (Out-of-Boundary Limitation):**
   - A malicious native process already running under the same Windows user account (`intern_ali`). Explicitly documented as outside the user-mode protection boundary unless AegisMCP runs under a separate restricted OS service identity.

---

## 3. Threat Catalog (STRIDE Analysis) & Mitigations

| Threat ID | Category | Threat Description | Mitigation in AegisMCP 2.0 |
|---|---|---|---|
| **T-01** | **Exfiltration (Information Disclosure)** | Agent reads a `confidential` document and embeds its contents or derived summary into a public `github:issue.create` call. | **Provenance-Aware IFC (`internal/provenance`):** Data objects are tracked via opaque handles (`data_*`) in a DAG. Combining or transforming objects inherits the highest classification (`max`). Exporting `confidential`/`restricted` objects to a `public` destination fails closed with `DATA_FLOW_DENIED` before credential retrieval. |
| **T-02** | **Raw Text Exfiltration / Bypassing Handles** | Agent extracts raw secret/token text and passes it directly as an unstructured string argument rather than a handle. | **Deterministic DLP Engine (`internal/scanner`):** Scans all outbound string/JSON arguments, headers, and query params for registered vault secrets, known token patterns (GitHub, AWS, PEM), bounded Base64/URL encodings, and high-entropy tokens. Also marks raw sensitive model exposure with context taint restrictions. |
| **T-03** | **Credential Theft via Tool or Env** | Agent or worker tries to read API tokens from environment variables, CLI arguments, or MCP responses. | **Credential Isolation (`internal/vault`, `internal/broker`):** Credentials reside exclusively in DPAPI/Vault storage. Workers receive a sanitized environment. Only the in-process Trusted Broker attaches credentials to fixed-origin TLS requests after independent authorization re-verification. |
| **T-04** | **Self-Approval / Replay Attack** | Agent calls an approval tool itself, modifies arguments after human approval, or replays a previously approved token. | **Request-Bound Human Approval (`internal/approval`):** No MCP tool exists to grant approvals. Approvals are cryptographically bound (SHA-256) to principal, context, tool, action, normalized resource, canonical arguments, provenance object hashes, policy version, expiry, and a one-time atomic nonce. |
| **T-05** | **SSRF & Arbitrary Destination Abuse** | Agent supplies a custom URL (`http://127.0.0.1:8787/api/...` or `http://169.254.169.254`) or uses HTTP redirects to leak Bearer tokens to an attacker host. | **Fixed-Origin & SSRF Guard (`internal/broker`):** Providers use hardcoded base origins. Outbound validator blocks loopback, RFC1918 private, link-local, and reserved IPs for external targets, pins resolved IPs at dial time, and disables automatic credential-bearing HTTP redirects. |
| **T-06** | **Classification Downgrade / Forgery** | Agent sends `"classification": "public"` in tool arguments or tries to access another session's data handle. | **Untrusted Input Boundary:** Agent-supplied classification claims are ignored. Provenance handles validate `owner_context` and expiry; only explicit human-authorized declassification rules can lower classification. |
| **T-07** | **Denial of Service (Resource Exhaustion)** | Oversized MCP JSON payloads, zip/base64 bombs in DLP scanner, or runaway worker processes. | **Resource Governance:** Strict max MCP message size (1 MiB default), bounded Base64/URL decode depth (max 2 levels) and byte limits, scanner timeouts, token-bucket rate limits per capability, and worker execution timeouts. |
| **T-08** | **Local Management API CSRF / Unauthorized Access** | Malicious website sends `POST /api/v1/policies` or `/approve` to `127.0.0.1`. | **Loopback Authentication & Origin Guard (`internal/management`):** Requires cryptographic Bearer management token, enforces strict `Origin` allowlist, rejects cross-site mutations, and sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and CSP headers. |
| **T-09** | **Silent Security Degradation** | System requested to run in `Enforce` mode when Docker is stopped/missing silently falls back to unisolated execution. | **Fail-Closed Mode Verification (`internal/isolation`):** If `Enforce` mode is configured and container isolation cannot be verified, AegisMCP refuses to start or execute workers, returning `ISOLATION_UNAVAILABLE`. |
| **T-10** | **Audit Suppression or Tampering** | Critical write proceeds when audit database fails, or attacker deletes a middle row from SQLite `audit_events`. | **Fail-Closed Auditing & Hash Chain (`internal/telemetry`):** Protected mutations log an intent record before execution and fail closed (`AUDIT_UNAVAILABLE`) if durable storage is broken. Each record hashes `SHA256(prev_hash || canonical_record)`. |
