# AegisMCP 4.0 — Non-Negotiable Security Invariants (`docs/V4_SECURITY_INVARIANTS.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## Non-Negotiable Security Invariants

1. **Default Deny & Fail Closed:**
   - Every policy evaluation, provenance transfer check, DLP scan, approval consumption, and network egress check MUST fail closed.
   - Any unmapped tool, invalid context, or unparseable input evaluates to `DEFAULT_DENY`.

2. **Stdio Protocol Separation:**
   - When running `aegis serve --transport stdio`, standard output (`os.Stdout`) is exclusively reserved for valid MCP JSON-RPC 2.0 frames.
   - Diagnostic messages, startup banners, error traces, and operational logs MUST write to standard error (`os.Stderr`).

3. **Zero Credential Exposure:**
   - Secret values stored in `internal/vault` are encrypted via Windows DPAPI and are NEVER logged, printed, returned via tool responses, or passed in environment variables.
   - Agents receive opaque handles (`aegis_vault_*`). Credentials are injected directly into authorized upstream requests only after destination matching succeeds.

4. **Monotonic Information Flow Propagation:**
   - For all derived objects:
     $$c(\text{derived}) = \bigsqcup_{i=1}^k c(\text{parent}_i) = \max_{i=1}^k c(\text{parent}_i)$$
   - Redaction and summarization NEVER lower classification without explicit, auditable declassification.

5. **Server-Controlled Identity & Taint Continuity:**
   - Caller-supplied `session_id` arguments cannot reset or downgrade context taint.
   - Sessions are cryptographically random (`ses_<32-hex>`), server-controlled, and support reconnect taint survival while strictly rejecting cross-principal or cross-workspace reuse.

6. **No Self-Approval Invariant:**
   - No MCP tool exists allowing an agent to approve an approval challenge. Approvals belong exclusively to authenticated human management interfaces (`127.0.0.1:8787` and CLI `aegis approve`).

7. **Schema Drift Fail-Closed:**
   - Downstream MCP workers register schemas hashed with SHA-256. If a worker mutates its schema dynamically, AegisMCP fails closed with `SCHEMA_DRIFT_DETECTED`.

8. **Private Network Egress Denial:**
   - Outbound gateway queries resolve DNS and deny access to RFC 1918, link-local, loopback, and cloud metadata (`169.254.169.254`) IPs (`PRIVATE_NETWORK_DENIED`).
   - Redirects (`301`/`302`) are revalidated to prevent SSRF bypasses.

9. **Durable Pre-Logging & Tamper Evidence:**
   - Every mutation records a durable `PENDING` execution intent prior to dispatch.
   - All audit events are hash-chained from genesis using SHA-256. Tampering with any historical field breaks chain verification.

10. **Honest Execution & Isolation Reporting:**
    - If OS-backed network isolation is unavailable, the runtime reports `ENFORCEMENT_UNAVAILABLE` honestly and operates in Cooperative mode. It never falsifies isolation guarantees.
