# AegisMCP 4.0 — OS Network Enforcement & Security Gateway (`docs/V4_ENFORCEMENT_MODEL.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Network Enforcement Modes

AegisMCP 4.0 implements two explicit operational modes:

### Cooperative Mode (Default)
- **Application-Layer Forward Proxy:** Outbound HTTP/HTTPS requests from AI agents and tools are routed through the local gateway (`127.0.0.1:8888`).
- **Complete Pipeline Mediation:** Capability checks, DLP inspection, destination allowlisting, and provenance IFC clearance are executed on every mediated request.
- **Limitation Disclosure:** Unrestricted processes running in user space can theoretically open direct raw TCP sockets bypassing the proxy port.

### Enforced Mode (OS-Backed)
- **Windows Platform Enforcement:** Leverages Windows Filtering Platform (WFP) and Windows Firewall API when run with elevated Administrator privileges.
- **Process Supervision:** Windows Job Objects bind child worker processes, enforcing resource limits and preventing rogue orphaned processes.
- **Honest Fail-Closed Invariant:** If Enforced mode is requested without Administrator privileges, the runtime refuses activation with `ENFORCEMENT_UNAVAILABLE`. It *never* silently downgrades or fakes isolation.

---

## 2. 9-Step Outbound Network Pipeline

Every outbound HTTP/HTTPS request mediated by `internal/netgateway` is evaluated through the following deterministic pipeline:

```
┌────────────────────────────────────────────────────────┐
│ 1. Authenticated Source Check                          │  -> IDENTITY_UNVERIFIED
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 2. Destination Validation & Private IP Blocking        │  -> PRIVATE_NETWORK_DENIED, DESTINATION_DENIED
│    - Resolves DNS; checks RFC 1918, 169.254.169.254,   │
│      loopback, link-local, and IPv6 equivalents.       │
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 3. Capability Authorization                            │  -> CAPABILITY_DENIED, DEFAULT_DENY
│    - Verifies method, path, and provider permissions.  │
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 4. Information Flow & Context Taint Evaluation         │  -> IFC_VIOLATION
│    - Verifies session taint does not exceed clearance  │
│      of the target destination.                        │
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 5. Payload Inspection (Deterministic DLP)              │  -> DLP_VIOLATION
│    - Bounded scan of request body for credentials/keys.│
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 6. Durable Intent Pre-Logging                          │  -> AUDIT_UNAVAILABLE
│    - Writes execution intent to SQLite prior to call.  │
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 7. Upstream TLS Handshake & Execution                  │  -> UPSTREAM_TLS_INVALID
│    - Strictly verifies upstream TLS certificate.       │
│    - Revalidates redirects (301/302) to prevent SSRF.  │
└───────────────────────────┬────────────────────────────┘
                            ▼
┌────────────────────────────────────────────────────────┐
│ 8. Outcome Reconciliation                              │
│    - Reconciles execution intent with HTTP status code.│
└────────────────────────────────────────────────────────┘
```
