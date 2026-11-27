# AegisMCP 4.0 — Credential Broker 2.0 & Windows DPAPI Vault (`docs/V4_CREDENTIAL_BROKER.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Zero Credential Exposure Architecture

AI agents are *never* granted access to raw credentials (API tokens, private keys, SSH keys). Instead, AegisMCP 4.0 implements a **Trusted Broker Execution Boundary**:

```
Agent Context (LLM)                  AegisMCP Broker               External SaaS API
      │                                    │                              │
      │ 1. Request(handle="aegis_vault_gh")│                              │
      ├───────────────────────────────────►│                              │
      │                                    │ 2. Verify Capability         │
      │                                    │ 3. Verify IFC Flow Clearance │
      │                                    │ 4. Verify Approval           │
      │                                    │ 5. Validate Destination Host │
      │                                    │ 6. Resolve DPAPI Secret      │
      │                                    │ 7. Inject Authorization: Bearer
      │                                    ├─────────────────────────────►│
      │                                    │                              │
      │                                    │ 8. Upstream HTTP Response    │
      │                                    │◄─────────────────────────────┤
      │ 9. Return Sanitized Result         │                              │
      │◄───────────────────────────────────┤                              │
```

---

## 2. Opaque Credential References & Destination Binding

1. **Opaque Handles:** Agents reference secrets via aliases: `aegis_vault_github`, `aegis_vault_slack`.
2. **Scope Enforcement:** Each stored credential defines a strict destination scope (e.g. `api.github.com`).
3. **Scope Mismatch Rejection:** If an agent attempts to pass `aegis_vault_github` to a tool targeting `unauthorized-destination.com`, resolution fails closed with `CREDENTIAL_SCOPE_MISMATCH`.
4. **Credential Rotation & Revocation:**
   - Secrets can be rotated via `Rotate(alias, newSecret)`.
   - Compromised credentials can be permanently invalidated via `Revoke(alias, reason)`. Any future attempt to resolve a revoked handle fails closed with `CREDENTIAL_REVOKED`.
5. **DLP Pre-Enrollment:** All vaulted secrets are enrolled in the deterministic DLP scanner at startup and rotation so that any accidental presence in request payloads or tool returns is caught and blocked immediately.
