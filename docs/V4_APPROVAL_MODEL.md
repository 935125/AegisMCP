# AegisMCP 4.0 — Human-in-the-Loop Approval Lifecycle (`docs/V4_APPROVAL_MODEL.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Request-Bound Cryptographic Challenge Design

A human approval challenge in AegisMCP 4.0 is not a generic prompt; it is cryptographically bound to the canonical execution parameters:

$$\text{BindingDigest} = \text{SHA-256}(\text{CanonicalJSON}(\text{Principal}, \text{ContextID}, \text{Tool}, \text{Provider}, \text{Action}, \text{Resource}, \text{CanonArgs}, \text{Objects}, \text{PolicyVersion}, \text{Nonce}))$$

### State Machine Lifecycle
```
                             ┌───────────────────┐
                             │   CreateChallenge │
                             └─────────┬─────────┘
                                       │
                                       ▼
                              ┌─────────────────┐
                 ┌───────────►│  StatusPending  │────────────┐
                 │            └────────┬────────┘            │
                 │                     │                     │
          time.Now > Expiry         Approve()              Deny()
                 │                     │                     │
                 ▼                     ▼                     ▼
        ┌─────────────────┐   ┌─────────────────┐   ┌─────────────────┐
        │  StatusExpired  │   │ StatusApproved  │   │  StatusDenied   │
        └─────────────────┘   └────────┬────────┘   └─────────────────┘
                                       │
                                 ConsumeBound()
                                       │
                                       ▼
                              ┌─────────────────┐
                              │ StatusConsumed  │
                              └─────────────────┘
                              (One-Time Burned)
```

---

## 2. Security Invariants Verified by Tests

1. **No Self-Approval Invariant:** No MCP tool exists allowing an agent to approve a challenge. Approvals belong exclusively to the authenticated Management API (`internal/management`) and human CLI (`aegis approve <id>`).
2. **Atomic One-Time Consumption:** Calling `ConsumeBound` transitions the challenge status to `StatusConsumed`. Replay attempts fail closed.
3. **Mismatched Argument Rejection:** If an agent alters a single argument byte or resource target after approval, `ConsumeBound` detects the digest mismatch using `subtle.ConstantTimeCompare` and fails closed.
4. **Denial with Audit Reason:** Denying a challenge records the denial timestamp and human reason.
5. **Capacity Pruning:** Consumed or expired challenges are safely pruned under bounded capacity constraints, preventing memory exhaustion attacks while preserving audit integrity.
