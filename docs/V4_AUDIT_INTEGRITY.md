# AegisMCP 4.0 — Tamper-Evident Audit & Counterfactual Replay (`docs/V4_AUDIT_INTEGRITY.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Hash-Chained SQLite Telemetry

AegisMCP 4.0 enforces tamper-evident audit logging using modern pure-Go SQLite (`modernc.org/sqlite`) and cryptographic SHA-256 hash chaining:

$$H_0 = \text{SHA-256}(\emptyset) \quad (\text{Genesis Hash})$$
$$H_i = \text{SHA-256}(\text{CanonicalEvent}(E_i) \parallel H_{i-1})$$

### Pre-Logging & Crash Recovery
1. **Durable Intent Pre-Logging (`RecordIntent`):**
   Before any tool call or network operation is dispatched, a pre-write intent record is persisted in SQLite with status `PENDING`.
2. **Outcome Reconciliation (`ReconcileOutcome`):**
   Upon successful execution, the intent status transitions to `COMPLETED` and the final decision event is hash-chained.
3. **Crash Recovery Reconciliation (`ReconcilePendingIntents`):**
   Upon restart after an ungraceful shutdown or crash, AegisMCP queries for orphaned `PENDING` intents and automatically transitions them to `INDETERMINATE`, appending a `CRASH_RECONCILED` audit event without breaking chain integrity.

---

## 2. Counterfactual Policy Replay

The Replay Engine (`internal/replay`) allows security administrators to simulate the impact of candidate policies against historical real-world traffic:

```
Historical Audit Events ──► [ Replay Engine ] ◄── Candidate Policy File
                                    │
                                    ▼
                         [ Replay Report / Diff ]
                         - Total Events Evaluated
                         - Unchanged Decisions
                         - Denied -> Allowed
                         - Allowed -> Denied (Workflow Disruption)
                         - Indeterminate (Missing redacted inputs)
```

### Safety Invariants
1. **Side-Effect-Free:** Replay evaluates authorization rules only. It *never* executes tools, reaches network endpoints, or accesses live secrets.
2. **Deterministic Simulation:** Evaluates against the exact historical principal, tool, action, and resource.
