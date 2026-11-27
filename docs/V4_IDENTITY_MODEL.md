# AegisMCP 4.0 — Trusted Identity & Session Model (`docs/V4_IDENTITY_MODEL.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Identity Hierarchy & Separation of Concerns

AegisMCP 4.0 strictly distinguishes **Logical Identity** (claimed by agent prompts or software) from **Verified OS Process Identity** (derived from the host operating system):

```
┌────────────────────────────────────────────────────────┐
│                   RuntimeIdentity                      │
│                                                        │
│  Logical Layer:                                        │
│  - AgentID: "antigravity", "claude-code", "cursor"     │
│  - AgentInstanceID: Unique invocation token            │
│  - TransportID: "stdio", "http-sse", "loopback-ipc"    │
│  - WorkerID: Downstream worker namespace prefix        │
│  - CapabilityID: Policy grant ID                       │
│  - WorkspaceID: Absolute directory path / SHA-256      │
│  - ExecutionID: Unique per-call transaction ID         │
│  - PolicyVersion: Active policy integer                │
│                                                        │
│  Verified OS Layer (ProcessIdentity):                  │
│  - PID: Process ID from os.Getpid()                   │
│  - PPID: Parent Process ID from os.Getppid()           │
│  - ExecutablePath: Validated path on host              │
│  - ExecutableHash: SHA-256 of the running binary       │
│  - IntegrityLevel: Windows integrity level / token     │
└────────────────────────────────────────────────────────┘
```

---

## 2. Session Lifecycle & State Machine

```
                    ┌────────────────────────┐
                    │     CreateSession      │
                    └───────────┬────────────┘
                                │
                                ▼
                       ┌─────────────────┐
         ┌────────────►│  SessionActive  │◄────────────┐
         │             └────────┬────────┘             │
         │                      │                      │
   ResumeSession                │                      │
(Taint Preserved)        time.Now > Expiry        sm.Revoke()
         │                      │                      │
         │                      ▼                      ▼
         │             ┌─────────────────┐    ┌─────────────────┐
         └─────────────┤ SessionExpired  │    │ SessionRevoked  │
       (Fails Closed)  └─────────────────┘    └─────────────────┘
                                                (Permanent Deny)
```

### Invariants Verified by Tests (`internal/identity/session_test.go`)
1. **Server-Controlled Generation:** Session IDs (`ses_<32-hex>`) are generated using cryptographically secure random bytes (`crypto/rand`). Callers cannot invent or choose session IDs.
2. **Reconnect Taint Survival:** When an agent reconnects, `ResumeSession` verifies that `Principal.ID` and `WorkspaceID` match the originating session. If valid, the continuing context retains its accumulated taint classification (e.g. `ClassConfidential`).
3. **Cross-Principal Rejection:** Attempting to resume a session under a different principal is rejected with `SECURITY_VIOLATION`.
4. **Cross-Workspace Rejection:** Attempting to resume a session from a different workspace directory is rejected with `SECURITY_VIOLATION`.
5. **Immediate Revocation Invalidation:** Once revoked via `Revoke(sessionID, reason)`, all subsequent operations fail closed with `SESSION_REVOKED`.
