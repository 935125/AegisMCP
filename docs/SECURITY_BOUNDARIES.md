# Protection boundaries

Assessment: 3 December 2026. **DEVELOPMENT_BUILD / RELEASE_BLOCKED; ENFORCE_UNVERIFIED.** Current evidence is in [the engineering report](V7_ENGINEERING_REPORT.md).

| Mechanism | Boundary and status |
| --- | --- |
| Gateway / local IPC | Authenticated role tokens, daemon-owned context/workspace, bounded JSON-RPC frames and serialized exposure-sensitive operations |
| Reference monitor | Capability preflight, immutable operation snapshot, managed IFC, DLP, approval binding, durable intent and response processing |
| Broker | Independent final capability/IFC/DLP/approval/credential checks; durable unique reservation before lookup; policy and credential read leases define dispatch-time revocation |
| Local filesystem | OS-rooted reads within a human-reviewed directory; rooted access is not a sandbox for unrelated processes |
| Local SQLite | Existing read-only database, query-only mode, one bounded statement, engine value limits and response limits |
| Credentials | DPAPI encryption at rest, exact human-installed authority and version-bound use; no separately protected broker identity |
| Windows Job Objects | Assignment/lifecycle component tests pass; production worker assignment is unverified; no native network-denial claim |
| Native enforcement | Unavailable: no verified WFP/AppContainer or integrated Linux isolated-worker boundary; activation refuses with ISOLATION_UNAVAILABLE |
| Generic HTTP gateway | Tested component with destination pinning, strict TLS, DLP and checked evidence; not installed as a system proxy or universal egress interceptor |
| Audit / provenance | SQLite durability, local integrity checks, context ownership and classification; no external authenticated checkpoint |

A single daemon serves its configured workspace and shared developer context. An agent cannot acquire a new trusted context by supplying a session ID. Restart keeps the workspace binding and restores Restricted taint. All other IDE tools, shell commands, third-party clients and OS traffic remain outside Broker mediation.

A trusted transformation preserves the join of parent classifications. Declassification is unavailable. Object content can share immutable internal storage without sharing handle identity, owner, classification, expiry or lineage. The 32 MiB unique-content budget and object-count limit remain enforced. Expired state is reclaimed transactionally under admission pressure; live objects are not evicted to make a workload pass.

Policy and credential mutations wait for already admitted bounded operations. Revocation blocks later admissions; it cannot retract a request already transmitted. Broker reservation uniqueness establishes local replay resistance, not exactly-once remote execution. A confirmed execution whose response is withheld must not be retried blindly.

Synthetic operation success does not imply network transmission. The dashboard distinguishes confirmed acquisition/transmission from missing confirmation, and labels unrecorded network protocol/method/wire sizes. No arbitrary TLS interception, equivalent-user memory isolation, full-machine firewall or exact semantic LLM tracking is implemented.

Controlled tests use loopback DNS/HTTP/TLS fixtures. Production rejects private and special-use destinations. Test-only transport injection must not be interpreted as authorizing loopback credentials in production.

Windows runtime directories and newly created role tokens use current-user/SYSTEM access lists. Existing broad-access runtime directories containing tokens are refused without deleting or silently adopting the old credentials. Use fresh private state and rotate previously exposed role credentials; tightening permissions cannot establish that old state was never accessed. Equivalent-user and administrator processes remain outside this protection.

Management/agent bearer tokens persist until explicitly rotated; they have no automatic session expiry. The frontend keeps its token in memory, but closing a tab does not revoke that token. Credential-grant expiry and authorization-context expiry are separate controls.


## V7.2 update

V7.2 AgentVault: complete operation authority remains necessary for trusted retrieval; legacy retrieval APIs now refuse. Hidden input was verified with the compiled CLI in a Windows PTY. Finite-use grants share existing durable reservations as the only counter; policy/capability binding, expiry, credential version and revocation are checked independently. Grant-only revocation preserves ciphertext and waits for admitted dispatch leases. No same-user isolation is claimed. See [AGENTVAULT.md](AGENTVAULT.md).
