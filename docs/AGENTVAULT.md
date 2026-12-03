# AgentVault integration

AgentVault is the credential security subsystem in the existing AegisMCP process. It reuses internal/vault, broker, approval, policy, identity, destination, telemetry, pipeline and provenance. There is no new daemon, Go module, frontend or audit database. The partial D:\AgentVault scaffold created under an earlier superseded request is unused and was not modified during V7.2.

## Production call graph

MCP stdio bridge authenticates with agent-role material, then the daemon owns principal/context/workspace. Gateway constructs the typed operation. ReferenceMonitor performs capability preflight, IFC, exposure and DLP; the trusted service selects broker delegation. Broker independently verifies current policy, managed-object clearance, DLP, exact approval and credential authority. Existing ReserveExecution atomically persists immutable binding and intent. ResolveForUse retrieves only after those controls. HoldUse defines the credential revocation lease before typed provider dispatch. Responses are inspected and classified before return; audit/graph reconcile actual effects. Policy preflight does not consume the final execution rate budget.

```mermaid
flowchart LR
    A[Agent] --> B[Authenticated gateway] --> C[Policy / IFC / DLP / exact approval]
    C --> D[AgentVault broker / authority] --> E[Durable reservation and intent]
    E --> F[Version-bound vault resolution] --> G[Typed provider]
    G --> H[Response inspection / managed provenance]
    E -.-> I[Existing audit and graph]
    G -.-> I
    I --> J[Unified dashboard]
```

## Consolidated requirement inventory and backlog

| Requirement | Classification | Implementation / evidence / remaining work |
| --- | --- | --- |
| Unified runtime and mediation | IMPLEMENTED_AND_VERIFIED | Existing gateway/monitor/broker; authority, canary, adversarial and counted MCP regressions preserved |
| DPAPI production storage | IMPLEMENTED_AND_VERIFIED | Existing CurrentUser DPAPI retained; private directory/file validation, synced temporary replacement, positive DPAPI tests and exposed-index refusal |
| Independent administrative provisioning | IMPLEMENTED_AND_VERIFIED | Offline CLI requires owned state lock; redirected synthetic provisioning tested; no MCP provisioning tool |
| Hidden console input | IMPLEMENTED_UNVERIFIED | Windows console echo disabled/restored around bounded ReadConsole; compiles and redirected input tests pass; interactive console exercise remains manual |
| Credential versioning / local revocation | IMPLEMENTED_AND_VERIFIED | Existing Set/Remove, full version-bound resolution, offline rotation/revocation restart test; remote provider revocation unsupported |
| Full authority for retrieval | IMPLEMENTED_AND_VERIFIED | ResolveForUse remains trusted path; legacy ResolveSecret/ResolveAuthorized/ResolveAuthorizedVersion always refuse, with zero-resolution regression. Explicit security breaking change |
| Exact approval / single-use reservation | IMPLEMENTED_AND_VERIFIED | Existing exact bindings and atomic reservation, durable restart/replay tests; no parallel consumption counter |
| Short-lived single-dispatch authority inventory | IMPLEMENTED_AND_VERIFIED | Authenticated GET /api/v1/agentvault/authorities reads existing immutable reservations; workspace filtered, at most 100 recent rows, remaining uses zero |
| Independently issued reusable grants / configurable max uses | PARTIALLY_IMPLEMENTED | Broker grants one dispatch through consumed reservations. No separate grant issuance/revocation registry or configurable multi-use authority. Unsupported production capability constraints still refuse activation |
| Credential alias/workspace/origin restrictions | PARTIALLY_IMPLEMENTED | Vault authority binds actual alias/version/context/workspace/tool/origin/resources; policy schema does not yet support every requested credential-specific constraint |
| Credential type / credential expiration / pending rotations | PARTIALLY_IMPLEMENTED | Provider/action scope, credential version, authority expiration and last use recorded. Dedicated credential-type/expiry fields and pending rotation jobs are absent; UI does not invent them |
| Typed GitHub and mock providers | IMPLEMENTED_AND_VERIFIED | Existing five GitHub operations and mock adapter retained; controlled TLS/provider and MCP tests; no live provider credential probes |
| Network destination controls | IMPLEMENTED_AND_VERIFIED | Existing fixed origins, pinning, private-IP checks, strict TLS and redirect refusal; controlled DNS/TLS tests. No generic credential-bearing proxy |
| Management/agent token expiration | PARTIALLY_IMPLEMENTED | Authorization contexts and credential grants expire; persistent role bearer tokens still lack automatic expiry. This limitation remains open |
| Credential inventory / authority activity UI | IMPLEMENTED_UNVERIFIED | Existing VaultView and API extended with real versions, workspace/origin, scope, expiry, revocation tombstones and consumed authorities. Build passes; final browser evidence recorded in consolidated report |
| Durable audit / restart / migration | IMPLEMENTED_AND_VERIFIED | Existing audit and reservation tables reused without schema changes; authority inventory survives restart and cannot replay. No assertion of power-loss or online backup certification |
| DLP race/deadline separation | IMPLEMENTED_AND_VERIFIED | Original maximum-payload functional assertions retain full inspection using package-private clock injection. Deterministic expiration regression verifies fail-closed deadline behavior. Build/Test scripts independently run original 1 MiB/100 ms wall-clock benchmark without race instrumentation |
| DLP fragments / new evaluation | PARTIALLY_IMPLEMENTED | New 300-sample versioned self-authored protocol, three partitions, hashes, separate confirmed/blocking metrics, Wilson intervals and timing/allocation measurements. No external independence or perfect fragment detection claim |
| Research A-F comparative baselines | NOT_IMPLEMENTED | Existing component research retained; complete newly measured AgentVault comparative workloads remain open |
| Native Windows isolation | UNSUPPORTED | Enforce activation still refuses; Job Objects are process supervision, not network filtering |
| Actual Antigravity IDE use | BLOCKED | Installed IDE identified; manual interaction/evidence required; SDK interoperability cannot close this gate |
| Historical secrets / publication | BLOCKED | Twelve old published-history candidates remain unresolved; no suppression, remote validity probe, history rewrite or push |

## Human CLI

The existing `aegis vault` namespace remains supported. `aegis agentvault` uses the same implementation:

```powershell
.\bin\aegis.exe agentvault set --config <file> <alias> <provider> <scope>
.\bin\aegis.exe agentvault authorize --config <file> --tool <tool> --origin <origin> --resource <resource> <alias>
.\bin\aegis.exe agentvault rotate --config <file> <alias> <provider> <unchanged-scope>
.\bin\aegis.exe agentvault revoke --config <file> <alias>
```

Set/rotate/revoke require the daemon stopped. Set and rotate use hidden input on a real Windows console or bounded redirected stdin. Never use credential values as arguments. Authorize uses authenticated human management while the daemon runs. Rotation preserves an existing unexpired authority only for unchanged provider/scope; old version-bound execution and approvals remain invalid. Revocation removes local encrypted material and retains a versioned tombstone; provider-side revocation is not implied.

Management inventory is metadata only. Its authority rows describe already-consumed reservations, not reusable bearer grants; knowing a row ID cannot grant use. Revocation blocks later admissions after documented policy/credential leases and cannot retract transmitted work. Pending approvals remain ephemeral; consumed reservations are durable. Equivalent-user native processes and malicious administrators remain outside DPAPI/application role separation.

## Reproduction

Run scripts/Test-Aegis.ps1 and Build-Aegis.ps1. Both run the original wall-clock benchmark separately from functional tests. Native Windows race testing uses Go 1.27.4 and portable LLVM-MinGW 20261202, checksum verified against the official release metadata. Configure CGO_ENABLED=1 and CC to its clang.exe, with that bin directory on process PATH, then run `go test -race -count=1 ./...`. CI adds the same pinned archive/checksum; remote CI execution must not be inferred from local results.

Run the frozen protocol with `go test -count=1 -v -run TestAgentVaultV72Evaluation ./test/research` and optionally AEGIS_AV72_EVALUATION_OUTPUT pointing to an ignored result JSON. Payload hashes in test/research/testdata/agentvault-v72.sha256 are immutable. Families overlap and are not externally authored; intervals are descriptive synthetic-binomial summaries, not evidence of production generalization. Complete detection, heuristic suspicion, unsupported-content denial and IFC prevention are reported separately. The earlier 22-case corpus is retained unchanged.

The previous shutdown failure now has a concrete regression: incomplete HTTP headers held StateNew connections until the shutdown deadline. Owned idle/unstarted connections close at shutdown; active operations retain cancellation and graceful draining. Five lifecycle/end-to-end repetitions pass. No timeout increase was used.
