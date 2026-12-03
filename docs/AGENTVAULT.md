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
| Hidden console input | IMPLEMENTED_AND_VERIFIED | Bounded Windows ReadConsole disables/restores echo; compiled CLI exercised in a Windows PTY with a documented nonfunctional fixture: exit 0, stored, no credential echo. This is not an IDE workflow test |
| Credential versioning / local revocation | IMPLEMENTED_AND_VERIFIED | Existing Set/Remove, full version-bound resolution, offline rotation/revocation restart test; remote provider revocation unsupported |
| Full authority for retrieval | IMPLEMENTED_AND_VERIFIED | ResolveForUse remains trusted path; legacy ResolveSecret/ResolveAuthorized/ResolveAuthorizedVersion always refuse, with zero-resolution regression. Explicit security breaking change |
| Exact approval / single-use reservation | IMPLEMENTED_AND_VERIFIED | Existing exact bindings and atomic reservation, durable restart/replay tests; no parallel consumption counter |
| Short-lived single-dispatch authority inventory | IMPLEMENTED_AND_VERIFIED | Authenticated GET /api/v1/agentvault/authorities reads existing immutable reservations; workspace filtered, at most 100 recent rows, remaining uses zero |
| Human-installed finite-use grants | IMPLEMENTED_AND_VERIFIED | Existing vault Authority gains a random grant ID and immutable limit, default 1 for human administration; explicit 0 means unlimited until expiry. The existing reservation transaction is the only usage counter. 25 concurrent attempts against a two-use grant yield exactly two resolutions/dispatches. Exhaustion survives rotation and audit-store restart; grant-only revocation preserves encrypted storage |
| Policy/capability binding | IMPLEMENTED_AND_VERIFIED | Human installation binds the current policy version; optional exact capability selection is independently checked. Obsolete policy or wrong capability denies before lookup/dispatch. Human renewal installs a new grant/version. Older policy-unbound authorities remain readable as metadata but cannot retrieve credentials until human renewal; no unbound execution bypass |
| Credential alias/workspace/origin restrictions | PARTIALLY_IMPLEMENTED | Vault authority binds actual alias/version/context/workspace/tool/origin/resources; policy schema does not yet support every requested credential-specific constraint |
| Credential type / credential expiration / pending rotations | PARTIALLY_IMPLEMENTED | Provider/action scope, credential version, authority expiration and last use recorded. Dedicated credential-type/expiry fields and pending rotation jobs are absent; UI does not invent them |
| Typed GitHub and mock providers | IMPLEMENTED_AND_VERIFIED | Existing five GitHub operations and mock adapter retained; controlled TLS/provider and MCP tests; no live provider credential probes |
| Network destination controls | IMPLEMENTED_AND_VERIFIED | Existing fixed origins, pinning, private-IP checks, strict TLS and redirect refusal; controlled DNS/TLS tests. No generic credential-bearing proxy |
| Management/agent token expiration | PARTIALLY_IMPLEMENTED | Authorization contexts and credential grants expire; persistent role bearer tokens still lack automatic expiry. This limitation remains open |
| Credential inventory / authority activity UI | IMPLEMENTED_AND_VERIFIED | Existing VaultView/API show real versions, workspace/origin, scope, expiry, revocation tombstones, finite grant usage and consumed authorities. Metadata is bounded and inspected before output; registered-secret reflection regression denies with zero resolutions. Official SDK/browser evidence and remaining UI limits are in the consolidated report |
| Complete credential lifecycle/activity UI | PARTIALLY_IMPLEMENTED | Actual current state, grant revoke and consumed execution records are shown; separate Live Events, Network Inspector and graph remain available. A complete rotation/event timeline, all requested lifecycle metrics and credential-expiry/type data are absent |
| Complete proposed CLI and discovery interfaces | PARTIALLY_IMPLEMENTED | Existing set/list/authorize, new rotate/revoke and grants list/revoke perform real operations. No separate binary or placeholder commands. All suggested inspect/status/add/remove aliases, aggregate capability discovery and operation-status tools are not implemented |
| Durable audit / restart / migration | IMPLEMENTED_AND_VERIFIED | Existing audit/reservation rows reused; an idempotent JSON expression index and schema-migration record accelerate grant counts. An older copied schema is reopened/migrated with audit integrity and exhausted quota preserved. No competing database/counter, power-loss certification or online backup claim |
| DLP race/deadline separation | IMPLEMENTED_AND_VERIFIED | Original maximum-payload functional assertions retain full inspection using package-private clock injection. Deterministic expiration regression verifies fail-closed deadline behavior. Build/Test scripts independently run original 1 MiB/100 ms wall-clock benchmark without race instrumentation |
| DLP fragments / new evaluation | PARTIALLY_IMPLEMENTED | New 300-sample versioned self-authored protocol, three partitions, hashes, separate confirmed/blocking metrics, Wilson intervals and timing/allocation measurements. No external independence or perfect fragment detection claim |
| Research A-F comparative baselines | NOT_IMPLEMENTED | Existing component research retained; complete newly measured AgentVault comparative workloads remain open |
| Complete formal credential-lifecycle model | PARTIALLY_IMPLEMENTED | Existing 12-state bounded Go model and actual concurrent/restart/lease regressions pass. Independent TLA+/Alloy execution and a complete formal model of all new grant/quota/crash states remain open |
| Native Windows isolation | UNSUPPORTED | Enforce activation still refuses; Job Objects are process supervision, not network filtering |
| Actual Antigravity IDE use | BLOCKED | Installed IDE identified; manual interaction/evidence required; SDK interoperability cannot close this gate |
| Historical secrets / publication | BLOCKED | Twelve old published-history candidates remain unresolved; no suppression, remote validity probe, history rewrite or push |

## Human CLI

The existing `aegis vault` namespace remains supported. `aegis agentvault` uses the same implementation:

```powershell
.\bin\aegis.exe agentvault set --config <file> <alias> <provider> <scope>
.\bin\aegis.exe agentvault authorize --config <file> --tool <tool> --origin <origin> --resource <resource> <alias>
.\bin\aegis.exe agentvault authorize --config <file> --tool <tool> --origin <origin> --resource <resource> --max-uses 2 --capability <capability-id> <alias>
.\bin\aegis.exe agentvault grants list --config <file>
.\bin\aegis.exe agentvault grants revoke --config <file> <grant-id>
.\bin\aegis.exe agentvault rotate --config <file> <alias> <provider> <unchanged-scope>
.\bin\aegis.exe agentvault revoke --config <file> <alias>
```

Set/rotate/revoke require the daemon stopped. Set and rotate use hidden input on a real Windows console or bounded redirected stdin. Never use credential values as arguments. Authorize uses authenticated human management while the daemon runs. Rotation preserves an existing unexpired authority only for unchanged provider/scope; old version-bound execution and approvals remain invalid. Revocation removes local encrypted material and retains a versioned tombstone; provider-side revocation is not implied.

Management inventory is metadata only. `/api/v1/agentvault/grants` shows at most 100 current workspace grants and their actual durable reservation counts; remaining `null` means unlimited until expiry. Grant IDs are identifiers, not bearer credentials. The separate authority rows describe already-consumed exact operation reservations, each with zero remaining uses. The provider context cannot outlive the grant deadline. Each reservation binds canonical arguments, resource, scope, provider method/path/origin, approval, current policy/capability and credential version. Rotation invalidates earlier version-bound operations without replenishing the parent grant's budget. Grant revocation waits for admitted credential dispatch leases, clears authority, and preserves ciphertext. Credential revocation retains a tombstone. Neither retracts transmitted work. Pending approvals remain ephemeral; consumed reservations are durable. Equivalent-user native processes and malicious administrators remain outside DPAPI/application role separation.

Ordinary demo mode remains ephemeral. Explicit `demo.persist_credentials: true` requires demo mode and a dedicated mock-only vault; it exercises the same Windows DPAPI implementation. It refuses unrelated provider credentials and never recreates rotated or revoked authority on restart. This controlled fixture does not validate live GitHub credentials. Administrative role bearer expiry, the complete credential-specific capability-policy schema, full requested lifecycle metadata/commands and external A-F comparative research remain unfinished; existing unsupported policy constraints continue to refuse activation.

## Reproduction

Run scripts/Test-Aegis.ps1 and Build-Aegis.ps1. Both run the original wall-clock benchmark separately from functional tests. Native Windows race testing uses Go 1.27.4 and portable LLVM-MinGW 20261202, checksum verified against the official release metadata. Configure CGO_ENABLED=1 and CC to its clang.exe, with that bin directory on process PATH, then run `go test -race -count=1 ./...`. CI adds the same pinned archive/checksum; remote CI execution must not be inferred from local results.

Run the frozen protocol with `go test -count=1 -v -run TestAgentVaultV72Evaluation ./test/research` and optionally AEGIS_AV72_EVALUATION_OUTPUT pointing to an ignored result JSON. Payload hashes in test/research/testdata/agentvault-v72.sha256 are immutable. Families overlap and are not externally authored; intervals are descriptive synthetic-binomial summaries, not evidence of production generalization. URL escaping can be a no-op on this mock alphabet; UUID/source fixtures repeat across partitions. Complete detection, heuristic suspicion, unsupported-content denial and IFC prevention are reported separately. Timing reports percentiles of sample batch means (at least 10 ms per sample), because individual small calls fell below the host timer resolution; these are not per-call tail latencies. Allocations/throughput include repetitions and setup. The earlier 22-case corpus is retained unchanged.

The previous shutdown failure now has a concrete regression: incomplete HTTP headers held StateNew connections until the shutdown deadline. Owned idle/unstarted connections close at shutdown; active operations retain cancellation and graceful draining. Five lifecycle/end-to-end repetitions pass. No timeout increase was used.
