# AegisMCP V6 final security closure

30 November 2026. **DEVELOPMENT_BUILD / RELEASE_BLOCKED. Final release decision: NO-GO.**

The supported Windows Broker candidate closes the principal/workspace credential-authority and durable approval-reservation defects described below. Ordinary tests pass, and controlled MCP/TLS and browser workflows execute. Historical secret findings, unavailable race evidence, DLP misses, large-message availability, and deployment/governance limits still prevent a production release. This report supersedes current-status claims in the earlier continuation report; it does not certify universal mediation.

## Baseline and preservation

The actual checkout is `D:\AegisMCP`, branch `main`, HEAD `fb5279be41cb0f947f272bd32472b50722d59456`. The fetched `origin/main` is `bf8016d297fbb85f9f0bd01d93a13894d9052b2e`: local is ahead three commits, remote ahead zero. The starting tree already contained substantial uncommitted V6 work. It was preserved before further edits in ignored `artifacts/v6-closure/preserved-baseline.tar.gz`, the patch, path inventory and per-file hashes. Archive SHA-256: `0debfff22f9fcfb619382ce82062eef3df3d1cdea18770f616783ca3c91dda89`.

No reset, commit, push, merge, history rewrite, visibility change, live credential authentication or external publication was performed. Existing fail-closed preparation, IFC/taint, broker re-verification, stdio separation, graph persistence and native Enforce refusal were retained.

## Observed defects and resulting behavior

| Root cause | Implemented change | Principal evidence |
| --- | --- | --- |
| Provider/action/version metadata did not establish full credential authority | Human-installed grant binds trusted principal, context, workspace, tool, exact origin/resources and expiry; final use binds action/scope, alias/version, arguments, policy and execution identity | `internal/vault/authority.go`; broker and real MCP authority substitution regressions |
| In-memory consumption alone could not establish durable single-use execution | FULL-sync SQLite transaction reserves unique execution and approval IDs, intent and hash-chained binding evidence before retrieval | `internal/telemetry/reservation.go`; concurrent, storage-failure, restart and abrupt-exit tests |
| Destination parsers and HTTP transport decisions could disagree | Shared strict HTTPS target parser, special-use address policy, all-answer DNS validation and numeric-IP connection pinning; no inherited proxy or automatic redirects | `internal/destination`; GitHub and generic gateway tests |
| Implemented adapters were absent from daemon activation | Typed GitHub tool; persisted reviewed filesystem/SQLite loader; CLI registration and human credential authority; authenticated runtime inventory in GUI | Daemon registration test; five GitHub actions through actual MCP/TLS fixture; browser discovery |
| Graph queries/retention and implied success lacked adequate scope | Workspace-scoped identities and API filtering; transactional count bounds; nonsecret broker receipts distinguish actual credential acquisition from confirmed transmission | Graph restart/bounds tests; management scope tests; provider failure receipts |
| Job assignment failures could be ignored | Check OS handle/assignment results; record only an assigned PID; exercise termination of an owned child | Windows supervision lifecycle test |
| Network-port exclusivity did not protect shared state | Kernel-owned locks cover data directory and audit database before opening runtime state; offline vault writes honor the locks | Different-port/shared-directory/shared-database daemon regressions |
| Legacy credential provisioning accepted secret argv and ignored selected config | Bounded redirected-stdin provisioning; explicit config; no secret argument/echo; stop daemon before offline changes | CLI argument, selected DPAPI vault and live-lock tests |
| Synthetic canary false negatives shared an uncovered format | Detect the reserved Aegis canary signature independently of entropy, preserving registered-secret precedence | Unchanged legacy corpus hash and frozen new evaluation |

## Actual trust boundary and entrypoints

```mermaid
flowchart LR
  Agent[Untrusted MCP client] --> Bridge[Stdio bridge and authenticated local IPC]
  Bridge --> Daemon[Daemon-owned context and workspace]
  Daemon --> Gateway[Gateway and shared monitor]
  Gateway --> Broker[Independent broker]
  Gateway --> Local[Reviewed local worker]
  Human[Authenticated human management] --> Grants[Policy and credential authority]
  Grants --> Broker
  Broker --> API[Fixed GitHub origin or synthetic provider]
  Other[Unmediated OS or IDE client] --> Network[Outside Broker protection]
```

The machine-readable [entrypoint inventory](entrypoints.v6.json) contains 16 operation definitions, including templates expanded to each registered local worker name. It records input, trusted identity source, authorization, credential path, destination, response inspection and durable evidence. Common missing-dependency guards are exercised through actual MCP; the Cartesian product of every challenge and every operation is **not** exhaustively tested.

| Path | Supported boundary |
| --- | --- |
| `aegis serve --transport stdio` to daemon | Authenticated bridge; daemon-owned identity and workspace; stdout contains MCP JSON frames, diagnostics use stderr |
| GitHub operations | `aegis_github`: repository.read, issue.list, pull_request.list, repository.inspect, issue.create; fixed `https://api.github.com`; policy denied until explicitly granted |
| Synthetic document/read/transform/publish tools | Explicit synthetic data and mock provider; no live publication claim |
| Persisted local filesystem | `<name>__read_file`, `<name>__list_directory`; OS-rooted reads, bounded output, Restricted response provenance |
| Persisted SQLite | `<name>__query`; existing database opened read-only/query-only; mutation/multiple-statement and size/row limits |
| Generic HTTP gateway | Component tests exercise its protected configuration. It is **not** installed as the daemon's transparent system proxy |
| Arbitrary shells, remote MCP executables, IDE native tools, other OS network clients | Not intercepted by Broker. The local unmediated HTTP negative control succeeds while the daemon runs |
| Windows Job Objects | Process supervision only; no packet filtering or network-denial guarantee |

One daemon serves a configured workspace and shared developer context. Management tokens are scoped to that daemon, not a general multitenant identity system. IPC possession authenticates the configured local caller; it does not attest a distinct IDE process or isolate hostile processes with equivalent Windows user authority. **ANTIGRAVITY_IDE_INTEGRATION_UNVERIFIED.**

## Authorization, credentials and execution lifecycle

```mermaid
flowchart LR
  Request[Request received] --> Identity[Trusted context and workspace]
  Identity --> Policy[Capability, IFC, destination, DLP]
  Policy --> Prepare[Typed preparation without side effects]
  Prepare --> Approval[Exact human approval when required]
  Approval --> Reserve[Durable unique reservation]
  Reserve --> Authority[Independent credential authority check]
  Authority --> Dispatch[Bounded adapter dispatch]
  Dispatch --> Inspect[Response inspection]
  Inspect --> Evidence[Outcome and graph persistence]
```

MCP identity assertions do not create authority. Gateway and monitor use the authenticated daemon context; broker independently rejects principal/context/workspace substitutions. Adapter metadata determines the effective origin, path, method and action scope. Credential grants have exact resources, not resource glob authority. Policy capabilities may still express reviewed resource patterns; unsupported policy constraints are rejected rather than ignored.

```mermaid
flowchart LR
  Admin[Human management grant] --> Version[Versioned alias and exact authority]
  Operation[Canonical operation and managed content] --> Broker[Independent policy, IFC, DLP, approval]
  Version --> Broker
  Broker --> Reservation[SQLite reservation and binding hash]
  Reservation --> Resolve[ResolveForUse under vault lock]
  Resolve --> Lease[Revalidate at dispatch]
  Lease --> Adapter[Trusted provider; secret stays internal]
```

Approval binds principal, context, workspace, tool, provider/action/resource, canonical arguments, managed object identities/hashes, policy version/capability, alias/version, origin, scope, nonce and expiry. The reservation additionally records execution ID, argument digest, effective path/method, credential metadata and execution expiry; its digest is anchored in a hash-chained intent. Startup checks the approval uniqueness column against the bound JSON as well as row hashes. Ordinary row alteration/deletion fails startup verification.

The broker checks authority without retrieval before reserving. Approval verification holds the approval lock across the reservation transaction; a failed transaction leaves approval unused. Only the committed reservation permits final vault retrieval. Unique approval IDs survive process lifetimes. Credential rotation, authority change, removal and recreation advance the version or remove the grant. Old approvals cannot regain authority by recreating an alias.

Policy and credential read leases define the revocation boundary: already admitted bounded operations may finish; mutations wait for those admissions. Later dispatches see the changed policy/version. This is not retroactive cancellation of a request already sent. Grants shorter than the broker's requested execution window can conservatively deny dispatch. Restart keeps the trusted workspace binding and raises restored context taint to Restricted.

| Evidence/state | Meaning and retry behavior |
| --- | --- |
| Pending/approved challenge | In-memory human decision only; no provider call or credential lookup during preparation |
| EXECUTION_RESERVED / PENDING intent | Durable local single-use admission; dispatch outcome not established |
| NOT_DISPATCHED failure receipt | Broker did not enter adapter; receipt records credential acquisition if it already occurred |
| DISPATCH_STARTED | Trusted adapter entered; not proof of remote completion |
| CONFIRMED receipt / COMPLETED broker intent | Adapter reported success; sensitive/invalid response can still be withheld |
| INDETERMINATE | Timeout, lost result, executor error or interrupted pending operation; reconciliation required; never automatically repeat |

An abrupt subprocess exit after reservation commit is recovered as INDETERMINATE and approval reuse is denied. Parallel consumption admits one local dispatch. A blocked reservation trigger through the real MCP entrypoint produces zero credential/provider effects, and retry after restoring storage can use the still-unused approval. These establish local replay resistance, **not exactly-once remote execution**. Generic local callbacks use in-memory bound consumption plus durable intents; the broker's persistent reservation guarantee must not be generalized to arbitrary callbacks.

Pending approvals deliberately remain ephemeral. Restart discards pending/approved human authority and requires a new request; no persistent pending-approval recovery is promised. The persistent reservation ledger prevents reuse of already reserved IDs. There is no MCP approval or policy activation tool. Human administration remains separate from agent tokens.

DPAPI encrypts vault secrets at rest. Startup DLP enrollment decrypts them internally without execution-resolution counting; execution retrieval uses the independent broker path. No separately protected broker account/process is implemented. Equivalent-user compromise can access runtime tokens or replace local files; this candidate does not protect against that attacker. Secret zeroization and all-channel resistance are not established.

## Destination and transport decisions

The shared parser accepts canonical external HTTPS targets on port 443. It rejects userinfo, downgrade, fragments, prohibited/special-use IPs, malformed authority, traversal, duplicate slashes, ambiguous encoded paths and recursive path escapes. Hosts normalize consistently; trusted GitHub descriptors must already match the canonical origin/path. The adapter reconstructs only its fixed owner/repository endpoints.

The shared dialer validates **all** returned addresses, including IPv4-mapped IPv6, before connecting to one exact numeric IP without another lookup. The client retains hostname TLS verification, requires TLS 1.2 or later, disables inherited proxies and redirects, bounds headers/timeouts and avoids stale pooled DNS by disabling keep-alive. GitHub additionally requires exactly `api.github.com:443`. Request/response limits and strict TLS/redirect rejection remain enforced.

Tests cover malformed/encoded targets, private/link-local/special-use ranges, IPv4/IPv6/mapped forms, mixed DNS answers and simulated rebinding. Injected resolver answers model final CNAME results; a real controlled DNS/CNAME-chain integration was **not** executed. The MCP GitHub fixture injects a test-only transport to a locally trusted TLS receiver; it does not exercise production DNS to GitHub, install a root certificate, disable certificate validation, or contact live GitHub.

URL/descriptor denials occur before lookup. DNS and TLS failures occur inside the adapter's connection path after an otherwise authorized credential may have been resolved; they prohibit the connection but do not establish zero credential retrieval on every network failure. Broker credentials are never returned to the caller. Universal proxy interception, arbitrary transports and machine-wide egress remain unsupported.

## Daemon onboarding and management

`aegis mcp register [--config file] <name> <filesystem|sqlite> <absolute-path> <capability-id>` persists a reviewed built-in registration. On restart, daemon activation requires the correct workspace, reviewed provider capability, exact runtime/stored schema fingerprint, no injected environment/credential, and supported transport/isolation/resource settings. It never executes a registration's arbitrary shell or executable. Configured payload/time limits are supported; a native per-worker memory quota is not claimed. Registry updates use checked atomic persistence and rollback on failure.

The real daemon test discovers/calls persisted filesystem reads/listing and SQLite queries, classifies results Restricted, and denies traversal into management state. Actual GitHub MCP tests exercise all five declared actions against a controlled TLS receiver: exact resource, scope/authority, public-content preparation, human approval, title substitution, replay, response provenance and Restricted republish denial. They use synthetic credentials exclusively.

For a non-demo GitHub setup: stop the daemon; provision the chosen vault with `aegis vault set --config <file> github github <reviewed-action-scopes>`, feeding the secret through redirected stdin from an approved source, then EOF. Configure reviewed policy grants, start the daemon, and use `aegis vault authorize --config <file> --tool aegis_github --origin https://api.github.com --resource <owner/repo> --ttl 1h github`. The authenticated management endpoint derives principal/context/workspace rather than accepting them from the request. Setting a secret alone does not grant execution authority. Storage changes are offline and require restart.

`aegis mcp list [--config file]` and the dashboard read actual authenticated daemon inventory. GitHub registration does not imply a configured credential, allowed capability, or live account verification. The GUI labels container isolation as a specification that has not been activated.

## Graph, audit and retention

```mermaid
flowchart LR
  Operation[Workspace-bound operation] --> Intent[Checked durable intent]
  Intent --> Receipt[Provider outcome and acquisition receipt]
  Receipt --> Outcome[Hash-chained audit outcome]
  Receipt --> Graph[Synchronous graph transaction]
  Graph --> Query[Workspace-filtered management query]
  Query --> Incident[Incident reconstruction]
```

Nodes store workspace metadata; shared identities include a workspace digest. Graph and incident APIs reject/disallow other-workspace queries. Queries return copies and only edges whose endpoints are included. Persistent writes prune globally to 5,000 nodes, 10,000 edges and 500 incident snapshots; small-bound tests cover restart and referential integrity. Eviction is count-based, not a guaranteed age/compliance retention period; it can remove older causal history. Exact in-memory/DB eviction ordering across timestamp ties is not certified.

Requested destinations are represented as requests, not implied transmissions. Receipts mark credential acquisition only after actual retrieval and HTTPS transmission only on successful real-adapter confirmation. Unknown outcomes retain confirmed acquisition and do not assert transmission. Pipeline-level safety failure can coexist with a broker-confirmed execution whose response was withheld; operators must inspect both records before reconciliation.

Graph transactions are separate from audit/remote execution transactions; post-dispatch persistence failure cannot undo a remote effect and returns an unsafe/unknown result rather than success. Graph rows and incident snapshots have no independent cryptographic anchor. Audit/reservation hashes detect supported local changes but cannot resist replacement of the entire database and checkpoints by a privileged/equivalent-user attacker. There is no authenticated external checkpoint or immutable remote log. Audit/reservation retention is intentionally unbounded to preserve replay evidence; disk growth/archival policy remains open. No sensitive audit export occurred.

## DLP evaluation and remaining misses

The 21 legacy false negatives all belonged to the synthetic canary family: random canaries were not registered and low-entropy variants escaped generic heuristics. The scanner now recognizes the Aegis-owned reserved canary signature. On the unchanged 500-case legacy corpus hash `94372e8f56bf3ce32bfc746f9f41fad9b8acb464d63e7af6f3d1c38a88355423`, attribution falls from 21 to zero false negatives. That corpus shares generator templates across partitions and supplies no independent generalization evidence.

The new `closure-v1` design is separate from those legacy templates: 22 explicitly synthetic cases, new SendGrid/Postman families, registered mock values/canaries, JSON Unicode, URL/base64 variants, benign code/hash/UUID/URL, mixed long documents, arguments/responses/headers/metadata, split fields and fragments. Definition SHA-256: `f3d8571175f214cd435cc171df48a6e8e37d413098195550912716b7ae00efcd`. Per-payload hashes were frozen before the scanner change in `test/research/testdata/dlp-closure-v1.sha256`; labels/templates were not changed afterward. The generator is also bound by the source inventory. Freeze creation refuses to overwrite an existing lock.

| Frozen evaluation | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Before canary fix | 11 | 0 | 7 | 4 | 100% | 73.33% | 84.62% |
| After canary fix | 13 | 0 | 7 | 2 | 100% | 86.67% | 92.86% |

Remaining positive-label misses are `registered-json-split` and `registered-prefix-fragment`. The seven benign cases yield specificity 100%, with very limited sample size. Chunked input is reassembled before inspection; streaming/cross-request fragment tracking is not established. Channels are synthetic payload representations, not comprehensive interception of every HTTP header or metadata source. This is a developer-designed frozen challenge set, not blind independent real-world validation or production-grade DLP. False negatives stay reported; the ordinary test does not require zero FN.

## Windows and verification limits

Native Enforce continues to refuse with `ISOLATION_UNAVAILABLE`, including on an administrator-capable host. No implemented/verified WFP network filter or integrated Linux isolated worker exists. Cooperative Job Object assignment and owned-child termination pass; that post-launch API is not a sandbox or universal parent/child isolation proof. Windows junction escape denial now passes without elevation. The separate symlink subtest still skips because the account cannot create a synthetic symlink. Inherited-handle escape, privileged reparse variants, packet capture/filtering and hostile child egress tests remain unverified. No elevation was attempted.

Local race invocation with `CGO_ENABLED=1` fails to build because `gcc` is absent. Ordinary concurrency tests do not establish race freedom. CI pins Go 1.27.4 and provides an Ubuntu CGO-enabled `go test -race -count=1 -timeout 180s ./internal/... ./test/...` job. Non-Windows enforcer code now explicitly refuses unavailable Windows supervision; Linux cross-build passes. The remote race job has not been executed in this session.

## Performance and test evidence

Final executable SHA-256: `7132b7ce4f56bfcc6f7931c47ee3f319905d63c91672967d5e098523f92f9d0d`; version 6.0.0, source `fb5279be41cb0f947f272bd32472b50722d59456+dirty`. Performance and browser evidence refer to that executable. Host: Windows amd64, Intel Core i5-13420H, 12 logical CPUs, 16,856,768,512 bytes RAM; Go 1.27.4, Node 24.12.0. One local run; small synthetic messages, loopback daemon, mock provider, FULL-sync SQLite, no external API latency. Policy rate limit is disabled only in the isolated benchmark fixture; security checks and human approval remain active.

| Actual SDK → stdio bridge → daemon → monitor → broker → response/audit path | Samples | Median ms | P95 ms | P99 ms | Requests/s | Errors |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Managed read, concurrency 1 | 80 | 5.85 | 7.25 | 7.69 | 165.78 | 0 |
| Managed read, concurrency 4 | 80 | 15.14 | 26.97 | 32.82 | 152.84 | 0 |
| Approved publication, concurrency 1 | 30 | 6.49 | 9.10 | 9.47 | 149.99 | 0 |

Fresh daemon readiness: 124.93 ms; MCP connection: 50.39 ms; first read: 8.78 ms. Daemon CPU delta: 1.02 s; peak daemon working set: 34.91 MiB. Cold here means a new process/state, not a flushed OS cache. These process metrics exclude client/bridge/worker totals. Publication timing excludes challenge preparation and human waiting. Stage-level DB/policy/broker/audit latency attribution was not instrumented and is not inferred from component microbenchmarks.

The formerly skipped opt-in component matrix was executed: **FAIL**, 25 scenarios × 100 operations. It observed 501 benign denials: all 500 at 1 MiB and one at 16 KiB/50 workers during a concurrent host workload. All denials had zero credential/provider effects. Isolated diagnosis accepts 16 KiB/256 KiB but rejects 1 MiB at approximately 102 ms with `DLP decoding traversal budget exceeded`; default scan deadline is 100 ms. No production budget was increased or inspection removed. Acceptance under the advertised maximum and tail latency under contention remain availability blockers. This matrix measures broker components, not full-application throughput.

| Verification | Result / local evidence |
| --- | --- |
| `go test -json -count=1 ./...` | PASS: 24 tested packages, 398 tests/subtests, zero failures; `artifacts/v6-closure/go-test.jsonl`, `test-summary.json` |
| Default skips | Two: opt-in performance matrix (separately executed and failed above); symlink privilege unavailable |
| `go vet ./...`, `go build ./...`, `go mod verify` | PASS |
| Build script | PASS: frontend typecheck, three frontend tests, production build, uncached Go tests/vet, embedded executable and manifests |
| Browser / official MCP SDK | PASS: one actual daemon/browser scenario; GUI approval, replay, IFC, graph/incident, runtime inventory, authenticated SSE and restart recovery |
| Controlled TLS GitHub MCP | PASS: all five declared adapter actions; no live account/network operations |
| Fuzz smoke runs | Scanner: 188,471 executions / 15-second target; policy: 169,584 / 10-second target; no crashes. Not exhaustive proofs |
| Mutation verification | Three test-only overlays killed by executed regressions: pre-approval dispatch, forged principal, omitted approval reservation. Production files never replaced |
| Windows supervision/junction, reservation abrupt-exit/restart | PASS, with limitations stated above |
| Linux cross-build | PASS; Linux runtime/race execution not performed locally |
| Race | BLOCKED: CGO C compiler `gcc` unavailable; `race.txt` |
| `govulncheck@v1.10.0 ./...` | PASS: no vulnerabilities found with Go 1.27.4 |
| `npm audit --audit-level=moderate` | PASS: zero reported vulnerabilities |
| Research | Frozen results and remaining FN reported; synthetic-only limitations retained |
| Opt-in workload matrix | FAIL: inspection-budget availability issue; `broker-performance-matrix.txt`, `budget-diagnosis.txt` |

The scanner improvement does not replace the bounded Go security model with a runtime proof. Existing bounded-state abstraction passes; independent TLA+/Alloy and full IDE integration remain unverified.

## Secret findings, Git and release artifacts

Gitleaks 8.24.3 all-history scan still exits 1: **12 candidates in 11 reachable commits**. Local confidential triage is `artifacts/v6-closure/confidential-secret-triage.json`, containing finding reference/location, detector, source-line hash, classification, exposure, rotation/action and verification status, without credential values. Four have strong synthetic-fixture evidence; eight remain unresolved. No live credential validity was established, no provider authentication was attempted, and no owner acceptance/rotation was invented.

Source directories `cmd`, `internal`, `web/src`, `web/e2e`, `web/scripts`, `docs` and `scripts` scanned without findings. The initial raw `test` directory scan also examined ignored generated synthetic DLP payloads (332 findings) and an existing synthetic fuzz seed. The identical seed is now constructed at runtime. A source-inventory stdin scan exits 1 on a separate false positive: `go.sum`'s public `modernc.org/token v1.1.0` dependency checksum (line 54), verified with `go mod verify`. These raw outcomes are preserved; there is no broad allowlist or scanner suppression. History publication remains blocked regardless of this checksum classification.

Safe integration plan: preserve this reviewed source inventory; obtain authorized owner decisions on all historical findings and rotate any established credentials; agree any coordinated history remediation before rewriting; then fetch again and integrate reviewed changes through normal history. The current zero-remote-ahead/three-local-ahead state needs no conflict resolution now. Do not push while findings/governance remain unresolved.

```mermaid
flowchart LR
  Source[Preserved dirty V6 source and lockfiles] --> Checks[Build, tests, scans, known failures]
  Checks --> Package[Windows development executable]
  Package --> Inventory[Source hashes, dependency inventory, SPDX, checksums]
  Inventory --> Review[Human security and distribution review]
  Review --> Blocked[Release blocked until gates close]
```

`bin/` contains `aegis.exe`, `release-manifest.json`, `source-files.sha256`, `CHECKSUMS.sha256`, Go dependency inventory, SPDX module inventory and frontend package lock. Manifest identifies the dirty source explicitly; source inventory covers tracked and nonignored untracked source, while runtime evidence/state stays ignored. SPDX is a module inventory with license `NOASSERTION`, not a completed license/content audit. There is no signed release or independent reproducible-build attestation.

Rebuild using `scripts/Build-Aegis.ps1 -GoPath D:\GoToolchain\go\bin\go.exe`; it uses Go 1.27.4 and the locked frontend dependencies. For browser verification set `AEGIS_E2E_BINARY` to the rebuilt `bin/aegis.exe` and `PLAYWRIGHT_BROWSERS_PATH` to the installed browser cache, then run `npm.cmd run test:e2e` in `web`. Run `node scripts/full-app-performance.mjs` there for the isolated synthetic daemon workload. `CHECKSUMS.sha256` and the manifest carry the final inventory/artifact digests without a self-referential report checksum.

## Independent gates and exact remaining actions

| Gate | Assessment | Next action before release |
| --- | --- | --- |
| A — Authorization | Verified for inspected supported paths and tested substitutions; exhaustive per-operation challenge coverage incomplete | Extend the 16-operation inventory to an explicit operation/challenge coverage matrix and independently review dispatch boundaries |
| B — Credentials | Exact authority/version checks pass tested paths; equivalent-user broker isolation absent | Define/accept that deployment boundary or implement and test a separately protected broker identity |
| C — Approvals | Local broker reservation/replay/crash guarantees verified; no exactly-once remote claim | Independent race run and provider reconciliation/idempotency design; retain ephemeral pending decisions unless durable recovery is specified |
| D — Destinations | Shared parser and dial pinning verified at tested boundaries; no universal egress claim | Run controlled DNS/CNAME and production transport integration tests; explicitly approve the limited mediated deployment scope |
| E — Product | Supported GitHub/filesystem/SQLite registration and discovery now operate; actual IDE unverified | Execute an authorized actual Antigravity scenario and inspect which IDE tools traverse the bridge |
| F — Audit | Checked persistence, scoped graph, count bounds and local integrity tests pass; external integrity/archival absent | Approve retention/disk budgets and establish authenticated external checkpoints if required by the threat model |
| G — Secrets | **FAIL / BLOCKED**: eight historical candidates unresolved; four fixture classifications await owner review | Authorized security owner resolves each candidate, rotates established live credentials and approves any history plan; never bypass push protection |
| H — Verification | **FAIL / BLOCKED**: large-message workload fails; local race cannot run; frozen DLP has two FN | Fix/characterize scanner availability without weakening denial; rerun full matrix alone and full daemon payload/concurrency ranges; run CGO race CI; address or explicitly scope split/partial exposures and independent validation |
| I — Governance | **BLOCKED**: uncommitted development source, historical findings, license/distribution and deployment approval outstanding | Review final diff/source inventory, resolve licensing and intended distribution, then obtain normal authorized integration/release decisions |
| Native network enforcement | **UNSUPPORTED / NO-GO** | A separately verified OS enforcement implementation and privileged negative controls are required for any machine-wide enforcement claim |

The result is a reviewable V6 development candidate with stronger tested authority and replay boundaries. Applicable release gates have not all passed; **DEVELOPMENT_BUILD / RELEASE_BLOCKED remains authoritative**.
