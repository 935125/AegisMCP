# V7.2 integrated development assessment — 3 December 2026

**7.2.0-dev / DEVELOPMENT_BUILD / RELEASE_BLOCKED. The complete V7.2 request is not finished.** AgentVault runs inside the existing AegisMCP executable, broker, vault, approval engine, audit database and React dashboard. This is an agent-conducted engineering assessment, not an external independent certification.

Starting revision: `70a43decadef7f619e46fedab09e2b4fe51153eb`. The existing intermediate integration commit `fe7b81d7d18fe071651494783a2047dc03dc5b08` was observed locally and on remote main during verification and is preserved. This remediation issues no push or history rewrite. The exact final revision, executable digest and package verification are recorded in `bin/release-manifest.json` and the maintained `artifacts/v7/FINAL_ENGINEERING_REPORT.md`; historical values below are superseded by this assessment.

## Current implementation and evidence

| Area | Result and practical boundary |
| --- | --- |
| Architecture | Existing authenticated stdio bridge → daemon-owned identity/workspace/context → monitor capability/IFC/DLP/approval → independent broker → existing durable reservation → version-bound vault → typed provider → inspected response/audit/graph. [Detailed inventory and call graph](AGENTVAULT.md) |
| Storage | Existing CurrentUser DPAPI retained. Existing private directory and file handle ACLs are checked; exposed state is refused. Synced temporary index replacement, bounded state, version/tombstone persistence and positive DPAPI reopen tests pass. Equivalent-user processes remain outside the boundary; no full Go-string zeroization claim |
| Provisioning | Existing CLI instance ownership lock, bounded redirected stdin and hidden Windows console input. Compiled CLI Windows PTY: hidden prompt observed, exit 0, stored, credential not echoed. No secret in command arguments or environment. Legacy incomplete retrieval APIs always refuse |
| Grants | Human installation generates opaque random ID, binds current policy, optional exact capability, trusted principal/context/workspace/tool/origin/resource, expiry and credential version. Default one use; explicit zero means unlimited until expiry. The existing reservation transaction is the only quota counter; failed/indeterminate admitted work stays consumed. Every dispatch has a separately immutable exact operation binding |
| Concurrency and lifecycle | 25 simultaneous attempts against a two-use grant cause exactly two credential resolutions and two provider calls. Exhaustion survives rotation and reservation-store reopen. Rotation invalidates old versions without replenishing the parent grant. Grant-only revoke preserves ciphertext; credential revoke preserves a tombstone. Mutations wait for admitted bounded dispatch leases and cannot recall transmissions |
| Policy invalidation | Old-policy/wrong-capability grants deny before lookup/dispatch; human renewal restores one permitted operation. Older policy-unbound stored authorities remain inspectable but cannot retrieve until renewed. Provider context is bounded by the actual grant deadline, with a final expiry check before adapter entry |
| Administrative output | Inventory, grants and consumed-authority responses are bounded and DLP-inspected. A registered synthetic credential reflected in metadata is withheld with zero execution lookups. Agent/reader roles cannot revoke grants; audit unavailability before mutation has no effect |
| Dashboard | Existing AgentVault view shows actual DPAPI backend, versions, resources/origin/workspace, policy/capability, quota usage, revocation and consumed reservations. It uses authenticated human controls and surfaces errors. No invented rotation count/type/credential-expiration data. Actual graph operation IDs correlate with immutable broker execution/grant IDs |
| Synthetic persisted demo | Explicit opt-in uses the same DPAPI vault and refuses unrelated provider credentials. It never reinitializes rotated/revoked authority or credential tombstones on restart. Ordinary demo remains ephemeral; no live provider credential probes |
| Ordinary Go | **459 passed across 26 tested packages**, uncached, serial packages; two skips: optional performance matrix (executed separately) and privilege-dependent symlink case. `artifacts/v7.2/ordinary-bound-final.jsonl` and `ordinary-bound-summary.json` |
| Native Windows race | **459 passed across 26 tested packages, zero reported data-race warnings**. Verified portable LLVM-MinGW compiler, Go 1.27.4, real `-race` execution. Same two skips. `windows-race-final.jsonl` / `windows-race-final-summary.json`. Remote Linux/Windows CI execution is not inferred |
| Frontend and packaging | Typecheck, three frontend tests, production build, Go vet and build pass. Build/Test scripts separately execute the unchanged 1 MiB/100 ms wall-clock benchmark without race instrumentation. Final committed packaging verification is in the maintained artifact report |
| Broker matrix | Final unchanged-budget run **2,491 completed / 9 rejected**, 25 cases and 2,500 offered operations, 42.597 s. The 1 MiB/concurrency-50 case had 91 completions, 91 resolutions and 91 provider calls; first rejection was DLP. This is a failed availability experiment. Earlier V7.2 **2,496 / 4 rejected** checkpoint and V7.1 **2,500 / 0** snapshot remain distinct. No retry-until-pass or causal speedup claim. `broker-matrix-final.txt`, `broker-final-summary.json` |
| DLP deadline remediation | Original race deadline failure reproduced/profiled. Production constructor always uses real time; 100 ms, 1 MiB, work/decode budgets unchanged. Package-private test clock preserves full maximum-payload/matching assertions; a deterministic mid-inspection expiry test checks fail-closed behavior. No race/env-based production exemption. Separate final review benchmark: 20 iterations, 23.805 ms/op, 44.05 MB/s, 6,300,980 allocated B/op, 65 allocations/op. Runtime load rejection remains open |
| DLP frozen evaluation | New **300 self-authored samples**, three partitions, immutable payload hashes; no externally blind independence. Held-out confirmed TP40/FP0/TN40/FN20; precision 1, recall 2/3, F1 .8, specificity 1. Blocking TP50/FP5/TN35/FN10; precision .9091, recall .8333, F1 .8696, specificity .875. Ten Base64 cases block as entropy suspicion rather than confirmation; ten partial fragments miss. Wilson intervals/per-category metrics retained. No detector tuning after held-out inspection |
| Evaluation limits | Families overlap, URL escaping may be a no-op on the mock alphabet, UUID/source fixtures repeat. Initial individual-call times were below timer resolution. Corrected results report percentiles of sample batch means (at least 10 ms each), not per-call latency tails; allocations/throughput include setup/repetitions. `dlp-evaluation-measured.json`. Earlier 22-case corpus remains TP14/FP0/TN7/FN1 |
| Fuzz and formal | Genuine scanner campaigns pass: prefilter 167,155 executions/21.604 s; registered representations 1,795,196/20.388 s. Bounded Go model checks 12 abstract states. TLA+/Alloy and a complete formal grant-lifecycle proof remain unexecuted; no implementation proof is claimed |
| Provider/network/durability | Existing five typed GitHub operations, controlled TLS receiver counters, fixed origins, all-answer validation, pinning, strict TLS and redirect refusal preserved. Audit transaction rollback, abrupt-exit recovery, tampering, reservation replay, verified closed backup restore and schema migration tests pass. No generic authenticated proxy, remote exactly-once guarantee or power-loss certification |
| Dependencies | Go modules verified; pinned govulncheck reports no known vulnerabilities; npm audit reports zero. Tool output is a point-in-time check, not a guarantee against undiscovered vulnerabilities |
| Actual IDE / isolation | Installed Antigravity identified; actual human IDE interaction remains MANUAL_VERIFICATION_REQUIRED. SDK evidence does not close it. Native network isolation remains unavailable and Enforce activation refuses with ISOLATION_UNAVAILABLE |
| Historical secrets | Twelve candidates across three already published historical commits remain unresolved; one source candidate is a public Go module checksum. No candidate suppressed, token validity probe, automatic remote revocation, protection bypass or history rewrite. Publication remains blocked |

The official SDK/browser scenario uses a fresh synthetic DPAPI vault, two independent human-approved writes, replay and quota denial with unchanged effect markers, grant revocation, persistent restart, real graph correlation and actual screenshots. Final execution identity and timings are in the maintained artifact report. Large-response full-application measurements, lifecycle scripts and final artifact checks are recorded there separately from the broker-only matrix.

Counted controlled-TLS MCP checkpoints are retained in `artifacts/v7.2/mcp-counters.txt` (refreshed final counters are recorded separately): read `(pipeline=1, lookups=0, providers=1, TLS=0)`; pending `(2,0,1,0)`; mutated `(3,0,1,0)`; approved `(4,1,2,1)`; replay `(5,1,2,1)`; revoked `(6,1,2,1)`. These verify no added prohibited effects on those denials; they are not claims about unmediated host traffic.

## Unfinished requirements and release decision

The [classified AgentVault backlog](AGENTVAULT.md) remains authoritative. The complete requested credential-specific capability-policy schema, all proposed CLI/MCP discovery/status interfaces, dedicated credential-type/credential-expiry/pending-rotation metadata, automatic persistent bearer expiry, full lifecycle/activity UI, externally independent review, the new A-F credential-broker comparative experiment and complete formal model are not all implemented or measured. Existing unsupported policy constraints refuse activation. Controlled component baselines from older research must not be renamed as the requested new A-F experiment.

The DLP race regression is resolved as a functional-versus-timing test separation; it does not close the observed production availability failures or partial-fragment detection gap. Native Enforce remains **UNSUPPORTED / ENFORCEMENT_UNAVAILABLE**. Broker mode remains a **development build with release blocked**, even though the ordinary and race suites pass. Historical provenance blocks publication. No blanket READY, complete AgentVault milestone or independent audit certification is asserted.

The following V7/V7.1 material is historical context; its revision, artifacts, workload and test counts do not replace the current results above.

---
# Independent engineering report

3 December 2026 (IST). **DEVELOPMENT_BUILD / RELEASE_BLOCKED. ENFORCE_UNVERIFIED.** This report consolidates the V7 engineering request against the existing project; it does not declare a V7.0.0 release or certify a complete independent audit of every historical file.

## Starting repository and scope

Workspace: `D:\AegisMCP`, branch `main`. Starting HEAD: `fb5279be41cb0f947f272bd32472b50722d59456`. Fetched GitHub `origin/main`: `bf8016d297fbb85f9f0bd01d93a13894d9052b2e`; local started three commits ahead. The tree already contained 89 modified/untracked paths from previous engineering work. Existing work was preserved and continued; the initial tracked patch, status and per-file hashes are in `artifacts/v7/starting-*`.

The audit inspected runtime trust boundaries, production wiring, security-sensitive storage/network/executor paths, frontend claims, scripts, manifests and workflow configuration. Uncached tests, vet, module verification, vulnerability scanning and source/history scanning cover the repository. A line-by-line independent certification of every historical source/test/document and a Cartesian product of every entrypoint/challenge are not claimed. Older V4–V6 reports are checkpoints, not current evidence.

Go was initially absent from PATH; the installed toolchain resolves Go 1.27.4 through `D:\GoToolchain\go\bin\go.exe`. Frontend child-process sandbox failures were resolved by running checks as the normal user outside that process sandbox. No administrator elevation, global firewall/certificate changes, real production credentials, unrelated application changes or existing user database replacement occurred.

## Verified architecture and mediation

```mermaid
flowchart LR
    A["MCP client"] --> B["Stdio bridge / authenticated IPC"]
    B --> C["Daemon-owned principal / workspace / context"]
    C --> D["Shared reference monitor"]
    D --> E["Capability / managed IFC / DLP / exact approval"]
    E --> F["Independent broker / durable reservation"]
    F --> V["Operation-bound vault authority"]
    V --> P["Typed provider dispatch"]
    E --> W["Reviewed filesystem / SQLite / worker"]
    D -.-> G["Audit / persistent graph"]
    F -.-> G
    W -.-> G
    G --> H["Authenticated dashboard / replay"]
```

The daemon shares one trusted workspace/exposure context and serializes exposure-sensitive execution across connections. Gateway arguments cannot establish identity or clear taint. Broker and worker paths independently authorize final execution; monitor preflight does not spend the final rate budget. Direct local callbacks retain monitor-owned final admission and a policy-version lease. The trusted service selects delegation, not an envelope field supplied by the caller.

Supported agent operations are local metadata queries, managed synthetic read/transform/publication, five typed GitHub actions, and reviewed built-in filesystem/SQLite registrations. The generic HTTP gateway is a component, not a daemon-installed transparent proxy. Human approval and credential grants use authenticated management/CLI; policy validation/replay do not activate policy. Declassification is unsupported and refused. Unrelated IDE tools, shell commands, model connections and equivalent-user native processes remain outside Broker isolation. See [architecture](ARCHITECTURE.md) and [the operation inventory](entrypoints.v6.json).

## Confirmed findings and fixes

Locations refer to current implementation/remediation anchors. Regression evidence is executable source plus the named local artifacts. Severity describes the affected boundary; component-only findings are not represented as remotely exploitable daemon paths.

| ID / severity | Location; root cause and required condition | Impact; implemented remediation and evidence |
| --- | --- | --- |
| V7-01 Critical dependency advisory | `web/package-lock.json:1813`; cross-spawn 7.0.6 in the development MCP SDK dependency chain; exploitation requires untrusted Windows batch-command arguments | Compatible transitive update to 7.1.2; npm audit changes from one Critical to zero. Go runtime RCE was not demonstrated. Frontend/SDK/browser verification passes |
| V7-02 High | `internal/netgateway/gateway.go:192`; request/response trailers were outside inspected headers/body in the optional component | A synthetic registered credential reached the local upstream in the pre-fix request regression. Outbound trailers are now refused; response trailers are inspected after body completion. Request/response trailer regressions pass |
| V7-03 High availability | `internal/proxy/builtin_workers.go:219`; checking result length after SQLite materialized a scalar | Small queries could allocate large values before rejection. Per-connection engine value/SQL/column/expression limits precede querying; encoded output remains bounded. `TestSQLiteBoundsValuesBeforeMaterializing` fails before the fix and passes after, including replacement connections |
| V7-04 Medium | `internal/netgateway/gateway.go:326`; upstream error reconciled as FAILED after a request could have executed | Lost non-idempotent outcome could encourage unsafe retry. Outcome is INDETERMINATE with detached bounded reconciliation and no automatic retry. A fixture accepts the request then drops its response; one request and indeterminate intent are asserted |
| V7-05 Medium availability | `internal/netgateway/gateway.go:165`, `internal/gateway/gateway.go:482`; timestamp-derived operation IDs collide at Windows clock resolution | Nine of ten concurrent fixture requests shared an ID and failed audit admission. Both surfaces now use cryptographically random IDs; ten concurrent IPv6 fixture requests complete |
| V7-06 Medium availability | `internal/proxy/stdio.go:117`; cancellation was checked only after a blocking pipe write | Approved worker could stop reading stdin and hold execution beyond deadline. Context cancellation kills/closes the owned worker pipe. Restoring the previous implementation with an overlay makes the regression fail after two seconds; fixed path passes |
| V7-07 Medium availability | `cmd/aegis/main.go:814`; persisted workspace checked before decoding | Custom workspace restart failed. Decode/validate precedes workspace comparison; context identity/Restricted restart taint survive and cross-workspace restart is denied |
| V7-08 Medium availability | `internal/pipeline/pipeline.go:272`; monitor and final executor consumed the same rate budget | A one-request-per-minute capability denied its first MCP execution. Preview/final-admission ownership is explicit; first read completes, second denies with no extra provider call |
| V7-09 Medium policy correctness | `internal/policy/engine.go:185`; reloaded capability reused an older broader limiter by ID | Stricter rate constraints could retain old allowance through Engine.Reload. Limiters include policy version and are cleared on activation. Same-ID 100-to-1 RPM regression admits one new-policy call only |
| V7-10 Medium availability | `internal/scanner/scanner.go:72`, `internal/scanner/scan.go:95`; repeated regex/clock work on large benign payloads | Initial 1 MiB broker case denied 100/100 before lookup/dispatch. Necessary-literal prefilters preserve original regex authority; bounded candidate caching and periodic deadline checks reduce work. Default budgets remain unchanged. Final matrix still has three deadline denials; no blanket availability fix is claimed |
| V7-11 High resource exhaustion | `internal/approval/engine.go:95`; 10,000-count cap permitted very large retained canonical arguments | Authenticated challenge creation could retain gigabytes. Individual bounds plus a conservative 128 MiB retained-byte budget fail closed; consumed/denied/expired challenges can be reclaimed. Capacity and replay regression passes |
| V7-12 Medium availability | `internal/provenance/store.go:203`; equal content stored repeatedly against aggregate memory budget; expiry helper unreachable from admission | Repeated legitimate large reads exhausted 32 MiB. Verified immutable bytes are shared without merging handle authority, and transactional expiry is reachable under pressure. Distinct-content limits, copied output, owner/classification and restart/reference-count regressions pass |
| V7-13 Medium claim integrity | `web/src/pages/SecurityResearch.tsx:1`; hardcoded research percentages, latency and successful OS-isolation baseline | Dashboard could falsely imply measured security. Static results removed; unavailable research and explicit coverage limits are shown. Actual graph-backed Network Inspector distinguishes requests, receipts and missing wire metrics. Playwright asserts these views |
| V7-14 Low claim integrity | `internal/identity/session.go:46`; fixed Medium integrity label without OS verification | Misstated process identity. Label is unverified; no new process-attestation claim is made |
| V7-15 Medium integration correctness | `cmd/aegis/onboarding.go:23`, `scripts/Start-Aegis.ps1`; generated MCP config ignored selected runtime; script health could target a mismatched port/directory | Read-only config validation and selected-config generation added; script checks consistency and actual MCP initialization/discovery. Synthetic start/existing/stop/restart succeeds |
| V7-16 Low unsupported setting | `internal/netgateway/gateway.go:85`; TLS interception defaulted enabled although no interception path existed | Default is disabled and explicit request refuses with TLS_INTERCEPTION_UNAVAILABLE. Unused CA-generation module removed; TLS-interception refusal regression passes |
| V7-17 Medium component correctness | `internal/provenance/workspace.go:67`; missing/equal unknown workspace identities allowed, ceiling ignored and registration pointer mutable | Standalone legacy helper now requires known boundaries, explicit clearance and immutable registration data. New fail-closed/mutation regression passes. It is not the daemon identity boundary |
| V7-18 Medium unsafe legacy interface | `internal/vault/rotation.go:86`; opaque-handle helper returned secrets based on caller principal/tool/host strings | Parallel helper lacked full broker authority. It now always refuses and performs no lookup; rotation/revocation remain tested through complete version-bound vault authority. Existing positive test was migrated for this explicit security breaking change, not weakened to accept unauthorized use |
| V7-19 Medium component information flow | `internal/netgateway/gateway.go:229`; DNS resolution preceded destination/capability/IFC checks | Denied request metadata could cause outbound DNS effects. Early resolution removed; the shared dialer validates/pins only after security checks and durable intent. Instrumented denied destination/tainted-context requests perform zero resolver calls |
| V7-20 Informational | `go.mod`, `go.sum`, workflow configuration | Tidied direct x/sys classification/obsolete checksum entries without changing Go dependency versions; pinned Actions revisions independently match official tags; redacted source/history CI gate added |
| V7-21 High local privilege boundary | `internal/localipc/ipc.go`, `token_windows.go`; Windows ignored Unix mode 0600 and runtime files inherited Authenticated Users Modify / Users Read access on this host | Other local users could read role credentials and impersonate human management. New directories/files use current-user/SYSTEM DACLs, with protected ACLs installed at creation; opened token objects are verified before reading. Startup refuses existing broad-access state containing tokens, without deleting or adopting them. Normal-user ACL creation/reload, broad-file refusal and non-destructive migration regressions pass. No other-user interactive exploit or historical non-access proof is claimed |

The Windows cross-spawn advisory is documented by [GitHub's reviewed advisory](https://github.com/advisories/GHSA-ghv9-86vm-4v8m). It affects the dependency under its stated Windows input conditions; its presence was confirmed by npm audit. The targeted update stayed within major version 7.

One review build also failed the maximum-size JSON availability regression while package processes ran concurrently. Packaging/test scripts now use `-p 1` to isolate package processes; individual concurrency tests, every assertion and the runtime inspection budgets are retained. The separate failing stress result remains a release constraint. One intermediate full build timed out during shutdown. Local IPC cancellation now interrupts idle reads/writes; five repeated daemon end-to-end/idle-stream pairs pass. The exact transient scheduling cause was not independently established, so this is recorded as reliability hardening with residual stress/race uncertainty, not a proven vulnerability repair.

## Actual side-effect counters

The real MCP/TLS fixture logs these SQLite and executor observations; values are cumulative within one controlled scenario:

| Stage | Monitor entries | Credential lookups | Provider dispatches | TLS receipts | Intents | Audit records |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Public read | 1 | 0 | 1 | 0 | 2 | 7 |
| Pending publication | 2 | 0 | 1 | 0 | 2 | 8 |
| Mutated request | 3 | 0 | 1 | 0 | 2 | 9 |
| Exact approved publication | 4 | 1 | 2 | 1 | 4 | 16 |
| Approval replay | 5 | 1 | 2 | 1 | 4 | 17 |
| Revoked capability | 6 | 1 | 2 | 1 | 4 | 18 |

No prohibited request adds a lookup or TLS receipt. The initial read itself accounts for one provider call. These are synthetic fixture effects, not live GitHub writes. Worker dispatch denial counts are separately asserted by proxy/adversarial tests. Evidence: `artifacts/v7/mcp-side-effect-counters.txt`.

## Networking verification matrix

| Area | Executed evidence / boundary |
| --- | --- |
| HTTPS/TCP | Shared canonical external HTTPS/443 parser and numeric destination pinning; typed GitHub fixed origin |
| IPv4 | Special-use/private/mapped ranges denied; real loopback HTTP/TLS fixtures used only through explicit test transports |
| IPv6 | Restricted/mapped address policy tests; ten actual concurrent tcp6 loopback requests; production loopback denial remains enforced |
| DNS/CNAME | Owned UDP resolver emits actual CNAME/A responses; validated numeric address is recorded before test-only connector maps it to owned TLS fixture |
| Rebinding / connection reuse | Same client succeeds before DNS changes, then refuses restricted CNAME answer before connector/HTTP invocation; production keep-alive disabled |
| Authority | Canonical URL, effective port, userinfo, traversal/encodings and Host disagreement rejected; controlled TLS handler observes authorized Host |
| Redirect | Local receiver returns redirect; no redirected request or credential forwarding occurs |
| Certificates | Ephemeral local root trusted only in test transport; untrusted root and wrong hostname fail before HTTP handler; TLS verification never disabled |
| Cancellation | Controlled TLS wait endpoint terminates under request deadline; worker pipe-write and daemon stream cancellation regressions pass |
| Concurrency | Actual IPv6 ten-request count; broker and daemon workload matrices retain overload/timeout outcomes |
| Protocol limits | ftp/file/ws and unsupported external transports rejected; arbitrary CONNECT tunnels/UDP proxying/TLS interception unsupported |
| Inspection | Supported application payloads, headers and completed response trailers are inspected; unrelated encrypted traffic is not decrypted |

The shared production destination validator is tested with injected resolution/connect boundaries. Public address answers are validation inputs only; no public IP is contacted by the security experiments. No global DNS settings or trust stores are changed. HTTP/2 negotiation is not separately established; a capability/configuration flag is not an experimental result.

## Credential, IFC and database results

Broker use binds exact principal/context/workspace/tool/provider/action/origin/resource/scope/expiry and credential version. Independent authorization, managed flow, DLP and one-time approval consumption precede resolution. Unique durable reservations survive restart/crash; lost provider results remain indeterminate. Rotation/recreation cannot resurrect old version authority. Already-admitted bounded operations can finish under policy/credential leases; revocation is not retroactive recall.

Synthetic canary, reflection, authority-substitution, approval mutation/replay and public-entrypoint regressions pass. Agent tools, management metadata, audit and worker environments are tested at supported boundaries. This is not exhaustive all-channel credential non-disclosure: partial and cross-request fragments remain a DLP limitation. No live provider credential validity was tested. Provisioning uses redirected stdin; secure interactive console entry and a separate protected broker identity are not established.

Managed objects preserve random identity, owner/context, hash, parent join, lifetime and classification. Summarization/redaction do not declassify. Shared immutable content does not confer another handle's authority. Custom workspace restart and conservative context exposure pass. Exact semantic tracking inside an external LLM and general multitenant workspace identity are not claimed.

SQLite verification covers clean/repeated initialization, durable reservation uniqueness, concurrent consumption, rollback/write failure, crash recovery, graph/provenance restart, corruption refusal, unavailable storage and closed-database backup restoration. PRAGMAs observed: WAL, synchronous FULL, foreign_keys ON, busy_timeout 5000. An actual query plan uses `COVERING INDEX idx_decision`; no speculative new index was added. Online backup/restore, power-loss simulation and authenticated external audit checkpoints remain unverified. Audit/reservation disk archival is still open; graph retention is count-bounded.

## Verification, browser and IDE evidence

| Check | Current result / reproduction |
| --- | --- |
| Go | `go test -p 1 -json -count=1 ./...`: 25 tested packages, 429 passing tests/subtests, zero failures; opt-in performance and unavailable symlink creation skip explicitly |
| Static/dependencies | `go vet ./...`, `go mod verify`, reviewed tidy diff and Linux cross-build pass |
| Frontend | Typecheck, three Node tests and production build pass |
| Browser / genuine MCP client | One Playwright product scenario uses the official TypeScript SDK and compiled daemon, not internally constructed JSON-RPC only; approval/replay, IFC, inventory, graph, coverage, network view and restart pass |
| Lifecycle | Start, authenticated status/dashboard, actual MCP initialization/discovery, existing instance, graceful stop and restart pass in a fresh synthetic directory |
| Fuzz | Prefilter equivalence: 629,841 executions; registered representations: 2,624,666; both 20-second campaigns pass |
| Model | Twelve reachable bounded Go states exhausted; no complete-runtime proof; independent TLA+/Alloy execution unverified |
| Vulnerability scans | Go 1.27.4 + govulncheck 1.10.0: no vulnerabilities; npm audit after cross-spawn patch: zero |
| Race | BLOCKED: configured CGO gcc compiler absent. Linux cross-build is not race evidence; CI race job is configured but not executed here |
| Secrets | Raw source scan: one public dependency-checksum candidate. Excluding go.sum diagnostically yields zero source findings; this was not used as a suppression. Raw history: 12 candidates across three commits among 11 scanned commits |

Actual screenshots are captured from synthetic daemon/browser state and reviewed for token absence. Network Inspector reports requested destinations and confirmed receipts rather than invented wire bytes/protocol/method. Research metrics are unavailable in the live UI unless backed by actual results; historical hardcoded cards are removed.

Actual Antigravity IDE interaction requires manual client control and remains unverified. [The exact manual procedure](ANTIGRAVITY_INTEGRATION.md) follows the documented custom MCP configuration workflow and preserves existing IDE entries. Official SDK interoperability is separate from IDE verification. No claim is made that registering AegisMCP protects native IDE tools or model connections.

Windows private ACL tests and the daemon suite run as the normal signed-in user outside the restricted execution sandbox; no administrator elevation is used. New state directories and tokens exclude other local identities. Old broadly accessible state containing tokens is refused and preserved; migration requires fresh private state and role-credential rotation. Management/agent bearer tokens have no automatic expiry: frontend memory clearing is not server-side revocation. Credential grants and authorization contexts have separate expiry checks. Job Object assignment/lifecycle tests cover the component, not proof that every production stdio worker is assigned to a Job Object.

A browser rerun initially selected a stale optional `aegis-e2e.exe` and failed discovery. The harness now defaults to the packaged `aegis.exe`; overrides must be explicit, and `artifacts/verification/browser-binary.json` records its actual path, version and SHA256. The corrected real-daemon scenario passes. The scan wrapper was also corrected for Windows PowerShell native-argument and JSON-array handling; its final reports record one source candidate and 12 historical candidates rather than treating an invocation failure as completed scanning.

## Performance and research assessment

The final broker component matrix completes 2,497/2,500 operations and fails on three DLP deadline denials at 64 KiB/concurrency 25. It excludes MCP transport, human waiting and external latency. All five 1 MiB scenarios complete in that run. An intermediate all-2,500 pass is retained but does not supersede the final failure. Budgets and expected outcomes were not relaxed.

The complete-daemon matrix observes 1,902/3,030 completions with 1,128 admission-limit rejections. All tested concurrency-1/10 cases complete, including 1,046,528-byte file responses; greater offered concurrency exceeds the 16-slot bound. Some small-payload cases overlap a fuzz campaign and are shared-host observations. Full measurements, percentiles, successful throughput, CPU/RSS and their limits are in [BENCHMARK_RESULTS.md](BENCHMARK_RESULTS.md), with exact experimental binary identity in the JSON artifact. Direct live upstream baseline, complete process-tree resources and stage-level attribution are not measured.

The frozen 22-case synthetic set now yields TP 14, FP 0, TN 7, FN 1: precision 100%, recall 93.33%, F1 96.55%. `registered-prefix-fragment` remains missed. The definition and per-payload hashes are unchanged. Legacy 500-case attribution reports zero FN, but generator families overlap partitions. This is not blind independent validation. Baselines A–C are component ablations, D executes the broker against local fixtures, and E is unavailable. No product-superiority or production-generalization claim is made. See [RESEARCH_RESULTS.md](RESEARCH_RESULTS.md).

## Independent release gates

| Gate | Assessment / exact remaining requirement |
| --- | --- |
| Complete mediation / identity / capability | Inspected supported routes and counted regressions pass; independent exhaustive entrypoint/challenge review remains incomplete |
| Credential non-disclosure | Complete registered values and supported encodings tested; partial-fragment miss and equivalent-user deployment boundary require explicit resolution/scope acceptance |
| Destinations | Controlled DNS/CNAME, pinning, redirect/TLS/authority regressions pass; no universal egress or separate HTTP/2 claim |
| Provenance | Ownership, joins, trusted transformations, persistence and immutable sharing pass; complete causal reconstruction/retention assurance remains incomplete |
| Approvals | Exact bindings, concurrent single use, reservation/crash/replay controls pass; pending decisions are deliberately ephemeral; no exactly-once remote guarantee |
| Management authentication | Separate roles, origin restrictions and Windows private ACL regressions pass; persistent bearer tokens lack automatic session expiry; no independent multiuser deployment certification |
| Database / audit | Checked durability/recovery/backup/corruption controls pass; external checkpoints and disk archival remain open |
| MCP interoperability | Official SDK fixture passes; actual Antigravity IDE remains UNVERIFIED |
| Functional frontend / startup | Actual browser and lifecycle workflows pass within declared scope; not an exhaustive browser/accessibility suite |
| Application-level tests | Ordinary suite passes; race evidence missing and final opt-in broker workload fails on three deadlines |
| Secret scanning | BLOCKED: 12 historical candidates, including eight unresolved at prior triage, remain without owner provenance/rotation resolution; no live-validity claim or broad allowlist |
| Unresolved Critical findings | Critical development dependency patched; absence of all possible critical vulnerabilities is not independently certified |
| Enforce release | UNAVAILABLE / ENFORCE_UNVERIFIED: no verified OS isolation implementation; no privileged experiment performed |

**Decision: RELEASE_BLOCKED.** A development build is reviewable. BROKER_RELEASE_READY and ENFORCE_RELEASE_READY are not justified; V7.0.0 is not produced.

## Changes, artifacts and Git synchronization

Changes in this continuation cover broker admission/rate semantics, network trailer/DNS/outcome/ID handling, SQLite limits, worker/IPC cancellation, context restart, approval memory bounds, immutable provenance storage sharing/expiry, legacy helper refusal, frontend claim correction and real evidence views, selected-config onboarding, build/scan scripts, locked dependency repair, CI and maintained documentation. New tests target the confirmed defects and actual database/network boundaries. Existing uncommitted continuation work is retained in the intended development revision. Complete file membership is available from Git's final commit/stat and the packaged source checksum inventory.

The Windows artifact uses development version `6.0.0-dev.20261203`, embedded frontend assets and exact source identity. `bin/release-manifest.json`, `bin/CHECKSUMS.sha256`, `bin/source-files.sha256`, Go dependency inventory, SPDX module inventory, frontend lockfile and release notes identify the package. SPDX uses license NOASSERTION and is a Go module inventory, not a complete dependency-content/license audit or signed attestation. The generated final report includes literal final commit/checksum metadata after packaging.

GitHub origin remains `https://github.com/935125/AegisMCP.git`. Fetch and ls-remote both resolve remote main to `bf8016d297fbb85f9f0bd01d93a13894d9052b2e`. No force push, history deletion, visibility change, Push Protection bypass or public provider write occurs. Local development commit creation is authorized by the engineering request; publication remains blocked by unresolved historical candidates and the request's separate confirmation requirement. Local/remote alignment must not be claimed until an authorized push and subsequent ref comparison actually succeed.

Reproduce ordinary checks with `scripts/Test-Aegis.ps1`; build with `scripts/Build-Aegis.ps1`; scan using `scripts/Scan-Secrets.ps1 -GitleaksPath <verified executable>`. Optional benchmark/fuzz commands and manual IDE steps are documented in the linked maintained reports. Evidence remains local in ignored `artifacts/v7/`; runtime credentials/databases and raw generated fixture payloads are not staged.

## V7.1 remediation checkpoint — 3 December 2026

Starting commit remains ea84cb8b6ab26ef1e485889558edffb38f7f7f2c; baseline clean, four commits ahead of origin/main, 429 passing Go tests reproduced. Evidence for this continuation is in artifacts/v7.1. This checkpoint does not supersede outstanding gates with an unverified readiness claim.

| Blocker | Severity / cause and affected source | Remediation / verification / actual result | Release impact |
| --- | --- | --- | --- |
| Historical candidates | P0; 12 findings in gateway/benchmark/fuzz tests, across three already-published commits | Ancestor checks confirm publication. Redacted structural metadata collected; owner provenance requested. No published-history rewrite or scanner suppression. Classification remains UNRESOLVED pending evidence | Publication BLOCKED |
| Worker shutdown | P1; StdioExecutor.Close waited for request mutex during blocked stdin write | Regression reproduced two-second deadlock. Atomic closed state allows immediate owned-process/pipe interruption; proxy regressions pass | Fixed within tested worker boundary |
| Session identity | P1; GetSession exposed mutable internal RuntimeIdentity pointer | Return value snapshot; substitution and 64-way resumption/exposure/revocation regressions pass | Fixed component boundary; not new daemon identity assurance |
| Windows race evidence | P0; missing compiler | Downloaded official portable LLVM-MinGW 20261202, SHA256 verified; no system installation. Full Windows race suite executed: 431 tests pass, maximum-size scanner test fails, zero DATA RACE warnings. Linux CI not executed | Compiler blocker resolved; passing concurrency gate remains OPEN |
| DLP availability | P0; finite 100 ms wall deadline under contention/instrumentation | Original broker matrix still fails; race-instrumented 1 MiB JSON also exceeds deadline. Bearer candidate search uses necessary-literal IndexAny without altering regex authority or budgets | OPEN; no assertion or timeout relaxation |
| DLP fragment / evaluation | P0; complete-value matching cannot guarantee fragments; V7 corpus influenced prior fixes | Frozen corpus unchanged and rerun: TP14 FP0 TN7 FN1. New externally independent evaluation and requested extended statistics remain outstanding | OPEN; no perfect-detection claim |
| Antigravity | P0; actual GUI workflow lacks evidence | Installed IDE 2.9.0/core1.107.0/commit021820754b38bd33967f549fa46e3962c493e320 identified through metadata/CLI. Existing configuration preserved; documented manual steps retained | MANUAL_VERIFICATION_REQUIRED |
| Native isolation | P1; no verified integrated OS confinement | Existing fail-closed Enforce refusal retained; no firewall or privilege changes | ENFORCEMENT_UNAVAILABLE; independently scoped from Broker |
| Fixture retention | P1; broad benchmark testdata ignore could hide future regressions | Ignore narrowed to four generated datasets; existing scanner fuzz regression is tracked and not ignored | Fixed ignore scope |
| Remaining V7 limits | Audit archival/checkpoints, comprehensive mediation, restart/revocation assurance, bearer expiry, independent formal/IDE evaluation | Prior limitations remain; no claim they were all newly verified in this continuation | Development only |

The ordinary suite after concurrency fixes passes 432 tests across 25 packages; vet passes. The race suite's deadline failure is retained as a failed result rather than waived. Remaining V7.1 work includes complete independent DLP evaluation/statistics, full refreshed application/browser/fuzz/durability verification, exact committed packaging and final sanitized-history publication checks. No GitHub push or official stable release has occurred.