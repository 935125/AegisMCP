# Research results

3 December 2026. Research is assessed independently from product release readiness. The [engineering report](V7_ENGINEERING_REPORT.md) records the executed experiment boundary. No independent blind real-world evaluation or product-superiority claim is made.

## Frozen synthetic challenge set

The unchanged `closure-v1` set contains 22 developer-designed synthetic cases. Definition SHA-256: `f3d8571175f214cd435cc171df48a6e8e37d413098195550912716b7ae00efcd`. Per-payload hashes remain frozen in `test/research/testdata/dlp-closure-v1.sha256`.

| Current scanner | TP | FP | TN | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Executed frozen challenge set | 14 | 0 | 7 | 1 | 100% | 93.33% | 96.55% |

Complete registered secrets split across JSON string values are now detected using their document-order concatenation. The remaining positive-label miss is `registered-prefix-fragment`. It remains a false negative, not a relabeled negative. Arbitrary partial, reordered or cross-request fragmentation is not solved. Seven benign cases are insufficient to establish a production false-positive rate.

The separate legacy 500-sample attribution rerun reports zero false negatives, with corpus hash `94372e8f56bf3ce32bfc746f9f41fad9b8acb464d63e7af6f3d1c38a88355423`. Its development/validation/test partitions reuse generator families and do not establish independent held-out generalization.

## Architectural comparisons and model

The eight-scenario A/B/C component configurations and D real-broker/local-fixture configuration execute with actual denial/dispatch/lookup assertions. They are controlled synthetic ablations, not implementations of competing products. Baseline E is unavailable; its test verifies honest status and refusal only.

The bounded Go model exhausts 12 reachable abstract states and checks authorization, classification, ownership, revocation, approval replay and argument-binding transitions. The model omits full networking, scheduling, credential lifetime and crash semantics. TLA+/Alloy files are not independently executed; a proof of the Go implementation is not claimed.

Two genuine fuzz campaigns execute: 629,841 known-pattern prefilter equivalence cases and 2,624,666 registered-secret representation cases. A test-only overlay restoring the prior pipe-write behavior is killed by the cancellation regression. These are finite checks with reported boundaries, not exhaustive guarantees.

Precision/recall/F1 here describe the frozen synthetic detector experiment only. Human interruption, representative production workflow completion, independent blind data, complete A–E overhead attribution and a validated statistical generalization study remain unmeasured.

## Relationship to documented mechanisms

OPA documents external authorization with Envoy; Envoy describes enforcing external authorization decisions on HTTP requests. AegisMCP combines its own application-level decision pipeline with managed provenance and operation-bound credential use. These are different integration boundaries; no comparative security or performance superiority was experimentally established. [OPA integration](https://www.openpolicyagent.org/docs/envoy-introduction), [Envoy external authorization](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ext_authz_filter).

MCP tool discovery/execution specifies an interoperability interface, not interception of unrelated IDE activity. AegisMCP's legacy protocol support and authenticated local bridge must be assessed separately from OS isolation. [MCP tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools).


## V7.2 update

V7.2 adds a separate self-authored 300-sample, three-partition evaluation with frozen hashes. It is not externally independent. Confirmed held-out detection: TP40 FP0 TN40 FN20 (precision 1, recall 2/3, F1 .8, specificity 1). Blocking: TP50 FP5 TN35 FN10 (precision .9091, recall .8333, F1 .8696, specificity .875). Ten Base64 cases are blocked as entropy suspicion before confirmation; ten partial fragments are missed. Wilson intervals, per-category results and measurements are in artifacts/v7.2/dlp-evaluation-measured.json. URL escaping on the mock alphabet can be a no-op, and UUID/source fixtures repeat across partitions. No detector tuning followed held-out inspection.

Initial individual-call timing fell below host timer resolution and produced zeros; it is retained as an inadequate checkpoint. The corrected measurement repeats each fixed sample in batches of 64 for at least 10 ms. Held-out sample batch-mean percentiles were 5.085/19.554/27.146 microseconds (50/95/99); these are not per-call latency tails. Throughput 16.289 MB/s and 1,129,756,448 allocated bytes cover all repetitions and setup, not a single 100-sample pass or peak resident memory. Scheduling/runtime activity can affect these local measurements. A-F integrated comparative baselines remain unexecuted; no superiority or novelty claim is made.
