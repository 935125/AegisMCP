# Engineering and research contribution

The implemented contribution is a scoped enforcement mechanism: independently authorized operations can still be denied when their managed data flow is prohibited. For example, permission to read a confidential document and permission to create a public issue do not jointly authorize transferring that document into the issue.

The development runtime combines trusted object registration, immutable managed bytes, classification joins through controlled transformations, exact content binding at the broker and conservative restrictions after raw-content exposure. The broker independently rechecks execution authority before scoped credential retrieval. Human approval binds exact arguments, object identifiers/hashes, destination, policy version and credential alias; it cannot override mandatory IFC denial.

The relevant distinction is between operation authorization and information-flow authorization. The implementation exercises that distinction with synthetic document fixtures, a typed synthetic provider and a separate MCP worker process. It does not automatically mediate unrelated tools, shell commands or the model's internal computation.

## Comparative evidence

The [pilot harness](../test/research/baseline_comparison_test.go) evaluates eight fixed scenarios against three intentionally reduced component baselines and the real production broker with local synthetic dependencies. The full broker permits the approved public workflow and rejects the seven tested prohibited variants without credential retrieval or synthetic upstream calls. [Actual run output](../artifacts/verification/broker-security-tests.txt) supports this narrow statement.

The reduced baselines are test-only constructs. They are not deployable production modes or implementations of every conventional authorization system. Baseline C intentionally lacks context exposure and approval enforcement; its outcome cannot establish that every other IFC architecture has those omissions.

## Claims not established

No research novelty, superiority, publication readiness, mathematical proof or general noninterference result is claimed. There is no independent held-out workflow corpus, external-model leakage evaluation, comprehensive literature comparison or independent security review. The full broker also rejects unknown/unmanaged provenance, so its raw-paraphrase result cannot isolate the contribution of exposure tracking alone.

See [methodology](EXPERIMENTAL_METHODOLOGY.md), [comparison](BASELINE_COMPARISON.md), [results](EXPERIMENTAL_RESULTS.md) and [threats to validity](THREATS_TO_VALIDITY.md). The result is an implemented engineering prototype with reproducible regression evidence and documented release blockers.
