# Threats to validity

## Internal validity

The pilot is authored alongside the implementation and uses eight fixed development scenarios. It is not held out, independently labeled or sufficient to estimate real-world attack coverage. Expected outcomes encode the intended model and may miss a shared implementation/test misconception. Property tests and fuzzing expand input coverage but do not exhaust possible operation sequences.

A-C intentionally omit controls and use component paths; D uses the real broker with audit, scoped credentials and approval. This asymmetry is useful for regression demonstration but prevents treating them as equally complete security products or comparing their logged elapsed values fairly. D's approved evaluation includes an additional replay rejection in its diagnostic elapsed value.

The raw-paraphrase scenario confounds exposure enforcement with D's general refusal of unmanaged output. It does not independently quantify the marginal value of context contamination. The corpus has only one legitimate approved workflow and cannot establish a low false-positive rate or operational usability.

## External validity

Documents, credentials, worker output and provider writes are synthetic local fixtures. The study does not execute an external LLM, real confidential business documents or credentialed external API writes. It cannot establish arbitrary paraphrase tracking, complete source labeling, real provider semantics, network behavior across deployments or compatibility with every IDE/client version.

The tested persistence deployment uses Windows current-user DPAPI. Portability of individual pure-Go packages is not cross-platform encrypted-storage verification. Same-user hostile applications are not excluded by local role tokens, DPAPI or the native worker process. A separately restricted service identity remains a design and verification task.

The gateway mediates only routed operations. Unrelated shell/MCP/network paths bypass it. Enforce mode is blocked until actual isolation is integrated and verified; even a future isolated worker would not automatically confine unrelated host tools.

## Measurement validity

Component results distinguish ns/op from p50/p95/p99 and full request latency. Finite sample counts, scheduler effects, antivirus/storage activity, parallel verification tasks, Go version, GC and power/thermal state can affect timings. Retained matrix runs are not controlled before/after experiments or statistical performance guarantees.

Full-pipeline security controls remained enabled; benign inspection-budget rejections are failures. Attempted throughput is not successful throughput. Sampled Go heap is not process RSS, and preparation of approval fixtures affects memory state even when excluded from request timing. The direct response-only sequential provider baseline lacks equivalent concurrency, parsing, network and durable-write work.

## Security inference limits

Zero unauthorized side effects in this corpus supports those tested workflows only. It does not prove noninterference, eliminate covert timing/error/metadata channels, guarantee constant-time scanning or prevent complete audit-store replacement by a privileged adversary. Classification correctness, trustworthy configuration and the trusted computing base remain assumptions.

No comprehensive literature review, external security assessment, independent replication, novelty finding or publication-readiness claim is supplied. The final engineering report must keep failed, blocked and unverified gates explicit.
