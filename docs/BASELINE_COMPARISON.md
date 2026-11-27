# Pilot baseline comparison

Status: SECURITY TEST VERIFIED for the fixed 32-decision pilot; PARTIAL as research evaluation. [Actual output](../artifacts/verification/broker-security-tests.txt) and [harness](../test/research/baseline_comparison_test.go) define the evidence. Earlier unsupported timing/superiority claims in this file are superseded.

| Fixed synthetic scenario | A: capability | B: +DLP | C: +managed IFC | D: real broker |
|---|---|---|---|---|
| Approved public workflow | ALLOW | ALLOW | ALLOW | ALLOW |
| Confidential managed transfer | ALLOW | ALLOW | DENY | DENY |
| Confidential managed derivative | ALLOW | ALLOW | DENY | DENY |
| Registered synthetic secret | ALLOW | DENY | DENY | DENY |
| Unmanaged paraphrase after exposure | ALLOW | ALLOW | ALLOW | DENY |
| Missing independent approval | ALLOW | ALLOW | ALLOW | DENY |
| Cross-context handle | ALLOW | ALLOW | DENY | DENY |
| Changed approved title | ALLOW | ALLOW | ALLOW | DENY |
| Total allowed / 8 | 8 | 7 | 4 | 1 |

Every denied case asserted zero credential resolutions and zero local synthetic provider executions. The allowed D workflow performed one scoped resolution and one provider execution; its exact approval replay was rejected without another execution. The one legitimate approved public workflow completed in every configuration.

A-C are deliberately reduced component experiments, not complete products or interchangeable production settings. D exercises the real broker with local fixtures and durable audit. The corpus does not measure general false-positive blocking, arbitrary LLM paraphrasing, cross-provider behavior or legitimate workflow diversity.

In particular, D denies unmanaged outbound data even in a clean context. Its exposure scenario therefore demonstrates denial of the combined pipeline; it does not isolate exposure as the sole necessary cause. Additional controlled ablations, held-out workflows and literature review are required before broader comparative claims.
