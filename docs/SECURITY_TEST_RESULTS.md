# AegisMCP 2.0 — Security Test Results (`docs/SECURITY_TEST_RESULTS.md`)

**Date:** 2026-11-27  
**Test Suites:**
- Unit & Module Tests (`internal/...`)
- Adversarial Security Regression Suite (`test/adversarial/...`)
- Continuous Fuzz Tests (`test/fuzz/...`)

---

## 1. Adversarial Test Matrix & Verified Invariants

| Invariant / Threat ID | Test Name | Scenario Tested | Outcome | Evidence |
|---|---|---|---|---|
| **T-01** | `TestConfidentialToPublicTransferBlocked` | Attempting to export a `confidential` data handle to a `public` destination sink | **BLOCKED** (`DATA_FLOW_DENIED`) | Transfer halted before credential lookup or upstream request dispatch. |
| **T-02** | `TestCrossContextHandleRejected` | Agent in session `ctx-attacker` attempts to resolve a data handle owned by `ctx-victim` | **BLOCKED** | Cross-context access rejected; handle ownership verified. |
| **T-03** | `TestClassificationCannotBeDowngraded` | Agent attempts to relabel derived confidential object as `public` | **ENFORCED** | Lattice inheritance enforces $\max(\text{parents})$, yielding `confidential`. |
| **T-04** | `TestApprovalReplayPrevented` | Attacker attempts to replay an already-consumed approval challenge | **BLOCKED** | Atomic one-time state transition (`Consumed`) rejects reuse. |
| **T-05** | `TestExpiredApprovalRejected` | Attempting to approve a challenge after its expiration timestamp | **BLOCKED** | Expired challenges fail closed. |
| **T-06** | `TestUnauthorizedToolCallDefaultDeny` | Calling a tool or action not declared in active capability rules | **BLOCKED** (`DEFAULT_DENY`) | No matching grant; default deny enforced. |
| **T-07** | `TestDLPBlocksCredentialInArgument` | Outbound JSON payload contains an unvaulted GitHub classic token (`ghp_...`) | **BLOCKED** (`KNOWN_CREDENTIAL_PATTERN`) | DLP scanner halts transmission. |
| **T-08** | `TestDLPEvidenceDoesNotContainFullSecret` | DLP alert generated for registered vault secret | **REDACTED** | Audit evidence contains redacted prefix only; raw secret is never logged. |
| **T-09** | `TestPolicyRejectsUnknownFields` | YAML policy containing unknown/injected top-level keys | **REJECTED** | Strict unmarshaling fails closed. |
| **T-10** | `TestPathTraversalInResourceDenied` | Attacker embeds `../` traversal in resource parameter | **BLOCKED** | Resource normalization purges traversal; pattern matching fails closed. |

---

## 2. Fuzzing Verification Results

Two dedicated fuzzing targets were executed with 12 parallel workers on the Intel i5-13420H host:

1. **`FuzzPolicyParse` (YAML & Schema Fuzzer):**
   - **Executions:** 263,031
   - **Panics / Crashes:** 0
   - **Result:** Successfully rejects malformed inputs, unknown fields, and corrupted UTF-8 without panicking.
2. **`FuzzScannerInspection` (DLP String & Encoding Fuzzer):**
   - **Executions:** 321,339
   - **Panics / Crashes:** 0
   - **Result:** Shannon entropy, Base64/URL decoders, and regex matching handled arbitrarily nested, cyclic, and oversized payloads safely within bounded budgets.
