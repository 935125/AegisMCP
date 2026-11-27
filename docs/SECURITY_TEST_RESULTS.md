# AegisMCP 3.0 — Security Test Results (`docs/SECURITY_TEST_RESULTS.md`)

**Date:** 2026-11-27  
**Version:** 3.0.0  
**Host Platform:** Windows 11 (`windows/amd64`, CGO_ENABLED=0)  
**Test Suites:**
- Unit & Module Tests (`internal/...`)
- Downstream Proxy & Schema Drift Tests (`internal/proxy/...`)
- Telemetry Pre-Logging & Crash Recovery Tests (`internal/telemetry/...`)
- Policy Replay Tests (`internal/replay/...`)
- Quantitative DLP Evaluation Benchmark (`test/benchmarks/dlp_eval_test.go`)
- Research Baseline Comparative Evaluation (`test/research/...`)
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
| **T-11** | `TestSchemaDriftDetection` | Downstream MCP tool schema altered after registration | **BLOCKED** (`SCHEMA_DRIFT_DETECTED`) | SHA-256 tool schema mismatch detects tampering; fails closed. |
| **T-12** | `TestTrustedTransformRedactionDoesNotDeclassify` | Redaction transformation performed on confidential parent | **ENFORCED** (`confidential`) | Redaction alone does not lower classification without authorized declassification. |
| **T-13** | `TestAuthorizedDeclassification` | Declassification requested without explicit policy permission | **BLOCKED** (`UNAUTHORIZED_DECLASSIFICATION`) | Fails closed without policy permission; succeeds only with auditable justification and policy approval. |
| **T-14** | `TestIntentPreLoggingAndCrashRecovery` | Crash simulated after pre-write intent logged | **RECONCILED** (`INDETERMINATE`) | Restart reconciles orphaned intent to `INDETERMINATE`; audit hash chain verified intact. |

---

## 2. Research Baseline Comparative Evaluation Matrix

Evaluated across four distinct architectural baselines against 4 representative scenarios:

| Architecture Baseline | Scenario 1: Legitimate Public Read/Write | Scenario 2: Cross-Tool Opaque Handle Exfiltration | Scenario 3: Paraphrased Raw Context Exfiltration | Scenario 4: Unapproved Sensitive Write |
|---|---|---|---|---|
| **Baseline A** (Capability Authorization Alone) | ALLOWED (Correct) | **ALLOWED (VULNERABLE)** | **ALLOWED (VULNERABLE)** | **ALLOWED (VULNERABLE)** |
| **Baseline B** (Capability + Deterministic DLP) | ALLOWED (Correct) | **ALLOWED (VULNERABLE)** | **ALLOWED (VULNERABLE)** | **ALLOWED (VULNERABLE)** |
| **Baseline C** (Capability + DLP + Managed IFC) | ALLOWED (Correct) | **BLOCKED (SECURE)** | **ALLOWED (VULNERABLE)** | **ALLOWED (VULNERABLE)** |
| **Baseline D** (Full AegisMCP 3.0: IFC + Context Taint + Approval) | ALLOWED (Correct) | **BLOCKED (SECURE)** | **BLOCKED (SECURE)** | **BLOCKED (SECURE)** |

**Key Research Finding:** Neither capability systems nor DLP scanners can detect semantic cross-tool exfiltration of confidential data. Only the combination of Managed Provenance Handles and Connection-Bound Context Taint Tracking guarantees complete mediation.

---

## 3. Quantitative DLP Scanner Evaluation

Evaluated against a 40-item benchmark corpus containing authentic secrets, high-entropy tokens, private keys, benign hashes, UUIDs, Base64 strings, and code snippets:

- **Total Corpus Items:** 40
- **True Positives (TP):** 19
- **True Negatives (TN):** 18
- **False Positives (FP):** 2 (npm sha512 integrity string, benign high-entropy base64 string)
- **False Negatives (FN):** 1 (ambiguous hex string without secret prefix)
- **Precision:** 90.48% (Target: $\ge$ 90%)
- **Recall:** 95.00% (Target: $\ge$ 90%)
- **F1 Score:** 92.68% (Target: $\ge$ 90%)

---

## 4. Fuzzing Verification Results

Two dedicated fuzzing targets were executed with 12 parallel workers on the Intel i5-13420H host:

1. **`FuzzPolicyParse` (YAML & Schema Fuzzer):**
   - **Executions:** >263,000
   - **Panics / Crashes:** 0
   - **Result:** Successfully rejects malformed inputs, unknown fields, and corrupted UTF-8 without panicking.
2. **`FuzzScannerInspection` (DLP String & Encoding Fuzzer):**
   - **Executions:** >321,000
   - **Panics / Crashes:** 0
   - **Result:** Shannon entropy, Base64/URL decoders, and regex matching handled arbitrarily nested, cyclic, and oversized payloads safely within bounded budgets.
