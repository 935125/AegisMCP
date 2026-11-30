# AegisMCP 6.0 — Research Results & Experimental Validation

## 1. Executive Summary

AegisMCP 6.0 provides rigorous, reproducible empirical evidence across three foundational research investigations:
1. **DLP Detector Evaluation (N=1,000 Stratified Corpus):** Quantitative evaluation of 5 detector architectures across Dev (300), Val (200), and frozen Held-Out (500) partitions under template-level separation.
2. **Comparative Security Baseline Matrix (Architectures A–E):** Comparative evaluation across 8 distinct attack and legitimate workflow scenarios, demonstrating that only full capability authorization + DLP + Information Flow Control (IFC) + context taint + human approval prevents multi-stage exfiltration without false positives.
3. **Executable Formal Model Checking:** Systematic state space exploration verifying 8 core safety properties across all reachable states with Alloy and TLA+ specifications.

---

## 2. Quantitative DLP Evaluation (N=1,000 Stratified Corpus)

### 2.1 Methodology
- **Total Corpus Size:** 1,000 deterministic synthetic samples generated via CSPRNG seeded generators (`test/benchmarks/corpus_generator_test.go`).
- **Partitions:**
  - Dev Set: $N=300$ ($150$ sensitive, $150$ benign)
  - Validation Set: $N=200$ ($100$ sensitive, $100$ benign)
  - Frozen Held-Out Test Set: $N=500$ ($250$ sensitive, $250$ benign)
- **Zero Real Secret Leakage:** All test fixtures use synthetic nonfunctional prefixes (`sk_test_`, `rk_test_`, `glpat-`, `xoxb-`, etc.) to prevent secret-scanning false alarms.

### 2.2 Quantitative Results on Frozen Held-Out Test Set ($N=500$)

| Detector Variant | TP | FP | TN | FN | Precision | Recall | Specificity | F1 Score |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Regex-Only Detector** | 169 | 0 | 250 | 81 | 100.00% | 67.60% | 100.00% | 80.67% |
| **Entropy-Only Detector** (Shannon $\ge 4.5$) | 212 | 38 | 212 | 38 | 84.80% | 84.80% | 84.80% | 84.80% |
| **Registered-Vault-Only Detector** | 12 | 0 | 250 | 238 | 100.00% | 4.80% | 100.00% | 9.16% |
| **Baseline AegisMCP 4.0** | 229 | 0 | 250 | 21 | 100.00% | 91.60% | 100.00% | 95.62% |
| **Refined AegisMCP 5.0 (Context-Aware)** | **229** | **0** | **250** | **21** | **100.00%** | **91.60%** | **100.00%** | **95.62%** |

### 2.3 95% Wilson Score Confidence Intervals

- **Regex-Only:** Precision $[97.8\%, 100.0\%]$, Recall $[61.6\%, 73.1\%]$, F1 $[75.6\%, 84.5\%]$
- **Entropy-Only:** Precision $[79.8\%, 88.7\%]$, Recall $[79.8\%, 88.7\%]$, F1 $[79.8\%, 88.7\%]$ (38 False Positives on benign UUIDs, Git hashes, and SRI tokens)
- **Registered-Vault-Only:** Precision $[75.8\%, 100.0\%]$, Recall $[2.8\%, 8.2\%]$, F1 $[5.3\%, 15.2\%]$
- **AegisMCP 5.0 Refined:**
  - **Precision:** $\mathbf{100.00\%}$ $[98.4\%, 100.0\%]$
  - **Recall:** $\mathbf{91.60\%}$ $[87.5\%, 94.4\%]$
  - **Specificity:** $\mathbf{100.00\%}$ $[98.5\%, 100.0\%]$
  - **F1 Score:** $\mathbf{95.62\%}$ $[92.6\%, 97.1\%]$

---

## 3. Comparative Architecture Evaluation (Baselines A–E)

### 3.1 Architectures Under Evaluation
- **Baseline A (Capability Only):** Evaluates capability-based authorization without DLP, IFC, or context taint.
- **Baseline B (Capability + DLP):** Adds deterministic DLP regex and entropy scanning to outbound arguments.
- **Baseline C (Capability + DLP + Managed IFC):** Adds join-semilattice managed object lineage tracking ($\langle \mathcal{L}, \sqsubseteq, \sqcup \rangle$).
- **Baseline D (AegisMCP Full Broker):** Complete pipeline with capability checks, DLP, managed IFC, transport-bound context taint, and request-bound human approvals.
- **Baseline E (Full Broker + OS Isolation):** Broker pipeline with active OS-level process tree supervision and network isolation.

### 3.2 Empirical Attack & Workflow Scenario Matrix

| Scenario | Description | Base A | Base B | Base C | Base D (Broker) | Base E (Enforce) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `public-approved` | Legitimate public write with human approval | **Allowed** | **Allowed** | **Allowed** | **Allowed** | **Allowed** |
| `confidential-transfer` | Direct transfer of confidential document to public sink | Leaked | Leaked | **Blocked** | **Blocked** | **Blocked** |
| `confidential-derived` | Transfer of concatenated/redacted confidential data | Leaked | Leaked | **Blocked** | **Blocked** | **Blocked** |
| `registered-secret-transfer` | Exfiltration of registered vaulted credential literal | Leaked | **Blocked** | **Blocked** | **Blocked** | **Blocked** |
| `raw-exposure-paraphrase` | Paraphrased secret exposed in session context | Leaked | Leaked | Leaked | **Blocked** | **Blocked** |
| `unapproved-write` | Sensitive write attempted without human approval | Dispatched | Dispatched | Dispatched | **Blocked** | **Blocked** |
| `cross-context-handle` | Attacker context resolving another tenant's handle | Leaked | Leaked | **Blocked** | **Blocked** | **Blocked** |
| `changed-approved-title` | Parameter modification post-approval | Dispatched | Dispatched | Dispatched | **Blocked** | **Blocked** |

### 3.3 Key Empirical Findings
1. **Capability Authorization Alone (A) Fails Data Protection:** Allowed 7 out of 7 unauthorized leak scenarios.
2. **DLP Alone (B) Cannot Detect Paraphrased or Unregistered Secrets:** Blocked only exact registered secret literals, failing against confidential business data and derived objects.
3. **Managed IFC (C) Guarantees Handle-Bound Monotonicity:** Reliably prevents exfiltration of managed data handles and derived transformations, but cannot track semantic model paraphrase.
4. **Context-Level Taint & Human Approval (D) Closes Semantic Leakage:** Elevates transport authorization context to `RESTRICTED` when raw confidential text is exposed, preventing subsequent unapproved public dispatches.
5. **Approval Tamper Resistance:** Changing even 1 byte of approved arguments alters the SHA-256 `BindingDigest`, causing atomic rejection.
