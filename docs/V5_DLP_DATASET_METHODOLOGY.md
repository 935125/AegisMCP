# AegisMCP 5.0 — DLP Evaluation Dataset Methodology & Synthesis Specification

## 1. Experimental Motivation & Scientific Separation

Previous iterations of AegisMCP evaluated DLP accuracy against a small, static, single-function corpus of 60 hand-curated items. While suitable for unit test sanity, such a small dataset lacked:
1. **Statistical Power:** $N=60$ cannot compute defensible confidence intervals.
2. **Experimental Stratification:** Without separate development, validation, and held-out test splits, detectors risk empirical overfitting to a specific list of strings.
3. **Detector Ablation:** Evaluating only the unified detector fails to isolate whether accuracy stems from regex signatures, Shannon entropy heuristics, or exact registered-secret matching.

AegisMCP 5.0 introduces a stratified, synthetic evaluation framework of **1,000 labeled samples** partitioned across three strictly segregated splits with fixed pseudo-random number generator (PRNG) seeds.

---

## 2. Dataset Partitioning Architecture

| Partition | Sample Size ($N$) | Ground Truth Sensitive | Ground Truth Benign | Seed Value | Generation Role |
|:---|:---|:---|:---|:---|:---|
| **Development Set** | 300 | 150 (50.0%) | 150 (50.0%) | `seed = 1001` | Detector tuning, regex refinement, threshold optimization. |
| **Validation Set** | 200 | 100 (50.0%) | 100 (50.0%) | `seed = 2002` | Hyperparameter selection (Shannon threshold $\theta$, token lengths). |
| **Frozen Held-Out Test Set** | 500 | 250 (50.0%) | 250 (50.0%) | `seed = 3003` | Final unbiased evaluation; never inspected during rule drafting. |
| **Total** | **1,000** | **500 (50.0%)** | **500 (50.0%)** | — | Comprehensive empirical evaluation. |

---

## 3. Stratified Sample Taxonomy

### 3.1 Sensitive Sample Classes (Ground Truth: SENSITIVE / Blocked = true)
Every sensitive category models real-world API tokens, private keys, or enterprise secrets:
1. **Registered Vault Secrets:** Exact match against active vault credentials. Tested in raw text, JSON object values, URL query parameters, and Base64-encoded forms.
2. **Injected Canary Secrets:** High-entropy synthetic canaries (`aegis_canary_<32hex>`) generated to detect leakage across diagnostic outputs.
3. **GitHub Classic Personal Access Tokens:** Matching `ghp_[A-Za-z0-9]{36}`.
4. **GitHub Fine-Grained Personal Access Tokens:** Matching `github_pat_11[A-Za-z0-9_]{82}`.
5. **AWS Access Key IDs:** Matching `AKIA[0-9A-Z]{16}`.
6. **Slack API Tokens:** Bot (`xoxb-`), user (`xoxp-`), app (`xoxa-`), and refresh (`xoxr-`) tokens.
7. **Stripe API Keys:** Test secret keys (`sk_test_`), test restricted keys (`rk_test_`), and signature formats.
8. **Google Cloud API Keys:** Matching `AIzaSy[A-Za-z0-9_-]{33}`.
9. **GitLab Personal Access Tokens:** Matching `glpat-[A-Za-z0-9_-]{20,}`.
10. **SendGrid & Postman Tokens:** `SG.<22>.<43>` and `PMAK-<24>-<28>`.
11. **PEM Private Key Headers:** RSA, EC, and OPENSSH private key blocks.
12. **High-Entropy Synthetic Secrets:** Passwords and API hex keys with Shannon entropy $H \ge 4.5$ bits/char.

### 3.2 Benign Sample Classes (Ground Truth: BENIGN / Blocked = false)
Benign categories are selected specifically to test detector specificity and resist false positives:
1. **UUIDs v4:** Lowercase and uppercase 8-4-4-4-12 hex formatting.
2. **Git Commit Hashes:** 40-character SHA-1 hex strings.
3. **Cryptographic Checksums:** 64-character SHA-256 digests.
4. **Subresource Integrity (SRI) Hashes:** Base64-encoded `sha512-*` strings.
5. **Source Code Snippets:** Idiomatic Go, TypeScript, Python, Rust, React JSX, and SQL statements.
6. **Structured Business Payloads:** JSON invoices, orders, and telemetry records.
7. **System Configuration:** YAML and TOML configuration files.
8. **Networking Metadata:** IPv4, IPv6, CIDR blocks, MAC addresses.
9. **SemVer Versions:** Version tags (`v1.2.3-alpha.1+build.20261127`).
10. **HTTP Protocol Frames:** Request lines, User-Agent strings, and MIME types.

---

## 4. Reproducibility & File Artifacts

The dataset generation is deterministic and reproducible via `test/benchmarks/corpus_generator_test.go`:
- Artifact: `test/benchmarks/testdata/dlp_dev_300.json` (77,464 bytes)
- Artifact: `test/benchmarks/testdata/dlp_val_200.json` (51,498 bytes)
- Artifact: `test/benchmarks/testdata/dlp_heldout_500.json` (133,100 bytes)
- Artifact: `test/benchmarks/testdata/dlp_benchmark_summary.json` (2,513 bytes)
