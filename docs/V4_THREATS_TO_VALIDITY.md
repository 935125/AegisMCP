# AegisMCP 4.0 — Threats to Validity (`docs/V4_THREATS_TO_VALIDITY.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Construct Validity

- **Synthetic Test Fixtures:** Automated tests utilize synthetic tokens (e.g. `ghp_mock...`) rather than active production secrets to respect non-negotiable security rules. Detection algorithms rely on standard token structure, Shannon entropy, and cryptographic hashing, which mirror authentic credentials without risk.
- **Proxy Simulation:** Network latency benchmarks use local loopback servers to measure core pipeline latency without internet jitter.

---

## 2. Internal Validity

- **Deterministic Evaluation:** Ground truth classifications are labeled manually and validated with programmatic unit tests.
- **Fail-Closed Accounting:** Every blocked operation is verified to result in exactly zero side-effect calls and zero credential retrievals.

---

## 3. External Validity

- **Host Specificity:** Windows 11 host environment with Intel i5 processor. Egress enforcement models reflect Windows APIs (Job Objects, Windows Filtering Platform). Linux cgroups and iptables equivalents represent separate platform drivers.
- **LLM Paraphrasing Boundaries:** Context-level taint acts conservatively. If an LLM completely alters the phrasing of confidential data, taint tracking successfully prevents transfer by tainting the entire context window, even though exact linguistic lineage is lost.
