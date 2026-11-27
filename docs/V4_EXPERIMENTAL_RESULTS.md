# AegisMCP 4.0 — Experimental Results & Quantitative Evaluation (`docs/V4_EXPERIMENTAL_RESULTS.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Quantitative DLP Scanner Accuracy (60-Item Ground Truth Corpus)

Evaluated against an expanded 60-item test corpus containing authentic credentials, high-entropy tokens, private keys, benign hashes, UUIDs, Base64 strings, and code snippets:

- **Total Corpus Size ($N$):** 60 items
- **True Positives ($TP$):** 28
- **True Negatives ($TN$):** 29
- **False Positives ($FP$):** 1 (High-entropy benign Base64 greeting string)
- **False Negatives ($FN$):** 2 (Ambiguous raw hex string without prefix; raw Postman format)
- **Precision:** $\frac{TP}{TP + FP} = \frac{28}{28 + 1} = 96.55\%$
- **Recall:** $\frac{TP}{TP + FN} = \frac{28}{28 + 2} = 93.33\%$
- **F1 Score:** $2 \times \frac{P \times R}{P + R} = 94.92\%$

---

## 2. Research Pilot Corpus Execution Results

Execution of `TestBaselineComparisonResearchMatrix` and `TestBaselineE_WithOSNetworkEnforcement` yielded:

- **Pass Rate:** 100% across all scenarios.
- **Zero Side Effects on Deny:** Blocked operations produced exactly 0 upstream API calls and 0 credential retrievals from the vault.
- **Single Scoped Retrieval on Allow:** Allowed operations produced exactly 1 scoped credential retrieval and 1 upstream call.
- **Approval Replay Immunity:** Every allowed sensitive write rejected replay of its exact approval token.
