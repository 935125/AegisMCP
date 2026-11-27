# AegisMCP 4.0 — Information Flow Control 3.0 & Lattice Formal Model (`docs/V4_IFC_FORMAL_MODEL.md`)

**Date:** 2026-11-27  
**Version:** 4.0.0  

---

## 1. Information Flow Lattice $(\mathcal{L}, \sqsubseteq, \sqcup, \sqcap)$

AegisMCP 4.0 defines data classifications over a totally ordered finite lattice $\mathcal{L}$:
$$\mathcal{L} = \{ \text{Public}, \text{Internal}, \text{Confidential}, \text{Restricted}, \text{Secret} \}$$

$$\text{Public} \sqsubset \text{Internal} \sqsubset \text{Confidential} \sqsubset \text{Restricted} \sqsubset \text{Secret}$$

### Properties
1. **Monotonic Join ($\sqcup$):**
   $$c_1 \sqcup c_2 = \max(c_1, c_2)$$
2. **Composite Lineage Join:**
   For any derived object $O_{\text{derived}}$ with parents $\{P_1, \ldots, P_k\}$:
   $$c(O_{\text{derived}}) = \bigsqcup_{i=1}^k c(P_i) = \max_{i=1}^k c(P_i)$$
3. **Secret Non-Exportability Invariant:**
   $$\forall D \in \text{Destinations}, \quad \text{Transfer}(O, D) = \text{DENY} \iff c(O) = \text{Secret}$$
   Secrets (vaulted credentials) can never be transferred, exposed, or exported to any external tool or sink.

---

## 2. Distinction Between Information States

| State ID | State Description | Tracking Mechanism | Enforcement Boundary |
|---|---|---|---|
| **S-1** | **Managed Object Provenance** | Opaque handles (`data_*`), SHA-256 content hashes, parent lineage DAG in SQLite. | Exact handle resolution; transfer blocked if $c(O) > c(D)$. |
| **S-2** | **Raw Context Exposure** | Parameter `expose_raw: true` unpacks content into the LLM context window. | Atomically elevates connection context taint: $T_{\text{session}} \leftarrow T_{\text{session}} \sqcup c(O)$. |
| **S-3** | **Context-Level Taint** | Monotonic high-water mark of all sensitive data ever revealed to the prompt. | Outbound sink operations blocked if $T_{\text{session}} > c(D_{\text{clearance}})$. |
| **S-4** | **Workspace Boundaries** | Isolation of files and handles to a specific local project directory. | Cross-workspace transfer blocked unless `AllowCrossWorkspace` explicitly configured. |

---

## 3. Trusted Transformations & Authorized Declassification

The 6 verified transformation primitives are:
- `CONCATENATION`: Joins multiple objects. Output classification is the lattice join.
- `FIELD_PROJECTION`: Extracts specific keys or JSON fields. Preserves parent classification.
- `REDACTION`: Masks patterns (e.g. `[REDACTED]`). **Key Invariant:** Redaction alone *never* lowers classification.
- `FILTER`: Applies row or line predicates. Preserves parent classification.
- `METADATA_EXTRACT`: Obtains structural metadata. Preserves parent classification.
- `SUMMARIZE`: Condensation / abstraction. Preserves parent classification.

### Authorized Declassification (`Declassify`)
Declassification from $c_{\text{source}} \to c_{\text{target}}$ where $c_{\text{target}} \sqsubset c_{\text{source}}$ is strictly fail-closed:
1. Requires explicit capability policy grant (`allow_declassification: true`).
2. Requires verified, non-empty auditable justification string.
3. Produces a durable `DeclassificationRecord` logged in provenance audit.
4. Generates a new distinct opaque handle (`data_*`), preventing retroactive mutation of the parent object.
