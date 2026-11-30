# AegisMCP 5.0 — Formal Information Flow Control (IFC) 4.0 & Lattice Monotonicity

## 1. Mathematical Formalism: The AegisMCP Classification Semilattice

Information Flow Control in AegisMCP 5.0 is modeled as a bounded join-semilattice:
$$\langle \mathcal{L}, \sqsubseteq, \sqcup, \bot, \top \rangle$$

### 1.1 Universe of Discourse ($\mathcal{L}$)
The set of security classifications is totally ordered:
$$\mathcal{L} = \{ \text{Public}, \text{Internal}, \text{Confidential}, \text{Restricted}, \text{Secret} \}$$

Numerically mapped to $\mathbb{N}_0$:
$$\text{Public} (0) \prec \text{Internal} (1) \prec \text{Confidential} (2) \prec \text{Restricted} (3) \prec \text{Secret} (4)$$

- **Bottom Element ($\bot$):** $\bot = \text{Public} = 0$. Represents universally accessible, unclassified information.
- **Top Element ($\top$):** $\top = \text{Secret} = 4$. Represents non-exportable credentials, private keys, and vaulted secrets.

### 1.2 Partial Order ($\sqsubseteq$)
For any $a, b \in \mathcal{L}$:
$$a \sqsubseteq b \iff a \le b$$
The relation $\sqsubseteq$ satisfies the standard partial order axioms:
1. **Reflexivity:** $\forall a \in \mathcal{L}: a \sqsubseteq a$.
2. **Antisymmetry:** $\forall a, b \in \mathcal{L}: (a \sqsubseteq b \land b \sqsubseteq a) \implies a = b$.
3. **Transitivity:** $\forall a, b, c \in \mathcal{L}: (a \sqsubseteq b \land b \sqsubseteq c) \implies a \sqsubseteq c$.

### 1.3 Least Upper Bound / Join Operation ($\sqcup$)
The join operator $\sqcup: \mathcal{L} \times \mathcal{L} \to \mathcal{L}$ computes the least upper bound:
$$a \sqcup b = \max(a, b)$$

The join operator satisfies the following algebraic properties:
1. **Idempotence:**
   $$\forall a \in \mathcal{L}: a \sqcup a = a$$
2. **Commutativity:**
   $$\forall a, b \in \mathcal{L}: a \sqcup b = b \sqcup a$$
3. **Associativity:**
   $$\forall a, b, c \in \mathcal{L}: (a \sqcup b) \sqcup c = a \sqcup (b \sqcup c)$$
4. **Monotonicity (Dominance):**
   $$\forall a, b \in \mathcal{L}: a \sqsubseteq (a \sqcup b) \quad \text{and} \quad b \sqsubseteq (a \sqcup b)$$
5. **Least Upper Bound Property:**
   $$\forall a, b, c \in \mathcal{L}: (a \sqsubseteq c \land b \sqsubseteq c) \implies (a \sqcup b) \sqsubseteq c$$
6. **Bottom Identity & Top Dominance:**
   $$a \sqcup \bot = a \quad \text{and} \quad a \sqcup \top = \top$$

---

## 2. DAG Lineage and Transformation Semantics

### 2.1 Objects and Lineage Nodes
Every tracked entity in AegisMCP is represented as a lineage node $O = \langle \text{ID}, \mathcal{C}, \text{ContextID}, \mathcal{P}, \text{Digest}, \text{TTL} \rangle$:
- $\text{ID} \in \Sigma^*$: High-entropy opaque object identifier (`obj_<32hex>`).
- $\mathcal{C} \in \mathcal{L}$: The classification label.
- $\text{ContextID}$: The bound transport session identifier.
- $\mathcal{P} \subseteq \Sigma^*$: The set of parent object IDs.
- $\text{Digest} = \text{SHA-256}(\text{Content})$: Cryptographic integrity checksum.
- $\text{TTL} \in \mathbb{R}^+$: Expiration timestamp.

### 2.2 Trusted Transformation Semantics
When a transformation $T \in \{ \text{Concat}, \text{Project}, \text{Redact}, \text{Filter}, \text{Summarize} \}$ produces a derived object $O_{\text{derived}}$ from parent objects $\{ O_1, O_2, \dots, O_k \}$:
$$\mathcal{C}(O_{\text{derived}}) = \bigsqcup_{i=1}^k \mathcal{C}(O_i)$$
$$\text{ExpiresAt}(O_{\text{derived}}) \le \min_{i=1}^k \text{ExpiresAt}(O_i)$$

**Non-Declassifying Invariant:** No standard transformation primitive $T$ can lower the classification label:
$$\forall O_{\text{derived}} \in \text{Transform}(\{ O_1, \dots, O_k \}): \mathcal{C}(O_{\text{derived}}) \ge \max_{i=1}^k \mathcal{C}(O_i)$$
Even if an agent executes `Redact` or `Summarize`, the resulting object remains at the classification of its most sensitive input.

### 2.3 Authorized Declassification
Declassification is modeled as a guarded non-lattice state transition:
$$\text{Declassify}: O \times \text{ApprovalChallenge} \times \text{HumanSignature} \to O'$$
Subject to:
1. $\text{HumanSignature}$ is validly authenticated via the Management API.
2. The approval challenge contains the exact canonical SHA-256 digest of $O$.
3. The operation logs a permanent, immutable `DeclassificationRecord`.

---

## 3. Formal Non-Interference Theorems

### 3.1 Strong Non-Interference
Let $\sigma_1, \sigma_2$ be two runtime memory states of the agent session.
Let $=_L$ denote observational equivalence at security level $L \in \mathcal{L}$:
$$\sigma_1 =_L \sigma_2 \iff \forall o \in \text{Objects}: \mathcal{C}(o) \sqsubseteq L \implies \text{val}(\sigma_1, o) = \text{val}(\sigma_2, o)$$

**Theorem 1 (Non-Interference of High Inputs):**
If $\sigma_1 =_L \sigma_2$ and the system transitions to $\sigma_1'$ and $\sigma_2'$ under execution of tool operations without human approval, then:
$$\sigma_1' =_L \sigma_2'$$

*Proof Sketch:*
Every information transfer to an external sink destination $D$ with clearance $\text{Clearance}(D)$ requires:
$$\mathcal{C}(\text{Payload}) \sqsubseteq \text{Clearance}(D)$$
If $\mathcal{C}(\text{Payload}) \not\sqsubseteq \text{Clearance}(D)$, the transfer is denied with `IFC_VIOLATION`. Since low-security sinks $D$ have $\text{Clearance}(D) = \text{Public} = \bot$, any payload derived from inputs with classification $> \bot$ is blocked. Therefore, low-security outputs cannot vary as a function of high-security inputs. $\blacksquare$

---

## 4. Empirical Property-Based Verification

All theorems and lattice invariants are continuously verified by automated property tests in `internal/provenance/lattice_formal_test.go`:
- `TestLatticePartialOrderAxioms`: Verifies Reflexivity, Antisymmetry, and Transitivity across the entire universe $\mathcal{L}^3$.
- `TestLatticeBoundedSemilatticeInvariants`: Verifies Idempotence, Commutativity, Associativity, Monotonicity, and Least Upper Bound across $\mathcal{L}^3$.
- `TestDAGLineageMonotonicityUnderTransformations`: Exhaustively verifies all 64 combinations of parent classifications and transformation primitives.
- `TestWorkspaceCrossTaintIsolationInvariant`: Verifies cross-workspace isolation and unconditional non-exportability of `ClassSecret`.
