# Managed information-flow model

This is a specification of the implemented checks and their scope. It is not a machine-checked proof, a claim of language-level noninterference or a model of all information inside an LLM.

## Labels

The business-data lattice is the total order:

```text
PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED
join(a, b) = max(a, b)
```

The implementation also has SECRET as a reserved, non-exportable credential marker. It is not an additional destination that an agent may select to permit export. Unknown labels return an error and must not become PUBLIC.

## Objects and state

Let an object be `(id, owner, source, sourceLabel, effectiveLabel, parents, transformation, hash, created, expires, policyVersion, lineageVerified)` and private immutable content bytes `B`. The hash is SHA-256 of `B`; it is a content-binding check, not proof that the source is truthful. Handles contain 128 random bits and carry no authority without an ownership/expiry check.

Trusted root registration assigns a source label. In the shipped document fixture, source/resource classification is fixed by the trusted provider registry. An agent-supplied label is only a matching assertion. For any supported derived object:

```text
child.effectiveLabel = join(child.sourceLabel, join(parent.effectiveLabel ...))
child.expires <= every parent.expires
child.owner = every parent.owner
```

`ExecuteTransform` computes bytes inside the trusted runtime. Concatenation, JSON field selection, literal redaction, JSON filtering, metadata extraction and deterministic excerpting preserve the parent join. The lower-level `Transform` API accepts bytes from trusted application code; it is not an agent-facing arbitrary transformation evaluator. Redaction and excerpting do not lower labels.

Creation validates parents and inserts the child under the store lock. Objects and content returned to callers are copies. New objects may reference only existing verified same-owner parents. Restart loading checks the whole persisted graph, metadata/content envelope, content hashes, classification inheritance and parent relationships before publishing state.

Implemented bounds are 64 parents/object, lineage depth 128, 1 MiB content/object and 32 MiB aggregate managed content. The service additionally limits object count to 10,000 and the exposed transformation tool to 16 input handles. Bound exhaustion denies new work; expiry is not an unlimited-capacity garbage collection mechanism.

## Access and output eligibility

A managed access requires a known handle, matching trusted owner context, unexpired object, verified lineage and valid content binding. This is ownership authorization rather than a claim about Bell-LaPadula read levels. Guessing or observing a handle does not remove those conditions.

For a supported outbound provider write, executable authorization requires the conjunction of:

```text
trusted principal/context match
AND typed normalized operation is valid
AND current capability authorization permits the operation
AND managed ownership, expiry and exact content checks succeed
AND every managed label <= trusted sink acceptance
AND an explicit active flow rule permits that transfer
AND context exposure permits the sink
AND outbound DLP inspection completes without a block
AND required exact approval is valid and atomically consumed
AND durable authorization/intent evidence can be written
AND scoped credential authorization succeeds
```

The current publication adapter exposes a public sink. Its trust cannot be upgraded by `destination_classification`. The broker requires managed outbound content and rejects missing provenance. A PUBLIC handle cannot authorize unrelated replacement bytes. Flow rules cannot authorize a classification write-down merely by setting `allowed: true`; explicit declassification support is unavailable.

Policy activation is held across the broker's final authorized execution section. Immutable managed content prevents mutation of checked bytes through borrowed pointers. These mechanisms and regression tests do not establish atomicity against every OS, clock, scheduler or external-provider event.

## Exposure transition

For trusted authorization context `C`, exposure starts at PUBLIC on its first creation:

```text
exposure(C) := join(exposure(C), labelOfRawResult)
```

A handle-only read returns metadata and a handle, without document bytes. Raw document/transform results and returned worker data raise exposure. Public output from a contaminated context is denied even when a referenced object is independently PUBLIC. The service serializes tool calls sharing this context.

All local bridge connections currently share one principal and context. Its identifier survives restart; a pre-service checkpoint restores RESTRICTED exposure on later startup. Inventing `session_id`, reconnecting or obtaining ordinary human approval cannot lower it. No declassification or administrative clean-context reset is implemented.

See [lineage and exposure](LINEAGE_LOSS_AND_CONTEXT_EXPOSURE.md), [regression invariants](PROVENANCE_SECURITY_INVARIANTS.md) and [limitations](IFC_LIMITATIONS.md).
