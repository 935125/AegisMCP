# Lineage loss and context exposure

Managed lineage tracks bytes transformed inside AegisMCP. It cannot follow arbitrary computation, memory, paraphrasing or external tool use inside a model or its host.

## Managed and raw paths

`aegis_read_document` returns a managed handle and provenance metadata by default. The actual document bytes are stored privately and are not included in the result unless `expose_raw=true`. Trusted transformations produce another managed handle whose effective classification joins its parents. Metadata and classifications visible to the caller are not a promise of zero information leakage.

When raw document content is requested, or raw output is returned by the worker proxy, the service raises the bound authorization context's exposure classification before replying. This records exposure to the caller; it does not establish what an LLM subsequently read, remembered or derived.

```text
exposure(context) = maximum classification of managed raw data exposed
```

A lower-label raw result never reduces the high-water mark. Returning only an opaque handle does not count as raw document exposure.

## Output decisions

The implementation distinguishes verified managed lineage, exposure-derived restrictions and unmanaged/unknown provenance. A protected managed write must satisfy both its object's flow rules and the context's exposure restrictions. The current broker rejects unmanaged outbound publication even in an otherwise public context; missing lineage is not converted into PUBLIC authority.

After CONFIDENTIAL exposure, an unmanaged paraphrase to a public sink is denied before scoped credential resolution or provider execution. Ordinary human approval cannot override this mandatory flow prohibition. Declassification and exact source/destination-bound downgrade authorization are not implemented and therefore fail closed.

## Lifecycle and concurrency

The persistent service currently has one application principal and one shared authorization context across its bridge connections. The gateway ignores client-selected session IDs. Reconnection therefore preserves exposure, and tool execution is serialized across streams sharing the context.

Before serving clients, the daemon persists the context identifier with a conservative recovery checkpoint. On restart it retains the identifier and restores RESTRICTED exposure. This also blocks a previously clean context after a routine restart. It does not infer whether a model discarded information, and there is no implemented automatic or human UI action to clear exposure safely.

This is a security/availability trade-off. A model that reads sensitive material may subsequently be unable to perform an unrelated, otherwise legitimate public write. Shared contexts can spread that restriction to another client using the same service principal. A future reset requires a trusted lifecycle policy with an explicit argument about retained model state and authorized separation; accepting a new caller string is insufficient.

## Scope of evidence

The [gateway integration test](../internal/gateway/gateway_test.go) checks actual handle-only/raw behavior, trusted labels, confidential derivatives, public output denial and unchanged credential/provider counters. The [daemon test](../cmd/aegis/main_test.go) exercises separate connections, human approval, a real synthetic worker, audit persistence and restart exposure. These tests do not execute or trace an external model's internal reasoning and do not cover off-gateway commands.
