# Provenance security invariants and evidence

These are scoped implementation invariants exercised by tests. Passing tests is not a mathematical proof, exhaustive state-space exploration or independent security review.

| Invariant | Enforcement | Regression evidence |
|---|---|---|
| Handle ownership | Resolve/ResolveContent/ValidateContent check the trusted context and expiry | TestCrossContextAccessDenied; TestInvalidParentReferencesFailClosed |
| Immutable content and metadata | Private content plus copies of objects, parents and returned bytes | TestReturnedMetadataAndContentAreImmutableSnapshots; TestConcurrentSnapshotMutationCannotAffectAuthorization |
| Monotonic inheritance | Parent join recomputed during child insertion; child expiry bounded by parents | TestClassificationInheritance; TestExpiredParentsCannotCreateLongLivedChildren; TestManagedTrustedTransformsPreserveJoin |
| Bounded acyclic lineage | Existing parents only; same-owner/verified parents; depth, parent, object and aggregate-content limits; full DAG validation on load | TestObjectValidationAndGraphBounds; TestRandomizedMonotonicLineageAndOwnership |
| No caller-authorized downgrade | Declassify always refuses; downgrade transformation is not in the accepted instruction set | TestCallerBooleanCannotAuthorizeDeclassification; TestTrustedTransformRedactionDoesNotDeclassify |
| Secret objects cannot be exported | EvaluateTransfer rejects SECRET and unknown destination labels | TestSecretNonExportable; fuzz seeds and invalid-label tests |
| No body substitution | Stored byte hash and exact publication body are checked independently by broker | Gateway managed publication integration; broker substitution regressions |
| Trusted source/sink labels | Fixed synthetic resource registry and fixed public publication sink | TestMCPClientManagedFlowApprovalReplayAndExposure rejects caller downgrade before provider invocation |
| Exposure cannot be reset by client fields | Service-owned context, monotonic exposure, shared execution lock and conservative restart checkpoint | Identity exposure tests; TestDaemonEndToEnd reconnect/restart checks |
| Durable provenance is verified | DPAPI-bound content/metadata envelope and verified graph loaded before use; persistence failure cannot publish a new object | TestDurableDAGRestartsAndFailureDoesNotPublish; TestDurableCorruptionAndLegacyRecordsFailClosed; TestOpenEncryptedStoreLifecycle |

The fixed-seed randomized operation test covers generated ownership/classification/lineage sequences. Concurrent tests attempt mutation of returned snapshots. Fuzz targets cover scanner representations and provenance registration/ownership. These cover defined properties and inputs; they do not measure arbitrary semantic leakage or all concurrent state transitions.

Evidence from reproduced runs includes [IFC/scanner JSON test output](../artifacts/verification/ifc-dlp-tests-optimized.jsonl), [fuzz output](../artifacts/verification/ifc-dlp-provenance-fuzz.txt), [gateway/proxy/identity output](../artifacts/verification/mcp-daemon-worker-targeted.txt) and [real service/worker integration](../artifacts/verification/daemon-real-worker.txt). The final engineering report identifies any later source changes, reruns, unavailable race detector or remaining failed acceptance gates.

Source classification correctness still depends on trusted registration. A LineageVerified field means the runtime checked its managed lineage; it does not authenticate arbitrary real-world documents or establish that every sensitive fact was labeled correctly.
