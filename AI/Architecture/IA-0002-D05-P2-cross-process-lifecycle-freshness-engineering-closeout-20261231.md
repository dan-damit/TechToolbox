# IA-0002 D05: cross-process lifecycle freshness engineering closeout

**Disposition:** Metadata publication foundation implemented and validated offline. Production enrollment, positive reservations, and native effects remain disabled. This is an engineering result, not independent certification or Stage 2 authorization.

## What is enforced

The [metadata publication boundary](../../src/TechToolbox.Agent/Retrieval/SourceIndexMetadataPublication.cs) coordinates the supported Windows file stores on the fixed semantic-index layout. Both writer stores derive that same layout. The existing manifest `store.lock` is the metadata mutex (M); coordinated mode opens it and the ledger leaf lock without creating a replacement. Writers that need a source execution-edge fence take it before M; ledger writers then take `ledger.lock`. The scoped reader takes only M and invokes read-only readers that do not reacquire it. Acquisition retries sharing/lock contention with cancellation and the existing production bound; this is not a bound on how long an inventory scan can hold M.

| Publication path | Configured-mode behavior |
|---|---|
| Ordinary manifest CAS | Checks the local predecessor under M; versions a successful write only. |
| Attempt save, normal CAS, recovery CAS | Writes under M; duplicate saves and already-compatible CAS do not advance the version. Existing validation and transition rules remain in force. |
| Ledger intent and transitions | Takes the authoritative V2 source fence, M, then the ledger lock. Rechecks the authoritative source after preliminary lookup, alongside existing binding and revision/state checks. A transition can affect legacy evidence for a different source; the metadata version is root-wide. |
| Correlated canonical publication and prepared-head resolution | Explicitly refuse in configured mode. Neither may publish around the boundary. Their unconfigured behavior is unchanged by the coordination gate. |
| Dense/lexical generations, retention, handoff and other lifecycle evidence | Not enrolled. The metadata stamp must not be used as evidence of their freshness or completeness. |

[Production composition](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs) exposes an internal coherent metadata capture, not a GC admission API. It validates the ordinary manifest, attempt and ledger populations under M, rejects incomplete or unexpected inventory, and returns no records on refusal. The standalone observer authenticates head freshness relative to a supplied stamp; it does not census all records. The planner, durable operation admission, and worker were not changed. No caller turns the stamp into a reservation, approval consumption or execution capability.

## Publication and recovery

- The fixed binding identifies the domain and both store paths. The current-user authority authenticates the head with a separate metadata purpose, without changing canonical-head signing. The head includes the binding digest, revision, predecessor digest, phase, record kind/name, stage identifier, before/after record digests, and key ID.
- After local validation under M, a participating writer flushes and replaces the head with `Publishing(n+1)` **before** staging or replacing the evidence record. It flushes and replaces the record, then verifies installed bytes and checks the affected directory for unexplained stages before installing `Clean(n+1)`. It cannot publish clean in cleanup. A coordinated failure preserves any remaining stage; there is no automatic replay, rollback, repair, or version reset.
- A dirty head or pending head stage yields `RecoveryRequired`, including after process death releases M. Invalid or missing required state, a last-record digest mismatch, or a known revision regression, same-revision fork or domain change yields `Conflict`. A strictly newer authenticated stamp in the same domain yields `Stale` relative to the supplied stamp. An unchanged clean stamp yields `Current` in this scope only; coherent capture additionally requires a complete validated metadata population.
- Recognized layouts with no binding/head/stage markers retain legacy behavior. Present-but-invalid state does not silently select legacy mode, and a writer does not switch fence modes mid-call. There is no runtime enrollment or provisioning command. The fixtures seeded synthetic genesis bytes and lock files; no production roots were enrolled.

## Limits and deviations from Astra's design

This is not a lifecycle-wide version. It does not complete Astra's F1–F3 or change existing diagnostic and census callers into coordinated readers. Instead of holding only short bookend leases around a broad scan, the internal metadata capture holds M during this narrower scan. Existing Windows record readers can deny replace sharing; holding M avoids creating a writer interruption by racing those readers. Broad inventories should not hold this mutex without a separate cost and lock-order review.

The file protocol does not provide power-loss certification, pinned native root/object identity, exclusion of external or downlevel writers, a rollback-resistant anchor, or a proof that no earlier record changed outside the protocol. A known newer stamp can detect an older head; a fresh process with no trusted anchor cannot infer that a valid older state was restored. Removing every marker can look unconfigured. Path checks are not a substitute for native identity or writer exclusion. Clean means the managed write and readback completed; it does not authorize recovery or an effect.

Before any positive reservation, establish complete physical, retention, handoff and canonical writer coverage, coordinated enrollment and recovery, and a final comparison over the same full lifecycle domain used by the assessment. Reservation and approval consumption must still publish atomically against that expected state, with independent worker/effect-time revalidation and the approved native identity checks. The version/expected-state contract can map to a future SQLite transaction; this increment neither introduces SQLite nor grants filesystem effects through a database transaction.

## Validation

Windows, .NET SDK `10.0.405`, `net10.0`, xUnit v2/VSTest, cached dependencies, isolated `TT_LocalDataRoot` beneath the temp directory. No package acquisition or intentional network access. The final commands from the parent root were:

```powershell
$filter = 'FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~PersistentAttemptCompareExchangeTests|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.DryRunPersistsIncompleteInventory|FullyQualifiedName~SourceIndexGenerationInventoryTests.MissingAttemptGeneration|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests.ValidCompletedLedgerWithMissingHistoricalGenerations|FullyQualifiedName~GenerationIncarnationTests.DifferentIncarnationAlreadyPresent|FullyQualifiedName~GenerationLifetimeCoordinationTests.RetrievalRevalidatesPublication'
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --filter $filter
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0
```

**50 passed, 0 failed, 0 skipped.** The helper is excluded from the parent count; the cross-process cases invoke it out of process with `dotnet vstest` on the already-built assembly. Tests cover shared revisions, exact attempt CAS, duplicates, scoped capture under contention, incomplete evidence, loss of a required mutex, changed record bytes, refusal of a nonparticipating writer, an older authenticated head relative to a known stamp, a real interrupted manifest write, and managed process termination after dirty publication. Existing filtered regressions exercise fail-closed GC, incomplete dry-run/inventory, historical ledger evidence, generation-incarnation replacement, and lifetime revalidation. The test build emitted warnings in existing test sources. The final production build completed with **0 warnings and 0 errors**. Native feasibility, real deletion, power loss, and enrollment were not tested.

Campaign-scoped `git diff --check` passed, with line-ending notices. Applying the ten-file GC-CERT-04 overlay to the earlier 47-entry manifest and hashing working-tree bytes matched **46/47** entries. The only change within that baseline is the intended production-composition edit fingerprinted below. All five protected native-test inputs matched; no native tests were selected. The parent and Agent contain unrelated pre-existing owner edits; no staging, commit, reset, stash or push was performed.

## Source fingerprint manifest

SHA-256 of exact working-tree bytes. Relative paths are rooted at the parent repository. The historical Agent HEAD and parent gitlink are `d473d19d914057e70f5ca0e3b8ef09434306becb`; parent HEAD is `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc`. Prior `PASS_WITH_LIMITATIONS` applies to the certified baseline and overlay, not this delta.

```text
792FC1B01A9D776A7E7DDA9341EBFA91ED9C5878BF367430750D23DF8A70B22E  src\TechToolbox.Agent\Retrieval\CanonicalPublicationTrustAuthority.cs
ED6C5A0BC2CE9CB4148DA3A67CCEC9B0634A139386D24E3289AE7B91256C77D6  src\TechToolbox.Agent\Retrieval\PersistentSourceIndexManifestStore.cs
0C0734A344C649D1D0F7F77636F1BB0F6FE6D5426E4BB880994D7781343DF65E  src\TechToolbox.Agent\Retrieval\ProductionSourceIndexLifecycle.cs
0286BAD2B2B3E0B7423E242A7C44052FEB09F6BE37F14ED863D3ED5CF5951A62  src\TechToolbox.Agent\Retrieval\SemanticIdentityResolutionLedgerStore.cs
792940FD21B0BDA379AE33F9D16069394362ADC5626FACF5F6CF4F3224534030  src\TechToolbox.Agent\Retrieval\SourceIndexMetadataPublication.cs
462A55007F47F19C047380E2F24BF4105304789408870239FFE827DC82A8C8A4  src\TechToolbox.Agent\Tests\SourceIndexMetadataPublicationTests.cs
2FBAC6AE1F85B934B8B5F149F80205CA95A7523B574988EC09FCE7E1FEEAD0C7  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md
8A709EF22F6F6B7335145A6714860A56539F28FE6B252FC2F36DC6BCFB7E969A  AI\Architecture\IA-0002-D05-P2-production-integration-architecture.md
154128F7A85905F34C46E817A81704B3995EB1D73D25DE1F52152067E09BF2E4  AI\Architecture\IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md
ABD736E205D3ED7C68037A38A7A44DB0D9C6AD0EB4E2A21E9FEEB06BCF32FAEA  AI\Architecture\IA-0002-D05-P2-production-integration-repair-source-sha256.txt
6AE28A40D4C7D4B1CE6E7E537D47372E8675533CF72C6CC8E9953149BDA78406  AI\Architecture\IA-0002-D05-P2-production-integration-gc-cert-04-independent-delta-certification-20261231.md
AF74B99755B9C6899F69B8817B1CB323883D274705EC6C7BE4BEC0C0D290BED2  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

## Independent Luna High handoff

1. Recompute the manifest and verify the certified 47-entry overlay apart from the declared composition delta. Treat the six campaign source/test files and this closeout as the review scope, not the dirty worktrees.
2. Independently trace each writer and lock order, including recovery attempt CAS, duplicate writes, provisioned lock loss, and refusal of correlated/prepared canonical publishers. Confirm no planner, worker, or reservation-store path consumes the stamp for authority.
3. Rerun the offline commands in a new isolated root. Review the process-death fixture as managed interruption evidence only. Focus fault review on failure before/after each head replacement, evidence staging and readback, same-revision forks and known rollback, and incomplete inventory with a clean head.
4. Report independently whether the metadata-only contract holds and list any blockers. Do not certify global lifecycle freshness, enrollment, anti-rollback, power-loss durability, or native effects from these results. Positive reservations, native effects, P2, and Stage 2 remain outside this handoff.
