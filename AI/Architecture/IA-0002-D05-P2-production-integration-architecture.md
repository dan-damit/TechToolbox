# Semantic Index GC Production Integration Architecture

**Campaign:** IA-0002-D05-P2 production integration architecture  
**Date:** 2026-12-31  
**Disposition:** Implementation-ready for non-mutating foundation work; production mutation is blocked  
**Execution status:** Read-only inspection and this additive document only. No build, restore, test, native experiment, or index mutation was performed. P2 remains inactive and unauthorized.

## 1. Executive technical assessment

The repository has a working source-generation inventory and a generation collector. Planning is read-only and execution defaults to dry-run, but the production effect is still a recursive directory delete. The collector rechecks reachability under a per-generation maintenance lock and verifies the physical generation, yet it has no persisted per-effect intent, exact reviewed plan, durable authorization receipt, or post-crash physical-outcome reconciliation. The detached runner persists aggregate job status and summaries, not an auditable record of which exact generation was changed.

The separate `ProductionGcV2` work is an incomplete design/prototype layer, not the production collector. It has useful canonical identity, exact-plan, approval-binding, freshness, and durable-record contracts. Its C1 freshness and reservations are fixture-scoped; C2.1 authenticates fixture records but explicitly defers physical-outcome authority; and no production effect executor is wired into the lifecycle. The native observation sources do not authorize mutation.

The preparation milestone is also narrower than a production certification. It certified a measured default-pruned `net10.0` dependency graph and historical controlled Csc evidence, plus a later shared root-binding guard repair. The 1947Z independent report's 19 cases were guard-only: they did not run Restore, Csc, tests, discovery, or native behavior. Preparation success therefore does not establish production GC readiness.

**Recommended v1 effect:** quarantine exactly one committed generation in one modality, bound to an immutable plan and a single-use approval. Quarantine is the recoverable retirement step; permanent purge is a later, separate, independently authorized effect. Do not authorize immediate recursive deletion as the first production integration.

**Final disposition:** The architecture is implementation-ready for plan, policy, authorization, and durable-state work that cannot mutate the index. Production quarantine is blocked on an explicit retention-release policy and a separately authorized native feasibility campaign. Production purge and activation require further approval and independent certification.

## 2. Status vocabulary and evidence boundary

This specification distinguishes:

- **IMPLEMENTED**: present in the inspected repository baseline.
- **CERTIFIED**: independently supported within the exact scope of a certification report.
- **PROPOSED**: target design in this document; not current behavior.
- **BLOCKED**: must be resolved before the affected production mutation.
- **DEFERRED**: intentionally outside this architecture or requires a later campaign.

### 2.1 Repository and preservation baseline

- Parent `HEAD` is `f5ac69ac8977c7c135f2635bccab598a33b7468a`, matching the stated milestone.
- Agent submodule `HEAD` and parent gitlink are `b2630a09d56cd38c932ddd7c927c127a330c0280`, matching the stated baseline.
- The parent has a pre-existing `.gitignore` worktree change. It changes ignore visibility for preparation markdown/JSON, but does not alter tracked evidence bytes. The reports and profiles relied on here were read directly and their current hashes match the closeout identities.
- The Agent submodule has pre-existing worktree changes limited to `Tests/D05*` native-preparation test files. No semantic-index production input inspected here is changed. These files and the `.gitignore` were not modified.
- No staged changes were present at initial inspection. The architecture document is placed outside the ignored preparation folder.

### 2.2 Preparation evidence is sequential, not interchangeable

| Evidence | Disposition and exact scope |
|---|---|
| [181714Z report](../Preparation/IA-0002-D05-P2/independent-certification-report-20261231T181714Z.md), SHA-256 `FF3A306F1263FE2666930C404E873D03F0C9B18FC33A1D43182CC5E95F6AE8D0` | **PASS_WITH_LIMITATIONS** for the candidate's default-pruned 13-package `net10.0` graph and recorded controlled Csc invocation. It identified that the candidate profile did not pin every authored input or the authorized absolute root. The no-pruning branch was blocked by `NU1102`; tests, discovery, native execution, production integration, and P2 were not evaluated. |
| [1859Z report](../Preparation/IA-0002-D05-P2/independent-certification-report-20261231T1859Z.md), SHA-256 `36AD8F9CB776B8E117A4C99357973267B4D1911E86BD1780604100A7567F1117` | **FAIL** on CERT-03. The compile profile was repaired, but the restore-only profile still derived its root from caller input and lacked the matching authorization-bound/reparse checks. This is the intermediate state, not the final certification. |
| [1947Z report](../Preparation/IA-0002-D05-P2/independent-certification-report-root-binding-repair-20261231T1947Z.md), SHA-256 `8EB188B06E5ED4A55548D3C951F648022167193E11A7914811597AAD7EE628F7` | **PASS_WITH_LIMITATIONS** for the shared compile/restore root guard in its reviewed invocation model. Its 19 cases were 4 positive and 15 negative guard checks, with no Restore/Csc task. It does not certify actual restore, compile, test, discovery, native execution, OS-level isolation, or race resistance. |
| [Milestone closeout](../Preparation/IA-0002-D05-P2/milestone-closeout-20261231T195321Z.md) | Reconciles the reports as **PREPARATION MILESTONE COMPLETE WITH CERTIFIED LIMITATIONS**. It explicitly keeps P2 inactive and unauthorized and lists production integration, native feasibility, and full execution certification as deferred. |

The independently checked current report/profile hashes match the identities in the milestone closeout. These evidence files establish preparation input control and measured build facts only. They do not certify any GC lifecycle contract below.

## 3. Existing production architecture and call graph

### 3.1 Entry points

There is no dedicated public PowerShell `Invoke-*Gc` command in the inspected public/private script paths. The public host is [`Invoke-TechAgent.ps1`](../../Public/AI/Invoke-TechAgent.ps1); the collector is exposed as an Agent local tool when `AgentRetrievalConfiguration.SourceIndexLifecycleEnabled` is true.

The destructive path is:

```text
Invoke-TechAgent (PowerShell host)
  -> AgentCore registers SemanticIndexMaintenanceToolProvider
     when SourceIndexLifecycleEnabled
  -> techtoolbox.maintenance.launch_generation_gc_execute
  -> ToolPolicyRegistry: destructive, confirmation + authorization required
  -> SourceDiscoveryIngestionToolExecutor.RunToolAuthorized
     validates the current trusted invocation context
  -> SemanticIndexMaintenanceRunner.LaunchGenerationGcExecute
     writes Pending job status and starts detached worker
  -> Core.Program --maintenance-runner <jobId>
  -> SemanticIndexMaintenanceRunner.RunAsync
     validates Pending operation; takes .maintenance-generation-gc.lock
  -> ProductionSourceIndexLifecycleConfiguration.CreateGenerationGarbageCollector
  -> SourceIndexGenerationGarbageCollector.CollectAsync(execute: true)
     -> PlanAsync
     -> ExecuteAsync
        -> one GenerationLifetimeCoordinator maintenance lock per target
        -> current reachability revalidation
        -> physical generation verification
        -> IDenseGenerationIndexStore.DeleteGenerationAsync
           or ILexicalGenerationIndexStore.DeleteGenerationAsync
  -> PersistentDenseGenerationIndexStore /
     PersistentLexicalGenerationIndexStore: Directory.Delete(path, true)
  -> runner writes aggregate result JSON and terminal status JSON
```

Relevant implementation:

- Tool registration and descriptions: [`SemanticIndexMaintenanceToolProvider`](../../src/TechToolbox.Agent/Registry/SemanticIndexMaintenanceToolProvider.cs).
- Lifecycle gate and Agent wiring: [`AgentCore`](../../src/TechToolbox.Agent/Core/AgentCore.cs), [`AgentRetrievalConfiguration`](../../src/TechToolbox.Agent/Configuration/AgentRetrievalConfiguration.cs).
- Destructive policy: [`Safety`](../../src/TechToolbox.Agent/Core/Saftey.cs), [`ToolPolicy`](../../src/TechToolbox.Agent/Registry/ToolPolicy.cs).
- Trusted dispatch: [`SourceDiscoveryIngestionToolExecutor`](../../src/TechToolbox.Agent/Execution/SourceDiscoveryIngestionToolExecutor.cs), [`DestructiveActionAuthorizer`](../../src/TechToolbox.Agent/Core/DestructiveActionAuthorizer.cs).
- Detached worker CLI: [`Program`](../../src/TechToolbox.Agent/Core/Program.cs).
- Composition: [`ProductionSourceIndexLifecycleConfiguration`](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs).
- Collector: [`SourceIndexGenerationGarbageCollector`](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs).
- Job runner and status/result persistence: [`SemanticIndexMaintenanceRunner`](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceRunner.cs), [`SemanticIndexMaintenanceModels`](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceModels.cs).

The CLI supports `maintenance-launch generation-gc-dry-run`, `maintenance-status`, and `maintenance-result`; the registered Agent tool is the current execute path. There is no direct PowerShell GC-specific executor.

### 3.2 Implemented inventory, source identity, and retention inputs

**IMPLEMENTED:** `SourceIndexGenerationInventoryService` enumerates dense/lexical physical observations, manifests, attempts, and validated identity-resolution ledger records. It fails closed to `Unknown` on incomplete lifecycle or physical inventory, malformed/duplicated observations, missing referenced generations, and contradictory retention evidence. Its read-only report includes modality fingerprints, counts, references, and diagnostics.

**IMPLEMENTED:** `SourceSnapshotIdentity` binds `SourceId`, source version, content hash, chunk schema versions, ordered canonical chunk IDs, and chunk-set hash. Manifest revision is the per-source CAS token. Dense/lexical physical metadata also carries build fingerprints and `GenerationIncarnationId`.

**IMPLEMENTED:** the current collector:

1. Plans only committed, observed-unreferenced generations.
2. Defaults to `execute = false`.
3. Rejects plan candidates that were not present in the in-memory inventory.
4. Under the generation maintenance lock, re-enumerates reachability and re-reads current manifests/attempts.
5. Revalidates metadata and generation payload before calling the store delete method.
6. Protects current, deletion-pending, recoverable-attempt, and identity-resolution references. Terminal attempts are not GC reachability roots under the current collector rules.

The collector's candidate stores only modality, source ID, generation ID, observed physical state, and observed classification. It does not bind the plan to the generation incarnation, snapshot/build metadata, or physical content fingerprint observed during planning. Rechecking that the current `(modality, sourceId, generationId)` is valid does not prove it is the same physical incarnation approved earlier.

### 3.3 Persistence, mutation, and recovery

**IMPLEMENTED:** dense generations are stored under hashed source/generation path components with `generation.json`, `vectors.json`, and a `COMMITTED` marker. Lexical generations use `generation.json`, chunk/posting shards, and `COMMITTED`. Writers stage, verify, write the commit marker last, and publish by directory rename. Manifest/attempt JSON stores use their own locks, hashes, and CAS rules.

**IMPLEMENTED:** `GenerationLifetimeCoordinator` provides shared-use and exclusive-maintenance file-handle scopes under modality-specific `.generation-lifetime` paths. Query readers and source writers use the scopes; multi-target acquisition is deterministically sorted. It is cooperative cross-process exclusion only when all participants use the same roots and the filesystem honors .NET `FileShare` behavior. The stores also have per-path semaphores and process lock files.

**IMPLEMENTED:** the GC store delete methods acquire their store-local per-generation gate/lock, then call recursive `Directory.Delete`. This is not a transaction spanning dense and lexical modalities. An exception or process crash during recursive deletion does not establish that no part of the target was removed.

**IMPLEMENTED:** `SemanticIndexMaintenanceRunner` persists `<jobId>.status.json` and `<jobId>.result.json` using staged JSON writes and a global maintenance exclusion file. GC results are modality-level counts, candidate counts, inventory diagnostics, and bounded GC diagnostic codes. They do not persist the per-target identity, attempt ID, exact physical fingerprint, authorization receipt, or terminal post-state.

**IMPLEMENTED:** `ReadStatus` can classify a worker whose recorded process is gone/mismatched as `Abandoned`; it does not reconcile the physical GC effects. `SourceIndexRecoveryService` handles indexing attempts and pending source-deletion tombstones, not GC attempts. `DurableRecoveryCoordinator` supports governed semantic-operation recovery and explicitly does not replay semantic work; it is not wired to GC.

### 3.4 Existing destructive-action approval boundary

The current tool policy requires both confirmation and authorization for `launch_generation_gc_execute`, and `RunToolAuthorized` validates a trusted in-process dispatch context. The existing authorization token is HMAC-bound to the exact tool name and canonical argument strings, is invocation/run-context scoped, and is consumed once in the host process.

That safeguard is **not exact-effect approval**:

- The GC execute ToolSpec accepts no target arguments.
- The host approval summary can identify "Execute garbage-collection maintenance", but has no reviewed candidate list or effect digest.
- The detached runner receives only the job operation, not the host authorization context, approved `PlanRunId`, or artifact digest.
- The worker creates its GC plan after launch. The approval therefore cannot bind the later inventory or target set.
- The current generic token has no durable expiration timestamp or persisted approval receipt.

The authorization is a real protection against unapproved tool invocation, but it is insufficient to authorize arbitrary generations discovered after approval.

## 4. Preparation-to-production contract map

| Component | Classification | Production integration decision |
|---|---|---|
| `SourceIndexGenerationInventoryService`, `GenerationRetentionDecisionAdapter`, `GenerationLifetimeCoordinator` | **REUSE DIRECTLY**, with their current limits | Keep as read-only lifecycle inputs, fail-closed retention adapter, and cooperative per-generation locking. Do not treat the inventory classification or lock acquisition as deletion authorization. |
| `GenerationReferenceRetentionLifecycle` and its tool diagnostic | **PREPARATION ONLY** for lifecycle policy | It is an observational interpretation and always sets `AuthorizesDeletionOrMutation = false`. It concludes that terminal-attempt retention semantics are inconclusive and calls for a separately reviewed retirement policy. It is not a policy engine. |
| `SemanticIndexMaintenanceRunner` and GC result/status records | **ADAPT** | Reuse detached job hosting and status-query UX only after the job is bound to a persisted plan. Replace aggregate-only GC result evidence with per-effect durable outcomes and recovery state. |
| `FileDurableOperationStore` contracts | **ADAPT** | Reuse the existing integrity-checked operation lifecycle, transition log, result references, PlanRunId/artifact hash binding, and recovery classification patterns. Add a GC operation kind and exact effect children; its current supported kinds and worker are not GC-ready. |
| `ConditionalGenerationDetachPrimitive` and store seams | **ADAPT** | This is the closest existing mutation boundary: expected-state token, full directory inventory fingerprint, preparation/commit evidence seams, same-volume quarantine rename, idempotent receipt lookup, and crash injection points. The production store constructors use empty authorization/evidence authorities, so it fails closed and cannot be promoted directly. Its rename remains path-based and needs native race-resistant qualification. |
| `ProductionGcV2Target`, canonical plan/effect codec, C1 freshness/admission, approval receipt | **ADAPT** | Reuse the exact-identity and canonical digest model, not the fixture-scoped freshness/admission as production authority. Add a production lifecycle source, exact retirement policy evidence, and an explicit expiry field. |
| `ProductionGcV2C2.1` reservation/intent/attempt/terminal record contracts | **ADAPT** | The record chain is a useful template. The current key descriptor is fixture-scoped; terminal authority is explicitly `PhysicalOutcomeAuthorityDeferred`; `CreateTerminalOutcome` allows only `Indeterminate`. It cannot certify Applied or Not Applied. |
| `ProductionGcV2C2NativeHandleObservation` and Windows ABI types | **PREPARATION ONLY** | They perform sequential metadata queries on a supplied SafeHandle and explicitly report `AtomicSnapshot = false` and `MutationAuthority = false`. They are not a delete/rename adapter. |
| `NativeTargetLeaseManager` | **ADAPT** | It rejects unsupported/reparse paths and holds root/ancestor/target handles without `FILE_SHARE_DELETE` while the lease lives. Its own contract says it has no mutation operation and that dispose-then-delete-by-path is not a certified lifecycle. |
| `PersistentDenseGenerationIndexStore.DeleteGenerationAsync` and lexical equivalent | **REPLACE** as the governed effect path | Retain the existing store for ordinary storage operations, but route governed GC through a conditional, effect-aware quarantine adapter. Do not leave an ungoverned production execute route beside it. |
| `AI/Preparation/IA-0002-D05-P2` build profiles, root authorization, driver, and certification reports | **PREPARATION ONLY** | They control candidate build inputs and root binding. They are not runtime authorization, storage proof, or GC recovery components. Do not import their MSBuild properties into production. |

Keep storage-neutral identity, canonical plan, effect, authorization, and outcome contracts in the Agent's shared `Retrieval`/`Operations` boundary for now. Keep Windows handle/rename details in the storage adapter. Keep candidate profile, explicit-case driver, and root-binding harness campaign-specific. Do not create a second general durable-worker framework or move the semantic library to a host-specific approval dependency.

## 5. Governed generation effect specification

### 5.1 Unit of effect

**PROPOSED:** one effect addresses exactly one committed generation in one modality:

```text
(StoreIdentity, SourceIndexModality, CanonicalSourceId,
 CanonicalGenerationId, GenerationIncarnationId)
```

Dense and lexical generations are independent physical objects and are separate effects. A source containing both modalities may therefore have two outcomes; there is no cross-modality transaction or implied all-or-nothing success.

The v1 effect is **quarantine one exact generation**, not irreversible deletion. The destination is a unique, trusted quarantine identity on the same storage volume. A later purge is a separate operation, plan, authorization, and outcome. An approved quarantine never authorizes a later purge.

### 5.2 Exact plan/effect payload

The persisted canonical plan and each effect identity must bind at least:

- Plan schema/protocol version, `PlanRunId`, exact canonical artifact bytes, and SHA-256 of those bytes.
- A canonical, sorted membership digest. V1 approval should admit exactly one effect per plan, consistent with the existing C1 one-member admission contract.
- Operation (`Quarantine`), modality, stable store identity, canonical source/generation IDs, and exact generation incarnation.
- `SourceSnapshotIdentity`, manifest revision/state, source version, build/specification fingerprint, and publishing attempt identity where available.
- A complete inventory/lifecycle decision digest, including dense/lexical inventory fingerprints, complete ownership snapshot fingerprint, relevant manifest/attempt/ledger and receipt identities, policy version, and all diagnostics.
- Exact committed physical fingerprint, trusted active locator identity, native target identity where the storage adapter requires it, and quarantine destination identity.
- Approval receipt identity and digest, operation scope, single-use reservation identity, approval action digest, and expiry.
- A canonical effect ID/digest over all of the above, with versioned domain separation.

The logical effect identity is storage-neutral. Native volume/file IDs are adapter freshness evidence, not the universal effect ID: a future SQLite adapter should bind database identity, row key, transaction/version, and content digest without changing the governance meaning.

### 5.3 Preconditions and stale-plan rejection

Before admission and again immediately before the effect:

1. Full dense, lexical, manifest, attempt, and validated ledger inventories are complete. Any enumeration failure, unsupported schema, duplicate identity, missing referenced generation, malformed evidence, unknown reference kind, or incomplete ownership snapshot rejects the target.
2. The target is committed, metadata and payload verification succeed, source/generation/modality match exactly, and `GenerationIncarnationId` equals the plan. Legacy generations without a valid incarnation are ineligible for mutation.
3. The current source snapshot/build identity and publication state match the approved evidence. The exact generation has no current, deletion-pending, recoverable, reservation, recovery-required, or unreleased historical retention root.
4. A fresh complete lifecycle/physical decision digest equals the plan's bound digest. A change in manifest revision, attempt set, ledger state, receipt, generation incarnation, physical fingerprint, locator, or policy makes the plan stale.
5. The target's current native identity (if required) is proven to be the same object that was approved; the quarantine destination is contained, unique, same-volume, and unoccupied.
6. The single-use reservation is active, the receipt is valid and unexpired, the exact effect digest matches, and no prior terminal effect or conflicting logical-slot reservation exists.

The current collector's `(sourceId, generationId)` revalidation remains useful but is insufficient as the exact-target check because its candidate does not carry the planning-time incarnation/fingerprint.

### 5.4 Retention-release rule

**BLOCKED policy gap:** `GenerationReferenceRetentionLifecycle` explicitly states that terminal attempts are present in diagnostic/membership evidence but skipped by current GC reachability, that no indefinite retention intent is established, and that there is no terminal retirement transition. Completed identity-resolution ledger records also remain historical references with no retirement transition. The diagnostic does not authorize deletion.

**PROPOSED fail-closed v1 rule:** a terminal attempt or historical ledger reference remains a blocker until an append-only, validated retirement disposition explicitly releases the physical generation while preserving the historical evidence. Missing disposition means retained. A completion state alone is not a retirement authorization. The retirement disposition must state policy version, exact source/generation/incarnation, evidence archived/preserved, and why recovery/rebuild no longer depends on the physical bytes.

This avoids both silent history loss and an unsupported assumption that every terminal record is an indefinite root. The actual retention period/owner policy must be approved before enabling effects.

## 6. Storage, transaction, and mutation model

### 6.1 Existing physical model

Dense and lexical stores are separate directory-backed stores. Writers use staging directories, verified payloads, a final `COMMITTED` marker, and rename publication. The collector calls each store's recursive deletion independently. A dense deletion can succeed while lexical cleanup fails, and a recursive delete interrupted in progress can leave a partial directory.

`SourceIndexGenerationInventoryFingerprint` hashes observed logical inventory metadata and diagnostics; it is not, by itself, a complete target payload fingerprint. `ProductionGcV2PhysicalTargetResolver` and the conditional-detach fingerprint seam add stronger per-target content identity, but neither is integrated into the current collector's authorization path.

### 6.2 Proposed storage-neutral adapter

Define one adapter contract around the existing modality stores:

```text
CaptureCompleteSnapshotAsync
ResolveAndVerifyTargetAsync(exact target)
QuarantineExpectedTargetAsync(admitted effect)
InspectEffectPostStateAsync(exact effect and destination)
```

The adapter owns all path/row lookup, content verification, reparse checks, native object acquisition, same-volume validation, conditional mutation, and adapter-specific post-state proof. It returns typed `Applied`, `RefusedNoEffect`, `Indeterminate`, or conflict evidence; it never converts an exception to `NotApplied` without proof.

The governance layer owns the exact plan, receipt validation, policy/retention decision, reservation, durable attempt/terminal record chain, cancellation rules, and recovery classification. It never receives an arbitrary path as deletion authority.

### 6.3 Quarantine and SQLite compatibility

For current file stores, quarantine must move the exact generation directory into an adapter-owned, same-volume quarantine namespace without following a reparse point or reopening an untrusted path after identity verification. The native API and handle ownership model are **not selected or certified**; see Section 10.

For a future SQLite store, the same logical operation is a transaction that conditionally removes the row from the active generation set and records the exact payload/version in a quarantine/retired table. The governance payload, approval digest, effect identity, outcomes, and recovery protocol remain unchanged. Do not expose directory layout or Windows file IDs in a storage-neutral plan schema.

Do not change the current JSON manifest, attempt, dense, or lexical format as part of the first implementation increment. Schema migration and SQLite implementation are deferred.

## 7. Crash and recovery state matrix

The terms in the first column are required externally visible classifications. Persist existing repository vocabulary as the authoritative state: `DurableOperationState`, `MutationOperationState`, `ConditionalGenerationDetachOutcome`, and typed GC outcomes. Do not introduce a success-shaped fallback.

| Crash window | Durable state before crash | Possible physical state | Permitted recovery and final classification |
|---|---|---|---|
| Before authorization | No approved receipt/reservation/attempt | Target active and unchanged | No effect exists: **NOT ATTEMPTED**. Replan and request approval. |
| After authorization, before execution | Exact plan and receipt may be durable; no effect attempt | Target should be unchanged | Revalidate expiry/revocation and exact plan. If stale/expired, persist refusal; never begin. **NOT ATTEMPTED** only when there is no attempt record and the durable chain is intact. |
| Before target mutation | Reservation, durable intent, and attempt exist | Exact target may still be active; no quarantine may exist | The intent alone proves neither success nor non-success. Observe active/quarantine identities and fingerprints. Authenticated unchanged target plus absent destination can establish **NOT APPLIED**; otherwise **INDETERMINATE**. |
| During mutation | Attempt is durable; no terminal outcome | Atomic rename may have completed, failed, or target/namespace may be inconsistent | Never retry mutation blindly. Exact active target unchanged and no destination can prove **NOT APPLIED**. Exact approved object at exact quarantine destination with active path absent can prove **APPLIED** after authoritative validation. Any mixed, missing, changed, or ambiguous state is **RECONCILIATION REQUIRED**. |
| After mutation, before outcome record | Attempt is durable; terminal evidence absent | Quarantine may contain the exact approved object | Read-only re-observation can establish the post-state. Only trusted reconciliation may append the matching terminal outcome. No proof means **INDETERMINATE / RECONCILIATION REQUIRED**, never successful deletion by intent alone. |
| During durable evidence publication | Staged/partial record or prior chain head exists | Physical mutation may or may not have occurred | Validate canonical bytes, digest/MAC, parent IDs, and current physical state. A torn/corrupt chain is conflict; preserve it and block. Do not overwrite or infer success from a partial file. |
| During recovery | Existing attempt/receipt chain | State may be applied, not applied, or indeterminate | Recovery is observational and single-target. It may append a terminal classification only from validated physical evidence. Uncertain, conflicting, or unsupported evidence stays `RecoveryRequired`/`Indeterminate` for human intervention. Recovery never calls the effect again. |
| Repeated execution after restart | Reservation/attempt/terminal records may exist | Target may be active, quarantined, or absent | Same effect ID is idempotent: return/reconcile the exact existing record. A consumed reservation or conflicting effect is refused. A new approval is required for a new target/effect, including purge. |

Outcome mapping:

- **NOT ATTEMPTED**: durable job is still `Pending` and no effect attempt exists.
- **APPLIED**: exact post-state is authenticated and the operation's terminal record is committed. For v1 this means quarantined, not purged.
- **NOT APPLIED**: validated, authenticated no-effect evidence; align with `RefusedNoEffect` / `RefusedExpectedStateMismatch`.
- **INDETERMINATE**: no authoritative physical outcome; align with `ConditionalGenerationDetachOutcome.Indeterminate` and `MutationOperationState.Indeterminate`.
- **RECONCILIATION REQUIRED**: durable operation enters `RecoveryRequired`; automatic mutation replay is prohibited.

The existing `SourceIndexGenerationGarbageCollectionOutcome.PhysicalDeleteFailed` cannot by itself mean `NOT APPLIED`: the recursive delete may have partially changed the directory. The new effect adapter must turn uncertain mutation failures into indeterminate/recovery-required outcomes.

## 8. Approval and authorization model

### 8.1 Exact approval payload

Reuse the existing host confirmation UX and trusted invocation boundary, but do not reuse a generic GC tool-call token as effect authority. The persisted receipt must bind:

1. Tool/action name and canonical action-argument digest.
2. `PlanRunId`, exact persisted artifact SHA-256, canonical one-member membership digest, policy version, store identity, and exact effect ID/digest.
3. Operation scope `Quarantine` only, modality, source/generation/incarnation, physical fingerprint, source snapshot/build/lifecycle identity, and exact destination.
4. Receipt ID, issuer/approval identity, issuance UTC, expiry UTC, single-use state/reservation identity, and durable integrity/authentication evidence.

**PROPOSED expiry:** one exact effect approval is single-use and must start within 15 minutes of issuance. Expiry prevents a new effect attempt; it does not prevent read-only recovery/finalization of an already-recorded attempt for the same effect. A later purge requires a new approval. Do not make the lifetime silently configurable.

### 8.2 Existing and reusable approval decisions

- Existing Safety/ToolPolicy host confirmation and single-use invocation token remain mandatory as the human approval front door.
- The current per-action token is ephemeral and binds the empty-argument GC execute action, not a plan generated later. It is **not** sufficient as the durable receipt.
- `ProductionGcV2HumanApprovalProof` already verifies an approved plan's `PlanRunId` and digest in a trusted invocation context. Adapt its exact-plan binding after removing fixture-only assumptions and adding expiry.
- `ProductionGcV2ApprovalReceipt` binds plan digest, membership digest, operation, receipt identity, and action digest; it has no expiry field. Add a versioned expiry and production-authority check before using it.
- `ProductionGcV2C2.1` record authentication is explicitly scoped to fixture keys and is not a production signer/receipt service.
- `FileDurableOperationStore` already binds `PlanRunId`, artifact SHA, and approval reference at operation creation; adapt its job binding to a durable GC receipt. Do not pass an approval boolean such as `execute=true` into the store and treat it as a proof.

### 8.3 Denial, cancellation, and retry

Denial creates no effect reservation or attempt. Cancellation before an attempt is `NOT ATTEMPTED`; cancellation after intent but before a proven physical outcome is indeterminate until observed. Once a native mutation call begins, cancellation must not interrupt the critical physical transition; finish the operation or record indeterminate. Retry of the same `EffectId` is reconciliation only. Expired, denied, canceled-before-attempt, stale, duplicate, or substituted plan data must fail explicitly.

## 9. Concurrency and idempotency invariants

1. **One logical slot:** reserve `(StoreIdentity, Modality, SourceId, GenerationId)` so only one active/terminal effect can target the logical slot. Generation incarnation and physical fingerprint distinguish ABA/replacement; a different incarnation is a conflict, not a retry.
2. **Fresh lifecycle gate:** acquire the existing sorted generation maintenance authority, then compare exact lifecycle and physical freshness to the approved plan. All reference-producing writers/ledgers must participate in the same target/version fence or a revision/CAS that GC validates.
3. **Lock order:** durable job/effect reservation, sorted generation lifetime locks, store-local lock/native target ownership, then short-lived manifest/evidence CAS. Do not hold a manifest/global evidence lock while waiting for generation locks. Preserve existing source-deletion behavior, which publishes the tombstone and releases its manifest lock before waiting on the target locks.
4. **Readers:** queries retain generation use leases for the complete physical read and revalidate publication as today. Quarantine cannot proceed while a cooperating reader holds a lease.
5. **Rebuild/reconciliation:** plans become stale on any manifest revision, attempt, ledger, retention-release, or physical-version change. Writers publishing or reserving the same physical generation must contend on the same fence.
6. **Recovery:** recovery never acquires mutation authority to replay an attempt. It uses read-only physical observation and one-way terminal evidence publication.
7. **Cross-process scope:** require one shared local protection domain whose filesystem honors the lock semantics. The global `.maintenance-generation-gc.lock` serializes maintenance workers; it does not replace target locks and does not coordinate arbitrary external processes.
8. **Deadlock avoidance:** acquire multi-generation locks in existing modality/source/generation order; release in reverse order. Never nest source publication lock acquisition while blocked waiting for a generation lock.
9. **Cancellation:** cancellation is checked before reserving and before entering the native effect. Once mutation starts, cancellation is observed only after the physical transition reaches a classified state.
10. **Duplicate prevention:** exact `EffectId`, operation reservation, and append-only attempt/terminal chain are authoritative. Job ID alone is not idempotency identity.

The current inventory is not one atomic snapshot across both modality trees, manifests, attempts, and ledgers. Its fingerprints and completeness flags are valuable, but an effect must combine them with a locked target revalidation and authoritative lifecycle version/CAS. No distributed coordination is justified for the current local store; do not introduce it.

## 10. Native feasibility prerequisite ledger

| Question | Current evidence | Status and consequence |
|---|---|---|
| Can current stores identify and verify logical committed generations? | Dense/lexical metadata and physical verifiers; `GenerationIncarnationId`; read-only inventory. | **IMPLEMENTED**, but existing GC plan does not bind the incarnation/fingerprint. Reuse through an exact freshness adapter. |
| Can Windows code observe file identity and reparse metadata? | `NativeTargetLeaseManager`, `ProductionGcV2NativeIdentityObserver`, C2 same-handle FileIdInfo/attribute-tag queries, and Windows x64 test sources. | **IMPLEMENTED SOURCE ONLY**. The C2 observation is sequential, non-atomic, and says `MutationAuthority=false`; preparation certification did not run it. |
| Can a retained native lease prevent ordinary path replacement? | The lease holds root/ancestor/target handles without `FILE_SHARE_DELETE`; documentation limits the guarantee to its live duration and supported replacement behavior. | **IMPLEMENTED SOURCE ONLY**. It exposes no mutation operation. Disposing it and then deleting by path is explicitly not a qualified lifecycle. |
| Can current production code quarantine with a durable, authenticated receipt? | `ConditionalGenerationDetachPrimitive` has path-based same-volume `Directory.Move`, full content fingerprint, preparation/commit seams, recovery logic, and crash tests. Store defaults pass empty authorities; empty authorization/evidence fails closed. | **BLOCKED**. Useful design/test substrate, not production authority or race-resistant native mutation. |
| Does C2.1 authenticate real physical outcomes? | Fixture HMAC record contracts; `PhysicalOutcomeAuthorityDeferred`; terminal contract only creates `Indeterminate`. | **BLOCKED**. No authoritative Applied/Not Applied terminal outcome. |
| Are physical effects crash-consistent and power-loss durable? | Current job JSON flush/replace; store file markers; no cross-store transaction. Detach evidence comment disclaims power-loss durability. | **BLOCKED** for a production guarantee. Process-crash and power-loss claims must be separated and tested. |
| Does preparation certify native execution? | 1947Z guard-only root tests; no Restore/Csc in that harness and no native calls. | **NO**. A new, separately authorized native feasibility campaign is required. |

### 10.1 Smallest next native feasibility campaign (design only)

Do not run it under this authorization. A separate owner authorization should cover a bounded Windows-only experiment:

1. Use only newly created, unique temporary roots on a supported local NTFS volume; create known dense/lexical-shaped fixtures and no product index data.
2. Prove the selected handle acquisition observes and retains the exact root, every ancestor, and target without following reparse points. Exercise junction/symlink, replacement, renamed ancestor, changed target, unavailable volume, share conflict, and unsupported filesystem negative cases.
3. Evaluate a native transition that preserves the exact target-handle identity through same-volume quarantine. Do not assume that a read-only lease followed by `Directory.Move` is safe. Record raw Win32/NT status, handle origin/access/share mode, target and destination identities, and all cleanup failures.
4. Verify destination is the same approved object, active path is absent, contents match the approved fingerprint, and restart reconciliation can distinguish no-effect, applied, conflict, and indeterminate without replay.
5. Inject abrupt process failure before mutation, immediately after rename, and during evidence publication. Do not claim power-loss durability from process termination tests.
6. Run only isolated-fixture tests under the newly approved Windows/.NET runtime. Any fixture cleanup is limited to its exact campaign-created path. No network, package acquisition, real index, real GC, P2 activation, or production root.

If the native operation cannot retain identity through the mutation or prove its post-state, keep production execution disabled and pursue a storage-native conditional transaction instead. Do not treat guard-only validation or native metadata queries as proof of a safe effect.

## 11. Concrete production implementation design

All items below are **PROPOSED**. No production code was changed in this campaign.

### 11.1 Contracts and ownership

- Add a versioned, canonical, persisted `GenerationGcPlan` contract over the exact one-effect membership. Use the existing `PlanRunId` + artifact SHA-256 convention. Invalid or unknown schema is refused.
- Add a storage-neutral `GenerationGcEffectIdentity` and digest. Include exact snapshot/lifecycle/policy evidence plus adapter freshness evidence, incarnation, and destination.
- Add a production `GenerationGcApprovalReceipt` authority with explicit expiry and one-use reservation. The host supplies a verified human approval; the durable receipt, not the boolean, reaches the worker.
- Extend the `FileDurableOperationStore` operation kind/binding for generation GC. Reuse its durable job transition/result integrity protocol; add per-effect reservation, intent, attempt, terminal, and reconciliation records with create-only/append-only identity and integrity checks.
- Adapt `ConditionalGenerationDetachPrimitive` into the sole conditional quarantine boundary. Replace empty authorities with the approved production authority, and replace or qualify its path-based mutation using the native feasibility result. Keep storage-specific code behind a modality adapter.
- Use `SourceIndexGenerationInventoryService`, `GenerationRetentionDecisionAdapter`, `GenerationLifetimeCoordinator`, and physical verification as inputs. They do not mint approval.
- Add one recovery/reconciliation coordinator that classifies evidence and may append a terminal record. It has no call to `DeleteGenerationAsync`, `Directory.Delete`, or the mutation adapter.

### 11.2 Runner and PowerShell/Agent integration

- Keep the current read-only dry-run tool and status/result reads backward-compatible where possible.
- Add plan creation and persisted-plan inspection. Return only `PlanRunId`, artifact hash, exact membership summary, policy version, expiry-relevant facts, and bounded target descriptions; the persisted plan is authoritative.
- Change execute to require the exact `PlanRunId`, SHA-256, exact approval receipt identity/digest, and one target effect. A legacy zero-argument execute call must fail explicitly with `GC_EXACT_PLAN_REQUIRED`; it must never fall back to fresh inventory execution.
- Continue to require `Safety.IsDestructive`, ToolPolicy confirmation, trusted in-process approval context, and explicit host prompt. The human-readable summary must include the exact modality/source/generation/incarnation, effect/destination, and plan digest before approval.
- Pass only a durable receipt reference and exact plan binding to the detached worker. Worker re-reads and validates both from trusted storage; it does not inherit the host's AsyncLocal authorization context.
- Keep `SourceIndexLifecycleEnabled` as the feature gate. Do not add a separate PowerShell P/Invoke or deletion path. Update the ToolSpec/help and directly related GC docs when code is authorized.
- Preserve current dry-run result consumers with a versioned additive schema; do not make aggregate counts appear to be proof of a particular effect.

### 11.3 Error, cancellation, and observability

- Report per-effect attempt ID, effect ID, terminal classification, durable evidence references, diagnostic code, and whether recovery is required. Do not persist source content or paths where hashed locator identities suffice.
- Unknown/corrupt evidence, failed revalidation, timeout, process death, native API errors, and evidence-write failures are explicit failures. They do not default to success or no-effect.
- Once an effect is attempted, a status-write failure leaves the operation recoverable/indeterminate, not terminal-successful. Surface persistence failure to the host and logs.
- Emit structured, bounded event fields for PlanRunId, artifact SHA, effect ID/digest, reservation, attempt, outcome, store/modality, and diagnostic. Avoid full source payloads.
- Store timestamps in UTC. Approval expiry and attempt/terminal ordering must be independently checked on read.

## 12. Test and certification strategy

No tests were run. The following existing test files establish current test seams, not production certification:

- Collector: [`SourceIndexGenerationGarbageCollectorTests`](../../src/TechToolbox.Agent/Tests/SourceIndexGenerationGarbageCollectorTests.cs).
- Locks/query/deletion interaction: [`GenerationLifetimeCoordinationTests`](../../src/TechToolbox.Agent/Tests/GenerationLifetimeCoordinationTests.cs).
- Maintenance jobs: [`SemanticIndexMaintenanceRunnerTests`](../../src/TechToolbox.Agent/Tests/SemanticIndexMaintenanceRunnerTests.cs).
- Retention interpretation: [`GenerationReferenceRetentionLifecycleTests`](../../src/TechToolbox.Agent/Tests/GenerationReferenceRetentionLifecycleTests.cs).
- Conditional quarantine and crash seams: [`ConditionalGenerationDetachTests`](../../src/TechToolbox.Agent/Tests/ConditionalGenerationDetachTests.cs).
- V2 contracts/discovery/authority/native observation: [`ProductionGcV2C1ContractsTests`](../../src/TechToolbox.Agent/Tests/ProductionGcV2C1ContractsTests.cs), [`ProductionGcV2C2_1ContractsTests`](../../src/TechToolbox.Agent/Tests/ProductionGcV2C2_1ContractsTests.cs), [`ProductionGcV2DiscoveryTests`](../../src/TechToolbox.Agent/Tests/ProductionGcV2DiscoveryTests.cs), [`ProductionGcV2AuthorityTests`](../../src/TechToolbox.Agent/Tests/ProductionGcV2AuthorityTests.cs), and [`ProductionGcV2C2NativeHandleObservationTests`](../../src/TechToolbox.Agent/Tests/ProductionGcV2C2NativeHandleObservationTests.cs).

| Suite | Required cases | Authorization/safety |
|---|---|---|
| **UNIT** | Canonical plan/target/effect digest; one-member exact plan; changed incarnation/fingerprint/snapshot; complete inventory and lifecycle decision; terminal retirement disposition; malformed/corrupt evidence; stale/expired/denied approval; receipt replay; duplicate effect slot; result/outcome mapping. | Safe with pure/in-memory adapters; no product mutation. |
| **INTEGRATION** | Dense and lexical metadata/payload verification; committed marker and manifest CAS; current/pending/recoverable/ledger references; legacy incarnation rejection; conditional adapter exact destination; old JSON-format read compatibility; durable result/status binding. | Use isolated temp stores and test-only authorization. No configured product root. |
| **NATIVE FEASIBILITY** | Windows handle acquisition, no-follow/reparse behavior, volume/file ID, access/share modes, target replacement/ancestor races, same-volume quarantine transition, native errors and post-state identity. | Separate explicit authorization, supported Windows fixture host, unique temp root only. Not part of this campaign. |
| **CRASH/RECOVERY** | Every Section 7 boundary; process restart; torn/missing/corrupt receipt; post-mutation/no-terminal record; source+destination both/neither; changed quarantine payload; repeated execution; no-effect proof; recovery persistence failure. | Fault injection in isolated fixtures; process-termination campaign separately authorized. Never replay on indeterminate. |
| **END-TO-END** | Agent tool registration/gating; exact human approval summary/digest; persisted plan review; execute only exact one-effect receipt; detached status/result; per-effect audit; restart reconciliation; legacy zero-argument execute refusal; two modalities with partial result; query/rebuild concurrency. | Start with fake/no-op effect adapter. Any actual fixture quarantine requires explicit test-only effect authorization; production roots are prohibited. |

Also certify evidence corruption, partial persistence, cancellation immediately before/after mutation, directory reparse point and nested reparse point, unsupported schema, collision, cross-process duplicate, native lease sharing conflict, and independent dense/lexical effect outcomes. Tests that only exercise a fake/no-op adapter are safe without consequential authorization. Real filesystem effect tests must be constrained to an isolated fixture and explicit campaign grant. Production deletion/purge tests require a distinct consequential authorization.

Certification must be independent of implementation. Sol supplies source/evidence manifest, exact command logs, hashes, crash-state table, test results, and authorized scope; Luna independently checks each claim and rejects extrapolation from the root-binding guard tests to native behavior.

## 13. Implementation campaign plan

| Increment | Objective and scope | Dependencies | Deliverables and acceptance | Consequential gate |
|---|---|---|---|---|
| **A. Retention and exact plan contract** | Define the retention-release record and one-effect plan/effect identity. Add read-only planning, canonical artifact persistence, inspect/revalidate, and explicit stale/unknown refusals. | Owner accepts the conservative retention-release rule; no native dependency. | Deterministic PlanRunId/artifact SHA/membership/effect digest; source/snapshot/incarnation/fingerprint bound; tests prove zero writes to active index and all ambiguity blocks. Independent certification of contract and evidence. | No physical mutation. Separate implementation authorization still required. |
| **B. Durable authorization and outcome lifecycle** | Extend the existing durable operation protocol for GC; create durable exact approval receipt, expiry, reservation, attempt, terminal and reconciliation records. Add recovery classifier with no effect method. | A. Can use fake/no-op storage adapter. | Create-only/append-only integrity; exact plan/receipt binding; `NOT ATTEMPTED`, `APPLIED`, `NOT APPLIED`, `INDETERMINATE`, and `RECONCILIATION REQUIRED` mapping; crash fault tests. | No physical mutation. Separate implementation authorization still required. |
| **C. Native feasibility** | Resolve handle-to-quarantine mutation, no-follow behavior, identity continuity, failure classification, and restart observation on isolated Windows fixtures. | Approved Section 10 campaign; can run in parallel with A/B only after separate authorization. | Native API decision record, observed positive/negative cases, raw errors, crash results, limitations, independent native certification. | Explicit separate native/consequential authorization; never real store data. |
| **D. Conditional storage adapters** | Implement the one-effect quarantine adapter for dense and lexical stores using the certified native contract; retain SQLite-neutral governance surface. | B and C; retention policy authorization. | Per-modality adapter and post-state evidence; no direct-delete bypass; exact stale rejection; one effect per transaction; storage compatibility tests. | Any execution remains disabled until independently certified. |
| **E. Agent/maintenance integration** | Wire plan/review/execute/reconcile through tool provider, trusted approval prompt, detached job and durable status/result. Fail closed for legacy execute requests. | A, B, and D. | Tool-policy tests, approval-summary tests, durable worker/restart tests, compatibility documentation, disabled-by-default feature gate. | No production activation or real user-data effect. |
| **F. Activation and separate purge design** | After certification, owner chooses staged rollout. Treat purge as a separately planned, approved effect after quarantine retention. | E certification and explicit owner authorization. | Production readiness report, operational controls, rollback/recovery runbook, purge policy and its own tests/certification. | New explicit consequential authorization. Not covered here. |

**Efficient Sol/Luna sequence:** Sol can begin A and the no-op/fake-adapter portion of B after the owner separately authorizes implementation and accepts the conservative retention policy. Luna certifies those artifacts before Sol proceeds. C is a distinct native campaign; it may overlap A/B only after its own authorization. Sol then implements D/E behind the disabled feature gate, and Luna independently certifies the adapter, crash matrix, and host binding. F is not implied by any earlier approval.

No artificial dependency is needed between the read-only contract work and the bounded native feasibility work. Production mutation depends on both.

## 14. Unresolved decisions and blockers

1. **BLOCKED - lifecycle retirement policy:** approve the exact evidence/retirement disposition required to release terminal attempts and historical identity-resolution ledger records. Default is preserve/block; `Completed` alone is not enough.
2. **BLOCKED - native effect:** select and certify a mutation primitive that retains object identity through quarantine. Read-only native queries or dispose-then-path-rename are not proof.
3. **BLOCKED - production outcome authority:** replace fixture-only C1/C2 authorities and give the terminal contract authoritative Applied/Not Applied evidence. Include expiry and durable one-use reservation.
4. **BLOCKED - durability boundary:** decide which guarantee is required: process-crash consistency, OS crash consistency, or power-loss durability. Existing file writes and test-only comments do not prove all three.
5. **PROPOSED - first operation:** quarantine only, one modality generation per plan/approval. Purge remains a later independent operation.
6. **PROPOSED - approval expiry:** 15-minute start window, single-use, fixed v1 policy.
7. **DEFERRED - SQLite:** no SQLite implementation or migration in this campaign; keep governance contracts storage-neutral.
8. **DEFERRED - P2:** no Stage 2/P2 execution, restore, build, test, native execution, package acquisition, or activation.

## 15. Final disposition and exact next action

### Is the architecture implementation-ready?

**Yes, for the non-mutating foundation increments A/B**, after separate owner authorization for implementation and the conservative retention-release policy. The interfaces, identity fields, state classifications, authorization binding, failure behavior, tests, and certification gates are specified above.

**No, for production quarantine, deletion, purge, or activation.** Native handle-to-mutation behavior and authoritative durable physical outcomes are not certified; terminal retention semantics are not yet policy-authorized. Preparation milestone completion does not close these blockers.

### Work that may begin after separate code authorization

- Persisted exact one-effect plans and inspection/revalidation.
- Retention-release contract and fail-closed lifecycle evaluation.
- Durable exact approval receipt/expiry/reservation and outcome record contracts.
- Fake/no-op adapter tests and crash classification tests that do not mutate product data.
- Agent ToolSpec and compatibility design, kept disabled for effects.

### Work requiring separate authorization

- Native Windows feasibility execution.
- Any physical quarantine on a real or production index.
- Any permanent deletion/purge.
- P2/Stage 2 activation, restore/build/test, package acquisition, or production rollout.

### Exact next recommended action

Authorize **Increment A plus the mutation-free portion of B only**, with the conservative rule that terminal attempts and historical ledgers block retirement until an explicit durable release disposition exists. Keep all effect execution disabled. In parallel, issue a separate narrowly scoped authorization for the Section 10 isolated Windows native feasibility campaign. Do not authorize P2 or real deletion.
