# IA-0002-D05-P2: full production-integration recertification

**Reviewer:** Luna High  
**Review date:** 2026-12-31  
**Disposition:** **REPAIR_REQUIRED**  
**Scope:** Independent read-only recertification of the non-destructive semantic-index GC integration following Sol High's consolidated repair. This report does not authorize effects, code repair, P2, or a change to any prior certification.

## 1. Executive disposition

The three repaired contracts are materially improved. In particular, a fresh approval can no longer create a new GC reservation: admission now fails closed, the file operation store independently refuses GC operation creation, and the worker refuses GC before claim. The physical inventory now reconciles missing generations against all collected reference kinds, including terminal attempts. Governed negative decisions have authenticated, create-only evidence, with restart inspection and explicit failure behavior. I independently built the Agent and reran the recorded, targeted offline test selection.

**GC-CERT-01 is safe but intentionally non-functional:** exact freshness is not atomically fenced at reservation. Sol correctly chose refusal rather than claim a lock/CAS guarantee that the current stores do not provide. This is an acceptable limit for a non-mutating increment, not a security bypass; it must not be presented as a working reservation capability.

**GC-CERT-02 is closed for the inventory service and governed exact-plan path.** A new, separate integration defect remains: the reachable legacy maintenance dry-run consumes the new incomplete report but ignores its completeness flags when selecting candidates. It can report an unrelated generation as `WouldDelete` while a terminal-reference generation is missing. No physical operation is reachable from that report in the current production composition, but the displayed conclusion contradicts the full-inventory invariant. This confirmed advisory correctness defect prevents certification of the complete production integration.

**GC-CERT-03 is closed with a protocol limitation.** The host records “approval not granted” rather than claiming “human denied.” The existing PowerShell protocol sends the same empty response for decline and unavailable prompting; retaining that distinction as unresolved is appropriate and is not an authorization defect.

**Final result: REPAIR_REQUIRED**, solely for new finding **GC-CERT-04**. The disabled positive reservation, native quarantine, physical-outcome reconciliation, purge, and P2 are explicit blockers/deferred capabilities—not findings that a mutation currently occurs.

## 2. Certification inputs and preservation

### Repository state

| Evidence | Independently observed |
|---|---|
| Parent `HEAD` | `f5ac69ac8977c7c135f2635bccab598a33b7468a` |
| Agent `HEAD` | `b2630a09d56cd38c932ddd7c927c127a330c0280` |
| Parent Agent gitlink | `b2630a09d56cd38c932ddd7c927c127a330c0280`, matching Agent `HEAD` |
| Indexes | No staged paths in either repository |
| Worktrees | Parent has existing `.gitignore`, `TechToolbox.psd1`, Agent gitlink and untracked `AI/Architecture` changes. Agent has the implementation/repair worktree plus owner D05 test and authorization-document changes. No unexpected conflict with certification inputs was found. |
| Current task | Read in full; SHA-256 `73276BE8CC8F91EF296CFD37391AA8FE7F96344A3D516DB6E62BD5ACC8CC59F6`; not modified |
| `git diff --check` | Parent and Agent both exit 0. Git reports existing CRLF-to-LF notices on seven Agent files. |

### Governing and repair evidence hashes

| Input | SHA-256 |
|---|---|
| [Production-integration architecture](./IA-0002-D05-P2-production-integration-architecture.md) | `8A709EF22F6F6B7335145A6714860A56539F28FE6B252FC2F36DC6BCFB7E969A` |
| [Original implementation closeout](./IA-0002-D05-P2-production-integration-closeout.md) | `0DD186D4FE10443E784D48FB30CF5715295642BB3B4875E13498702D390A7967` |
| [Prior independent certification](./IA-0002-D05-P2-production-integration-independent-certification-20261231.md) | `0DDF7D938AA54FA0FD23A77C0635D009A3C0CE158A8F8373316CCE1FFDF72BE7` |
| [Sol repair closeout](./IA-0002-D05-P2-production-integration-repair-closeout-20261231.md) | `CCECC656A2067499A657B103E090B4A9253B2FE030D25DE35F0FD394B5F216FA` |
| [Sol repair source manifest](./IA-0002-D05-P2-production-integration-repair-source-sha256.txt) | `ABD736E205D3ED7C68037A38A7A44DB0D9C6AD0EB4E2A21E9FEEB06BCF32FAEA` |

All **47/47** source-manifest entries were independently recomputed and matched the actual reviewed files. The repair report is additive and is not self-included in that source manifest. Of the 27 implementation-baseline paths, the repair closeout identifies 13 intentional edits.

### Protected native-gate files

All five hashes match the prior independent certification, and their pre-existing modified/untracked states are preserved:

| File | State | SHA-256 |
|---|---|---|
| `Tests/D05IncrementANativeTests.cs` | Modified | `FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808` |
| `Tests/D05NativeProbe.cs` | Modified | `A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C` |
| `Tests/D05WindowsNativeFeasibilityTests.cs` | Modified | `51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133` |
| `Tests/D05NativeExecutionGate.cs` | Untracked | `78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2` |
| `Tests/D05NativeExecutionGateTests.cs` | Untracked | `B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338` |

The separate untracked `Tests/D05NativeFirstPreparationTests.cs`, existing owner authorization files, `.gitignore`, `TechToolbox.psd1`, and historical reports were not modified. No files were staged, reset, cleaned, stashed, committed, or pushed. This campaign made no production or test-source changes; this report is the only requested repository deliverable.

## 3. Original finding ledger

### GC-CERT-01 — stale approval before reservation

**Disposition: CLOSED_WITH_LIMITATIONS.**

- **Original root cause:** freshness was checked before publishing a positive receipt; the receipt and slot were then committed without holding or rechecking the target/lifecycle authority at the reservation boundary.
- **Repair verified:** [GovernedGenerationGcPlanner](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L63) records a refusal even when observations still match; the previous positive receipt/reservation path is gone. [FileDurableOperationStore.CreatePendingAsync](../../src/TechToolbox.Agent/Operations/FileDurableOperationStore.cs#L27) rejects GC creation before writing a slot. [DurableOperationWorker](../../src/TechToolbox.Agent/Operations/DurableOperationWorker.cs#L160) refuses the operation before claim. A historical pending slot with an authentic receipt is classified `Unverified` / `RecoveryRequired`, never `Authorized`, by [GenerationGcPlanStore](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs#L132).
- **Safety:** **PASS for the reviewed production path.** Stale lifecycle, changed target, replay, or a race cannot become a newly admitted GC reservation because no such reservation is accepted. This is fail-closed containment, not an atomic freshness fence.
- **Functionality:** **BLOCKED / DISABLED.** A valid, unchanged approval cannot establish its intended reservation; even a single-use approval is refused as `GC_RESERVATION_FENCE_UNAVAILABLE`.
- **Architectural completeness:** **NOT IMPLEMENTED.** There is no shared atomic lifecycle/physical fence spanning target state, manifests, attempts, ledger, and reservation. No positive reservation functionality or race guarantee is certified.
- **Independent evidence:** the 226-test selection passed. `ChangesAfterHostApprovalCannotCreateReservation` varies synthetic incarnation, payload, snapshot, manifest, retention, and state after final observation; receipt/slot tests prove the file store and worker fail closed. These are meaningful denial tests, not proof of an implemented reservation. No separate-process positive reservation race exists because all positive reservation attempts are refused.
- **Remaining dependency:** a separately reviewed shared fence/transaction must protect the exact effect and all reference-producing lifecycle writers through reservation. Until then, keep reservation and execution disabled.

This limitation alone would permit a `PASS_WITH_LIMITATIONS` for a strictly non-mutating increment. It is not the reason for the overall `REPAIR_REQUIRED` result below.

### GC-CERT-02 — missing generations referenced by terminal attempts

**Disposition: CLOSED for the authoritative inventory and governed plan path.**

- **Repair verified:** [SourceIndexGenerationInventoryService](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs#L435) synthesizes a deterministic missing `Unknown` observation for each absent referenced key regardless of reference kind, retains all original references, emits `MISSING_<MODALITY>_GENERATION` diagnostics, and sets modality completeness/fingerprint from reconciled physical/reference state at lines 449–462. [GovernedGenerationGcPlanner.IsComplete](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L131) requires both modalities complete, complete ownership, and no unknown classification before a candidate can be planned.
- **Independent tests:** `SourceIndexGenerationInventoryTests.MissingAttemptGenerationMakesOnlyItsModalityIncompleteAndBlocksAnUnrelatedPlan` uses isolated persistent dense/lexical stores; it first proves a separate candidate is eligible, then inserts missing completed, superseded, or repair-required references and asserts no governed plan artifact is created. `SourceIndexRecoveryIdentityResolutionTests.ValidCompletedLedgerWithMissingHistoricalGenerationsMakesInventoryIncomplete` checks valid historical ledger attribution without falsely treating the ledger as corrupt. The 226-test rerun passed.
- **Compatibility:** historical references remain represented; the repair does not turn terminal completion into retirement authority. Other consumers found by source search (`ProductionGcV2C1Admission`, `ProductionGcV2Discovery`, semantic reconciliation planners/compositions, and the physical-invariant diagnostic) consult completeness or missing-generation evidence. One legacy GC consumer does not; see GC-CERT-04.
- **Model limits:** `SourceIndexingAttemptPhase` has `Completed` and `Superseded` terminal values, but no separate `Failed` or `Abandoned` phases. Those labels could not be independently exercised; nonterminal values remain classified as recoverable by the current model. Duplicate physical identity is excluded from completeness by the unique-count check.

### GC-CERT-03 — durable rejection evidence

**Disposition: CLOSED_WITH_LIMITATIONS.**

- **Repair verified:** [GenerationGcRejectionStore](../../src/TechToolbox.Agent/Retrieval/GenerationGcRejectionStore.cs#L8) persists a versioned record bound to the plan run, submitted artifact digest/effect, invocation identity, verified plan effect/policy where available, reason, and UTC timestamp. It uses a separate MAC domain through [ProductionGcV2KeyStore](../../src/TechToolbox.Agent/Retrieval/ProductionGcV2Authority.cs#L849), create-only publication, fixed-time authentication, strict canonical readback, and conflict detection. Duplicate identical decision retries return the first record; conflicting content is not overwritten.
- **Path coverage:** the trusted [host approval adapter](../../src/TechToolbox.Agent/Core/HostDestructiveApprovalAdapter.cs#L35) records a refusal for malformed plan content that has a parsable exact request, host non-grant, unavailable response, and non-single-use scope. [RecordApprovalAsync](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L63) records stale, expired, conflicting/uncertain, missing-native-precondition and reservation-fence refusals after the trusted dispatch check. Persistence failure surfaces as `GC_REJECTION_PERSISTENCE_FAILED`; no effect operation/attempt is created.
- **Independent tests:** the actual signed store in temporary storage is exercised across restart, duplicates/conflicts, wrong digest/effect, stale observations, tampering, leftover interrupted-publication files, cancellation and obstructed persistence. The trusted host adapter is driven through ToolWrapper; the worker refuses any seeded GC slot. Current-user/DPAPI production-key behavior and a live PowerShell host were not exercised.
- **PowerShell limitation:** `Invoke-TTAgentApprovalProtocolLine` writes the same blank response for a human decline and unavailable prompting. The adapter records only that approval was not granted; it does not create human-denial evidence. This is acceptable for this protocol and is not a defect. Distinct human-decline attribution is a future, versioned host-protocol enhancement if required.
- **Boundary:** structurally invalid requests that cannot be parsed into a valid plan/effect identity are refused before the governed decision boundary and do not manufacture per-plan rejection records. A successful host “yes” is not persisted as an approval receipt: the executor records a rejection because reservation is disabled. No rejection is an executable receipt, slot, attempt, or worker request.

## 4. New finding

### GC-CERT-04 — legacy maintenance dry-run ignores repaired inventory completeness

- **Severity:** LOW  
- **Category:** **CONFIRMED DEFECT** (advisory candidate-selection correctness; no current mutation bypass)
- **Code:** [SourceIndexGenerationGarbageCollector.PlanAsync](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs#L121), candidate filtering at [line 141](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs#L141), freshness revalidation at [line 251](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs#L251), and reachable dry-run dispatch at [SemanticIndexMaintenanceRunner.RunAsync](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceRunner.cs#L229) / result summary at [line 411](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceRunner.cs#L411).
- **Violated invariant:** a full-inventory completeness failure must prevent the GC candidate plan from presenting unrelated generations as eligible. The new inventory explicitly reports `DenseComplete`/`LexicalComplete = false` and a deterministic missing-reference diagnostic; an incomplete snapshot is not an actionable plan.
- **Evidence:** both legacy collector checks reject only `DENSE_ENUMERATION_FAILED`, `LEXICAL_ENUMERATION_FAILED`, and `LIFECYCLE_ENUMERATION_FAILED`. They do not check the new completeness flags or `MISSING_*_GENERATION` diagnostics. The candidate query independently selects committed physical rows classified `Unreferenced`. A missing terminal reference produces an `Unknown` item for that absent key while a separate committed row can remain `Unreferenced`; protected-key evaluation applies only to references on that candidate. Thus the legacy collector can retain the incomplete report and include that unrelated row. The production `launch_generation_gc_dry_run` path calls `CollectAsync(execute: false)`, returns `WouldDelete` results and candidate counts, and is reachable behind the lifecycle feature gate.
- **Impact and containment:** the displayed dry-run conclusion is inconsistent with the repaired governed planner, which rejects the same incomplete snapshot. It can mislead a caller about candidate eligibility. **No current production deletion route follows from this finding:** `ExecuteAsync(execute: true)` refuses when `_allowLegacyExecution` is false; the public constructor cannot enable it; the maintenance execute launcher throws; persisted legacy execute jobs fail before collector creation; the generic operation store and worker also refuse GC. No mutation experiment was run.
- **Required repair/validation:** gate legacy candidate planning and its revalidation on complete dense, lexical, and ownership/reference evidence (including unknown items and missing-generation diagnostics). Add a safe isolated test with a missing completed/superseded attempt reference plus a separate committed generation; assert the legacy plan and dry-run contain no `WouldDelete` candidate. Keep the direct execute refusal and verify again. Do not enable or call the physical delete branch during that test.
- **Certification impact:** blocks certification of the *complete* production integration and its reachable dry-run contract. It is not a stale-approval or destructive-execution bypass.

## 5. Cross-cutting governance and bypass assessment

| Boundary | Independent result |
|---|---|
| Rejection vs freshness | Rejection writes only a separately authenticated decision record; it does not call `CreatePendingAsync`, create a receipt, or change the target. Rejection can be recorded even when the plan is stale; that is negative evidence and cannot authorize the effect. |
| Reservation vs approval validation | There is no current planner reservation API. The durable operation store itself refuses GC `CreatePendingAsync`; a historical pending record is classified `Unverified`/`RecoveryRequired`, not authorized. |
| Stale/replayed/expired plan | Exact plan readback validates artifact digest and run ID. Host approval binds the plan/effect before display; trusted dispatch checks the exact invocation. Any stale observation becomes a durable refusal. No new approval receipt or reservation is generated. |
| Rejected decision to execution | Rejection files are not durable operation records. Worker dispatch accepts only operation records and rejects the GC operation before claim. |
| Recovery | Rejection inspection is read-only; incomplete/corrupt evidence yields `RecoveryRequired`. Generic interrupted-terminalization and transitions refuse GC. There is no GC handler that replays mutation. No `Applied`/`NotApplied` physical outcome is claimed. |
| Legacy execute tool | Tool is destructive-policy gated; ordinary dispatch cannot call its execute body. Trusted dispatch calls `RecordApprovalAsync`, which refuses. Zero-argument/legacy calls fail with `GC_EXACT_PLAN_REQUIRED`. |
| Persisted legacy job | Runner marks `GenerationGcExecute` failed / `not_attempted` before maintenance exclusion and collector composition. |
| Direct collector | Public constructors leave `_allowLegacyExecution=false`; `execute:true` refuses before candidate execution. This is source-verified. The only remaining reachable collector call is the non-mutating dry-run; its completeness-selection defect is GC-CERT-04. |
| Store deletion APIs | Dense/lexical store `DeleteGenerationAsync` still exists for legitimate source-tombstone handling and the disabled legacy collector. `SourceDeletionCoordinator` calls it only as a separate tombstoned source-deletion lifecycle. No governed GC plan/rejection path calls it. Conditional detach and native rename code are not wired to GC approval. |
| PowerShell/CLI | Public host transports an approval request/response; it does not implement a GC-specific P/Invoke or deletion route. Maintenance CLI offers dry-run/status/result, not GC execute. |

This is a production source/call-path review with selected dynamic tests, not a proof against reflection, arbitrary third-party code directly invoking low-level storage APIs, non-cooperating external filesystem writers, or OS/power-loss behavior.

## 6. Negative-case certification matrix

“Dynamically tested” means the selected safe test exercised the described contract. Synthetic evidence does not prove an unexercised production OS/native effect.

| Case | Classification | Evidence / qualification |
|---|---|---|
| Wrong source, generation, modality | **STATICALLY VERIFIED; PARTLY TESTED** | Exact target and effect binding are in the persisted plan and approval request. Wrong effect is tested; each source/modality substitution is not separately exercised through live production composition. |
| Wrong storage root / locator | **NOT EVALUATED END-TO-END** | Opaque store/locator identity is in the effect. No live configured production root substitution or cross-root host invocation was run; reservation/effects remain disabled. |
| Changed incarnation / physical fingerprint | **DYNAMICALLY TESTED (synthetic approval boundary; managed adapter verified)** | Stale approval test; isolated dense/lexical adapter tests verify payload/incarnation reads. No native effect. |
| Changed source snapshot / manifest / retention | **DYNAMICALLY TESTED (synthetic)** | Planner changes to snapshot, ownership/manifest fingerprint and terminal-reference evidence refuse. A dedicated changed-attempt and changed-ledger race was not independently executed. |
| Changed native observation | **NOT EVALUATED** | No native feasibility or native mutation test was run; reservation still refuses without the lifecycle fence. |
| Wrong plan digest / artifact bytes | **DYNAMICALLY TESTED** | Wrong submitted digest rejection and tampered plan artifact readback are covered. |
| Expired approval | **DYNAMICALLY TESTED FOR HISTORICAL RECEIPT ONLY** | Signed historical receipt and slot become expired; no new positive receipt is issued by current host dispatch. |
| Approval replay / duplicate reservation | **DYNAMICALLY TESTED AS REFUSAL** | Two file-store instances and repeated requests cannot create a GC slot. This is not a successful single-use reservation test; no positive reservation is operational. |
| Stale approval / changed target | **DYNAMICALLY TESTED (synthetic)** | Incarnation, payload, snapshot, manifest, retention and post-observation changes all result in refusal and no slot/receipt. |
| Concurrent reservation / cross-process | **BLOCKED / NOT EVALUATED POSITIVELY** | Every create is unconditionally rejected, including separate store instances. No positive reservation race can be certified. |
| Human approval unavailable / not granted | **DYNAMICALLY TESTED THROUGH INJECTED HOST ADAPTER** | Blank and null responses persist distinct non-grant codes in test; the real PowerShell protocol collapses human decline and no prompt to the same blank response. |
| Duplicate/conflicting rejection | **DYNAMICALLY TESTED** | Exact retry is idempotent; changed reason for the same decision identity conflicts without overwrite. |
| Corrupt/interrupted rejection | **DYNAMICALLY TESTED, PARTIAL MATRIX** | Tampered authenticated payload and leftover staging file produce recovery-required; arbitrary truncation/null/corrupt-key variants were not all exercised. |
| Rejection signer/persistence unavailable | **PARTLY TESTED** | File publication obstruction is dynamically visible as `GC_REJECTION_PERSISTENCE_FAILED`; current-user DPAPI/key loss was not exercised. |
| Missing terminal generation, dense/lexical | **DYNAMICALLY TESTED** | Completed and superseded terminal references in both modalities, plus recoverable input, become missing `Unknown` observations and make the governed planner reject. |
| Missing historical ledger generation | **DYNAMICALLY TESTED** | Valid completed ledger fixture retains legacy historical references and makes inventory incomplete without corrupting ledger attribution. |
| Failed/abandoned attempt | **NOT EXPRESSIBLE IN CURRENT MODEL** | Attempt enum has no `Failed` or `Abandoned`; no separate case can be constructed. |
| Incomplete inventory via legacy dry-run | **STATICALLY VERIFIED FINDING GC-CERT-04; NOT DYNAMICALLY TESTED** | Plan/revalidation code does not gate on completeness flags or missing diagnostics; production dry-run is reachable. No destructive run was attempted. |
| Active reader / cooperating writer | **DYNAMICALLY TESTED (isolated managed lock)** | GC observation permits shared reader use and refuses an exclusive generation writer. This is advisory observation, not an effect-time fence. |
| Concurrent rebuild/reference publication | **NOT EVALUATED** | No authoritative cross-store reservation fence exists; no native or positive reservation experiment was authorized. |
| Legacy execute / stale persisted job | **DYNAMICALLY TESTED** | Tool binding and runner tests reject before child/collector/index lock. |
| Generic worker / recovery-triggered execution | **DYNAMICALLY TESTED + STATICALLY VERIFIED** | Worker refuses before claim; operation store refuses create/transition. No GC recovery effect handler is wired. |
| Direct public collector execute | **STATICALLY VERIFIED** | Public constructor leaves effect flag false; guard precedes target execution. No delete was called. |
| Native rename, quarantine, purge, physical outcome | **BLOCKED / NOT EVALUATED** | Explicitly unauthorized. No native experiment, filesystem quarantine, generation deletion, purge or P2 operation was performed. |

## 7. Independent validation

SDK resolved to **10.0.405** under `global.json`; the test project targets `net10.0`, xUnit v2 with VSTest. Both commands used `--no-restore`; no package restore or intentional network access occurred.

```powershell
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -v minimal
```

**Exit 0; build succeeded, 0 warnings, 0 errors.**

The independent test selection used:

```powershell
$selectors = @(
  'GovernedGenerationGcTests', 'GenerationRetentionDecisionAdapterTests',
  'SourceIndexGenerationInventoryTests', 'GenerationReferenceRetentionLifecycleTests',
  'DurableOperationStoreTests', 'ProductionGcV2AuthorityTests', 'ProductionGcV2C1ContractsTests',
  'SemanticIndexMaintenanceRunnerTests', 'MaintenanceToolArgumentBindingTests.LegacyDestructiveLaunch',
  'MaintenanceToolArgumentBindingTests.ReadStatusAndReadResult',
  'MaintenanceToolArgumentBindingTests.ToolWrapperJsonStringArguments',
  'MaintenanceToolArgumentBindingTests.MaintenanceExecutorRejectsMalformed',
  'ToolPolicyTests.GenerationGcExecutePolicy', 'GenerationLifetimeCoordinationTests',
  'SourceIndexGenerationGarbageCollectorTests.ReceiptlessCompletedAttempt',
  'HostDestructiveApprovalInputSeamTests',
  'SourceIndexRecoveryIdentityResolutionTests.ValidCompletedResolution',
  'SourceIndexRecoveryIdentityResolutionTests.ValidCompletedLedger'
)
$filter = '(' + (($selectors | ForEach-Object { "FullyQualifiedName~$_" }) -join '|') +
  ')&FullyQualifiedName!~SourceDeletionPublishesTombstone&FullyQualifiedName!~MixedCompleteAuditContract'
$env:TT_LocalDataRoot = Join-Path $env:TEMP ('luna-gc-delta-' + [guid]::NewGuid().ToString('N'))
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --filter $filter -v minimal
```

**Exit 0; 226 passed, 0 failed, 0 skipped.** The temporary `TT_LocalDataRoot` was unique to this run and removed on exit. No test invoking physical source-generation deletion, native feasibility, quarantine, purge or production-index mutation was selected. This is a targeted filtered result, not full test-suite certification. The complete independent output is in `C:\Users\dan\.copilot\session-state\12201536-969e-4506-9503-206dc0071f10\files\luna-gc-postrepair-independent-validation.txt`; build output is in the adjacent `luna-gc-postrepair-independent-build.txt`.

## 8. Per-domain certification matrix

| Domain | Disposition | Evidence | Limitations / remaining action |
|---|---|---|---|
| Exact planning | **PASS WITH LIMITATIONS** | Canonical one-effect plans, persisted SHA verification, exact target binding, repeated plan/effect tests. | Governed planner rejects incomplete inventory; legacy dry-run candidate selection remains open as GC-CERT-04. |
| Identity preservation | **PARTIAL** | Effect binds source, modality, generation, store/locator, incarnation, snapshot/build and physical fingerprint. | No mutation-grade same-object/native identity continuity; wrong-root live integration not exercised. |
| Retention | **PARTIAL / BLOCKED FOR EFFECTS** | Governed planner blocks terminal and historical references; no implicit release in that path. | Owner-approved retirement-release policy remains absent. Legacy collector retains its existing retention interpretation and has no execution authority. |
| Inventory completeness | **PASS FOR SOURCE AND GOVERNED PLANNER; REPAIR REQUIRED FOR LEGACY DRY-RUN CONSUMER** | Independent missing terminal, dense/lexical and historical-ledger tests pass. | Legacy collector ignores completeness flags when selecting other candidates. |
| Durable plans | **PASS WITH LIMITATIONS** | Canonical create-only plans, digest and restart readback; tamper test passed. | Filesystem path storage and process-crash evidence only; no OS/power-loss guarantee. |
| Approval | **PARTIAL / REFUSAL ONLY** | Exact persisted preview and trusted single-use dispatch; rejection path signed and tested. | Current implementation creates no positive approval receipt for reservation; live PowerShell/DPAPI host path untested. |
| Reservation safety | **PASS BY FAIL-CLOSED DISABLEMENT** | Both planner path and file store reject; historical valid slot is Unverified/RecoveryRequired; worker refuses. | No atomic reservation fence is implemented. |
| Reservation functionality | **BLOCKED / DISABLED** | No new GC operation can be created; fresh valid plans also refuse. | Requires shared target/lifecycle fence across publication, attempts, ledger and physical identity. |
| Rejection evidence | **PASS WITH LIMITATIONS** | Authenticated create-only record, request binding, reason, UTC timestamp, duplicate/conflict/corrupt/restart/persistence tests. | Human decline cannot be distinguished from unavailable prompt; no live production DPAPI key test. |
| Recovery | **PARTIAL / BLOCKED** | Corrupt/orphan/partial evidence remains recovery-required; worker never replays. | No attempt or physical-outcome reconciliation; Applied/NotApplied are not established. |
| Concurrency | **PARTIAL** | Separate operation-store instances cannot create GC slot; cooperative lifetime reader/writer lock tests pass. | Positive reservation and publication/ledger races not implemented or tested. |
| Legacy execution isolation | **PASS WITH LIMITATIONS** | Tool, runner, public collector constructor, generic worker and operation store fail closed. | Legacy dry-run has GC-CERT-04; direct collector execution guard static-verified. |
| Production composition | **PARTIAL** | Tools register under `SourceIndexLifecycleEnabled`; planner, file observer, plan/evidence store, current-user signer and rejection store are composed. | No live production-root end-to-end run; reservation intentionally disabled. |
| PowerShell integration | **PASS WITH LIMITATIONS** | Existing host request/response transport is reused; exact effect preview is generated from persisted plan. | No live host exercise; blank response ambiguity is accurately recorded as non-grant. |
| Storage abstraction | **PARTIAL** | Governance records bind opaque identities and do not move/delete physical generations. | Current observer/store and operation/rejection persistence are filesystem-specific; SQLite is deferred. |
| Test evidence | **PASS WITH LIMITATIONS** | Independent offline build and 226 targeted tests passed. | Filtered only; no full suite, native tests, physical delete/quarantine, or positive reservation. |
| Repository preservation | **PASS** | HEAD/gitlink, empty indexes, all 47 manifest hashes, protected gates and governing evidence checked. | Existing owner worktree changes remain untouched. |

## 9. Deferred governance and disposition

These boundaries remain open and unauthorized: retention-release policy activation; native feasibility; same-object quarantine; authoritative physical `Applied`/`NotApplied` reconciliation; production destructive GC; irreversible purge; SQLite migration; P2 / Stage 2. No code path activated them during this certification.

### Milestone recommendation

Do **not** promote the complete production-integration increment to a certified milestone yet. First make the legacy collector and its dry-run result honor inventory completeness and add a regression test for a missing terminal reference plus a separate candidate. Re-certify that bounded delta.

The non-mutating planner/inspection/evidence foundation can remain behind its existing lifecycle gate. GC-CERT-01's fail-closed reservation deferral is a legitimate safe limitation; do not implement a positive reservation by adding a snapshot recheck alone. Once GC-CERT-04 is repaired, `PASS_WITH_LIMITATIONS` may be appropriate for the non-mutating milestone, explicitly excluding reservation functionality and all native/effect guarantees. No certification here authorizes proceeding to the native or P2 milestones.

### Sol High handoff

1. Gate `SourceIndexGenerationGarbageCollector.PlanAsync` on `DenseComplete`, `LexicalComplete`, complete ownership and absence of unknown/missing references; do not return a `WouldDelete` candidate from an incomplete inventory.
2. Apply the same fail-closed completeness check in `RevalidateReachabilityAsync`, so an eventual internal/test-only legacy execution cannot treat a partial snapshot as authoritative.
3. Add only isolated, non-mutating tests that assert both the legacy plan and maintenance dry-run omit candidates when a terminal attempt references a missing dense or lexical generation. Preserve the public and runner execution refusals; do not call a delete method.
4. Keep positive GC reservation disabled until a separate exact lifecycle/physical fence is established. Keep native work, purge and P2 outside this repair.

**Independent certification result: REPAIR_REQUIRED.** The original three repairs pass within the stated limitations; GC-CERT-04 is a separate confirmed advisory-path defect. No production code was modified, no native mutation was attempted, and P2 remains inactive and unauthorized.
