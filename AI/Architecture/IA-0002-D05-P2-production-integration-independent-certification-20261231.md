# IA-0002-D05-P2: independent production-integration certification

**Reviewer:** Luna High  
**Review date:** 2026-12-31  
**Disposition:** **REPAIR_REQUIRED**  
**Scope:** Sol High's non-destructive semantic-index GC integration only. This is an independent source/test review; it does not authorize code repair, native effects, purge, or P2.

## 1. Executive disposition

The reviewed implementation establishes useful, reachable read-only planning and multiple fail-closed barriers around the old GC deletion path. The independent offline Agent build succeeded, and the expanded isolated test selection passed. Static call-path review found no Agent production route that can use the new GC approval/reservation to reach native quarantine or deletion; legacy execution is rejected at the tool/runner/collector/operation-worker boundaries.

Certification is nevertheless **REPAIR_REQUIRED**, not PASS or PASS_WITH_LIMITATIONS. Three in-scope contracts are incomplete:

1. The approval-recording path revalidates a plan, then publishes the receipt and creates its reservation without repeating or holding freshness authority. A target/lifecycle change in that interval can be recorded as `Authorized`.
2. Inventory completeness omits missing `TERMINAL_ATTEMPT` references when synthesizing missing-generation observations and when computing completeness. The planner can therefore treat a lifecycle snapshot as complete despite a missing protected terminal generation.
3. Exact-plan rejections are returned to the caller but are not durably recorded as a `Rejected` decision. The promised auditable negative-decision state is absent.

These are not findings that GC currently mutates an index: the execution gate remains disabled. They prevent certification of exact approval, complete-snapshot, and durable decision contracts, and must be repaired before any future activation review.

Native identity-to-effect continuity, physical quarantine, post-effect outcomes, power-loss durability, SQLite, purge, and P2 remain blocked/deferred by governance. They were not exercised and must not be inferred from these tests.

## 2. Scope, authority, and evidence

The review followed the governing [production-integration architecture](./IA-0002-D05-P2-production-integration-architecture.md) and compared it with Sol's [implementation closeout](./IA-0002-D05-P2-production-integration-closeout.md), production source, tests, and recorded validation. Reviewers must use the exact repositories and revisions below; this report does not revise historical preparation certifications.

### Certification inputs

| Input | Identity / finding |
|---|---|
| Parent HEAD | `f5ac69ac8977c7c135f2635bccab598a33b7468a` |
| Agent HEAD | `b2630a09d56cd38c932ddd7c927c127a330c0280` |
| Parent gitlink | `b2630a09d56cd38c932ddd7c927c127a330c0280`, matching Agent HEAD |
| Indexes | No staged paths in either repository |
| Architecture SHA-256 | `8A709EF22F6F6B7335145A6714860A56539F28FE6B252FC2F36DC6BCFB7E969A` |
| Closeout SHA-256 | `0DD186D4FE10443E784D48FB30CF5715295642BB3B4875E13498702D390A7967` |
| Implementation source manifest | 27 entries; independently recomputed **27/27 match**; manifest SHA-256 `F5258D7685305ADBF541A655FCFC281AFD3621F02C481FA552181D1D6A3A3846` |
| Follow-up operational task | Current file SHA-256 `9D852E36BAB1B8492CA6307ED0EFA0906196B9A9B4B412724F5073B9EA48BF91`; read directly; not modified |
| Sol's validation log | `C:\Users\dan\.copilot\session-state\12201536-969e-4506-9503-206dc0071f10\files\generation-gc-validation.txt`; reported 81 tests and 220 test-build warning lines |
| Luna's independent validation | `C:\Users\dan\.copilot\session-state\12201536-969e-4506-9503-206dc0071f10\files\luna-gc-independent-validation.txt`; 147 passed, 0 failed/skipped |
| Luna's independent build | `C:\Users\dan\.copilot\session-state\12201536-969e-4506-9503-206dc0071f10\files\luna-gc-independent-build.txt`; build succeeded with 0 warnings/errors |

The source manifest covers the new plan, observation, receipt and store code; production integration and gates; the directly related tests and README; and Sol's closeout. The governing architecture was separately fingerprinted above. No parent or Agent HEAD/gitlink drift occurred during review.

### Protected native-gate preservation

All five protected files remain in their previously observed states and their current SHA-256 values match the earlier recorded values:

| File | Existing state | SHA-256 |
|---|---|---|
| `Tests/D05IncrementANativeTests.cs` | Modified | `FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808` |
| `Tests/D05NativeProbe.cs` | Modified | `A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C` |
| `Tests/D05WindowsNativeFeasibilityTests.cs` | Modified | `51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133` |
| `Tests/D05NativeExecutionGate.cs` | Untracked | `78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2` |
| `Tests/D05NativeExecutionGateTests.cs` | Untracked | `B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338` |

The separate untracked `Tests/D05NativeFirstPreparationTests.cs` and pre-existing authorization documents were also left untouched. Parent `.gitignore` and `TechToolbox.psd1` are independently dirty; the latter's diff is only the generated date. They were preserved and do not affect the GC certification inputs. The Agent has the implementation delta plus existing owner D05 changes and untracked owner documents; no files were staged, reset, cleaned, committed, or overwritten.

## 3. Implementation inventory and architectural conformance

Relevant implementation:

- [GovernedGenerationGcPlan.cs](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlan.cs) and [GovernedGenerationGcPlanner.cs](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs): exact one-target advisory plan/effect identities, lifecycle digests, freshness checks and candidate dispositions.
- [FileGenerationGcObservationSource.cs](../../src/TechToolbox.Agent/Retrieval/FileGenerationGcObservationSource.cs): dense/lexical verified payload observations and optional native identity observation.
- [GenerationGcPlanStore.cs](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs) and [GenerationGcApprovalReceipt.cs](../../src/TechToolbox.Agent/Retrieval/GenerationGcApprovalReceipt.cs): create-only plan artifact, receipt verification, reservation and evidence inspection.
- [ProductionSourceIndexLifecycle.cs](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs): production composition of read-only inventory, stores, lifetime coordination, native observer and current-user signer.
- [SourceDiscoveryIngestionToolExecutor.cs](../../src/TechToolbox.Agent/Execution/SourceDiscoveryIngestionToolExecutor.cs), [SemanticIndexMaintenanceToolProvider.cs](../../src/TechToolbox.Agent/Registry/SemanticIndexMaintenanceToolProvider.cs), [ToolPolicy.cs](../../src/TechToolbox.Agent/Registry/ToolPolicy.cs), [HostDestructiveApprovalAdapter.cs](../../src/TechToolbox.Agent/Core/HostDestructiveApprovalAdapter.cs): Agent-local census, plan, inspect and approval tools.
- [SemanticIndexMaintenanceRunner.cs](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceRunner.cs), [SourceIndexGenerationGarbageCollector.cs](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs), [DurableOperationWorker.cs](../../src/TechToolbox.Agent/Operations/DurableOperationWorker.cs), [FileDurableOperationStore.cs](../../src/TechToolbox.Agent/Operations/FileDurableOperationStore.cs): legacy and generic worker refusal boundaries.
- [GovernedGenerationGcTests.cs](../../src/TechToolbox.Agent/Tests/GovernedGenerationGcTests.cs), [SemanticIndexMaintenanceRunnerTests.cs](../../src/TechToolbox.Agent/Tests/SemanticIndexMaintenanceRunnerTests.cs), [MaintenanceToolArgumentBindingTests.cs](../../src/TechToolbox.Agent/Tests/MaintenanceToolArgumentBindingTests.cs): new isolated contract tests.

| Architecture requirement | Disposition | Independent finding |
|---|---|---|
| Exact source, modality, generation and store identity | **PARTIALLY IMPLEMENTED** | Plan binds IDs, store/locator hashes, incarnation, snapshot, build and payload fingerprint. `file:v2` IDs are retained. No activation-grade physical identity continuity is established. |
| Deterministic effect and persisted plan digest | **IMPLEMENTED, LIMITED** | One-member effect digest is recomputed on read; create-only canonical bytes are SHA-256 checked. PlanRunId is random/unique; deterministic identity applies to the effect, not repeated run artifacts. |
| Complete inventory and retention evaluation | **REPAIR_REQUIRED** | Existing inventory supplies full ownership and ledger evidence, and planner blocks any reference on the target. Missing terminal-attempt generation references are omitted from inventory completeness; see GC-CERT-02. No retirement-release policy is invented. |
| Target freshness before approval/reservation | **REPAIR_REQUIRED** | Revalidation is performed before receipt publication, but not held through or repeated at the reservation commit; see GC-CERT-01. |
| Durable exact human approval and 15-minute expiry | **PARTIALLY IMPLEMENTED** | New HMAC receipt binds the plan, effect and action; synthetic tests verify expiry and binding. The live host prompt and new signer/readback path were not exercised. |
| Durable decision vocabulary, including rejection | **REPAIR_REQUIRED** | Plan and pending reservation persist; `Rejected` is not a durable status or record. `RecoveryRequired` is returned as a derived status for evidence gaps. See GC-CERT-03. |
| Quarantine as the first governed effect; purge separate | **DEFERRED BY GOVERNANCE** | Effect schema says Quarantine and computes a destination identity. There is no production quarantine adapter, destination occupancy proof, or native executor. |
| Crash recovery and authoritative physical outcomes | **PARTIALLY IMPLEMENTED / BLOCKED** | Missing/corrupt/orphan slot evidence is classified without replay. `Applied`, `NotApplied`, `Attempted`, and physical `Indeterminate` outcomes cannot be established and are intentionally not produced. |
| Generation lifetime and reader safety | **PARTIALLY IMPLEMENTED** | Existing lock coordination is reused for advisory observation. No final exclusive target/lifecycle fence exists because no effect is enabled. Current inventory is not atomic across modalities and lifecycle stores. |
| Legacy execute and durable-worker isolation | **IMPLEMENTED, STATICALLY VERIFIED** | Tool/runner/collector/store/worker paths refuse effect execution. Dynamic coverage exists for the legacy tool and stale maintenance job; the direct collector gate was verified in source, not separately invoked. |
| Production planning and inspection tools | **IMPLEMENTED, PARTIALLY TESTED** | Production composition and tool dispatch are present behind `SourceIndexLifecycleEnabled`; planner/store tests exercise the components. No end-to-end production-root tool invocation was run. |
| Storage-neutral governance / future SQLite | **PARTIALLY IMPLEMENTED** | Plan and receipt avoid physical paths; file locator/native identities are opaque adapter evidence. Candidate validation directly recognizes the current file source-ID scheme. SQLite is not implemented, as directed. |
| Test/certification evidence | **PARTIALLY IMPLEMENTED** | 147 safe filtered tests and a clean Agent build passed; live host, native mutation, crash-in-effect, and independent operational certification remain absent. |

## 4. Authorization and bypass analysis

### Reachable production paths checked

1. Agent registration remains guarded by `SourceIndexLifecycleEnabled` in `AgentCore`. The new census/plan/inspect tools route to `CreateGovernedGenerationGcPlanner`; production composition uses the read-only ownership/ledger inventory and production native observer.
2. The destructive tool name remains classified as destructive. `RunToolAuthorized` first validates the trusted context, then routes the GC action to `RecordApprovalAsync`; ordinary `RunTool` refuses destructive calls.
3. The old zero-argument `launch_generation_gc_execute` no longer launches a child. `LaunchGenerationGcExecute` throws `GC_EXACT_PLAN_REQUIRED`; the legacy ToolWrapper test confirms the explicit error.
4. A persisted old `GenerationGcExecute` status is failed as `not_attempted` before maintenance exclusion or collector composition. A synthetic test asserts the collector factory and index lock are not reached.
5. The production collector's internal legacy-execution flag defaults false; production composition explicitly passes false. `ExecuteAsync(..., execute: true)` refuses before reaching its candidate delete method. Public callers cannot set the internal flag through the public collector constructor.
6. `DurableOperationWorker.RunAsync` refuses `GenerationGcQuarantine` before claiming an operation. `FileDurableOperationStore.TryTransitionAsync` independently refuses transitions for that kind. Tests exercise the new reservation/worker refusal with temporary storage.
7. Agent production `DeleteGenerationAsync` call sites found in the GC candidate executor and `SourceDeletionCoordinator`. The latter is a separate source-tombstone lifecycle, not an alternate GC tool/worker route. No other production GC path to `Directory.Delete` or `ConditionalDetachGenerationAsync` was found.
8. `Core.Program` exposes dry-run/status/result and maintenance-runner dispatch; it has no execute CLI command. New GC planning/approval contains no generation rename, move, detach, or delete call.

### Bypass-case disposition

| Case | Classification | Evidence |
|---|---|---|
| Legacy execute tool call | **TESTED** | ToolWrapper test receives `GC_EXACT_PLAN_REQUIRED`; source dispatch routes exact approval separately. |
| Stale persisted legacy execute job | **TESTED** | Temporary status fixture; runner writes `GC_NOT_AUTHORIZED` / `not_attempted` before collector creation and index lock. |
| Direct public collector call with `execute: true` | **STATICALLY VERIFIED** | Production constructor cannot enable internal legacy flag; `ExecuteAsync` gate precedes candidate execution. No standalone dynamic direct-call test was run. |
| Durable worker or recovery-triggered execution | **TESTED / STATICALLY VERIFIED** | Synthetic worker rejects the GC operation before claim; store transition gate rejects it. No GC recovery handler exists in dispatch. |
| Authorization receipt activating native mutation | **STATICALLY VERIFIED** | Receipt/reservation returns `EffectExecutionEnabled=false`; worker, store transitions, legacy runner, and production collector all refuse. |
| Unauthorized native mutation attempt | **NOT EVALUATED DYNAMICALLY; STATICALLY VERIFIED NO GC EFFECT PATH** | No native mutation experiment or mutation attempt was authorized or run. |
| Direct low-level generation-store delete | **SEPARATE LIFECYCLE, NOT A GC BYPASS FOUND** | Public store methods remain for existing source-deletion flows; GC's own call is only reachable through its guarded legacy executor. |

This is a source-level closure audit plus selected tests, not proof against arbitrary in-process reflection, an independently written plugin calling public storage APIs, or non-cooperating external processes.

## 5. Consolidated defect ledger

### GC-CERT-01 — Approval reservation can be committed from a stale observation

- **Severity:** MEDIUM  
- **Category:** CONFIRMED DEFECT  
- **Affected files:** [GovernedGenerationGcPlanner.cs](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs), [GenerationGcPlanStore.cs](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs)
- **Exact locations:** [RecordApprovalAsync](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L73), its freshness check at [line 86](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L86), receipt publication at [line 97](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L97), direct store reservation at [line 98](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L98), and the separate freshness-checking [ReserveAsync](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L62) wrapper. The store-level reservation is at [GenerationGcPlanStore.ReserveAsync](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs#L131).
- **Violated invariant:** A stale or changed target must not become durably authorized/reserved; relevant freshness must be checked at the authoritative admission boundary.
- **Static proof:** `RecordApprovalAsync` calls `ObserveEffectAsync`, then reads prior evidence, signs/publishes a receipt, and invokes `plans.ReserveAsync` directly. That store method verifies the plan and receipt but does not capture inventory or verify current target state. The planner's freshness-rechecking wrapper exists but is bypassed by this path. The per-generation shared observation lease is released before the receipt and reservation are committed.
- **Consequence:** A cooperating writer/lifecycle change in the interval can leave a valid receipt plus pending slot that inspection reports as `Authorized`/`NotAttempted` despite a changed target. All current effect-execution gates still refuse, so this is not a demonstrated mutation bypass. It would be unsafe to treat this reservation as execution-ready in a later activation campaign.
- **Recommended repair:** Make freshness validation part of the single authoritative reservation path and serialize it with the target/lifecycle fence required by the architecture. Do not report `Authorized` if the exact target/lifecycle no longer matches. Preserve create-only/idempotent reservation and the existing lock-order contract.
- **Required validation:** Add a deterministic fault-injection test that changes incarnation, payload, or a reference after approval validation but before reservation publication; assert no authorized reservation is accepted. Add a cross-process same-slot concurrency case and rerun receipt-expiry/substitution tests.
- **Certification impact:** Blocks exact-authorization and concurrency certification.

### GC-CERT-02 — Missing terminal-attempt generations are not counted as incomplete inventory

- **Severity:** MEDIUM  
- **Category:** CONFIRMED DEFECT  
- **Affected files:** [SourceIndexGenerationInventory.cs](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs), [GovernedGenerationGcPlanner.cs](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs)
- **Exact locations:** terminal references are created at [SourceIndexGenerationInventory.cs line 285](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs#L285), [line 338](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs#L338), and [line 339](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs#L339); the missing-generation synthesis filter is at [line 436](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs#L436); `DenseComplete` is assigned at [line 450](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs#L450); the planner's `IsComplete` gate is at [GovernedGenerationGcPlanner.cs](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L135).
- **Violated invariant:** A complete lifecycle snapshot must reject any missing referenced generation, including an unreleased terminal-attempt reference.
- **Static proof:** `TERMINAL_ATTEMPT` is emitted for completed/superseded attempts, but omitted from the `orderedRefs` kinds used to create synthetic `Unknown` missing-generation observations. `DenseComplete`/`LexicalComplete` do not incorporate missing-reference diagnostics. Therefore a validly read terminal attempt whose generation directory is absent can leave completeness true and allow an unrelated unreferenced candidate to be planned.
- **Consequence:** The planner can report a complete actionable snapshot when historical retention evidence is physically inconsistent. The target still has to be individually unreferenced and all active effect gates remain closed; no physical deletion was observed.
- **Recommended repair:** Include terminal references in missing-generation validation and derive completeness from the reconciled reference/physical set, not just successful enumeration and committed observations.
- **Required validation:** Build a real isolated manifest/attempt fixture with a terminal attempt referencing an absent generation plus a second unreferenced committed generation. Assert inventory is incomplete and no plan artifact is written. Cover dense and lexical modalities and the legacy-ledger path.
- **Certification impact:** Blocks complete-inventory and retention certification.

### GC-CERT-03 — Rejected approval/freshness decisions have no durable decision evidence

- **Severity:** MEDIUM  
- **Category:** CONFIRMED DEFECT  
- **Affected files:** [GenerationGcPlanStore.cs](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs), [GenerationGcApprovalReceipt.cs](../../src/TechToolbox.Agent/Retrieval/GenerationGcApprovalReceipt.cs), [GovernedGenerationGcPlanner.cs](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs)
- **Exact locations:** [GenerationGcEvidenceStatus](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs#L7), [InspectEvidenceAsync](../../src/TechToolbox.Agent/Retrieval/GenerationGcPlanStore.cs#L77), [RecordApprovalAsync](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs#L73), and [DurableOperationKind](../../src/TechToolbox.Agent/Operations/DurableOperationContracts.cs#L6).
- **Violated invariant:** Durable evidence must distinguish an exact rejected decision from “not authorized/no decision,” without creating an effect reservation or attempt for a denial.
- **Static proof:** Missing/wrong approval, stale target, wrong scope, duplicate slot and expired approval are thrown or represented as transient inspection strings. No append-only rejection record or `Rejected` vocabulary is written. The host's declined decision returns before `RecordApprovalAsync` and leaves no per-plan denial evidence.
- **Consequence:** After restart, an auditor cannot distinguish a user denial from a never-presented plan using durable GC evidence. This is an audit/state-contract gap, not an authorization bypass.
- **Recommended repair:** Add an authenticated append-only negative decision record bound to the plan artifact/effect, decision identity, timestamp, expiry/reason, and policy version. Keep it distinct from the reservation/attempt chain and do not let it authorize an effect.
- **Required validation:** Cover denial, stale plan, wrong effect, expiration, duplicate/replayed request, partial write, corruption, and restart readback. Assert no reservation or effect attempt is created.
- **Certification impact:** Blocks durable evidence/state-machine certification.

### Finding-category separation

| Category | Items | Disposition |
|---|---|---|
| **CONFIRMED DEFECT** | GC-CERT-01, GC-CERT-02, GC-CERT-03 | Repair required; no native effect was observed. |
| **UNVERIFIED RISK** | Native path/object continuity, non-cooperating process races, power-loss behavior, live host integration | Do not infer safety; blocked or not evaluated below. |
| **TEST COVERAGE GAP** | New production HMAC receipt path; live console/PowerShell approval; direct public collector refusal; full crash-window and changed-reference races | Add focused isolated tests in the repair delta; do not run destructive native tests. |
| **ARCHITECTURAL AMBIGUITY** | Owner-approved retention-release semantics; required durability boundary (process crash vs OS crash vs power loss) | Preserve current fail-closed behavior until the owner resolves each policy. |
| **AUTHORIZED DEFERRED WORK** | Native quarantine feasibility/adapter, authoritative physical reconciliation, SQLite migration, purge, P2 activation | Separate governance grants are required; none is implied by this review. |

## 6. Test and validation assessment

### Independently run

SDK resolved to **10.0.405** under the repository's `global.json`; tests target `net10.0`, xUnit v2/VSTest. Both commands used cached assets and `--no-restore`:

```powershell
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --filter 'FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.DryRun|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.PersistedLegacyExecute|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.GenerationGcDryRun|FullyQualifiedName~MaintenanceToolArgumentBindingTests.LegacyDestructiveLaunch|FullyQualifiedName~MaintenanceToolArgumentBindingTests.ReadStatusAndReadResult|FullyQualifiedName~SourceIndexGenerationGarbageCollectorTests.ReceiptlessCompletedAttempt|FullyQualifiedName~GenerationRetentionDecisionAdapterTests|FullyQualifiedName~DurableOperationStoreTests|FullyQualifiedName~ToolPolicyTests.GenerationGcExecutePolicy|FullyQualifiedName~ProductionGcV2AuthorityTests|FullyQualifiedName~ProductionGcV2C1ContractsTests|FullyQualifiedName~GenerationLifetimeCoordinationTests' -v minimal
```

**Exit 0; 147 passed, 0 failed, 0 skipped.** The captured incremental run emitted no warnings. It exercised isolated plan/effect bytes, synthetic receipt/reservation behavior, current-user-key test lifecycle in a temporary root, fixture reservation races, legacy launch refusal, stale-job refusal, durable-worker refusal, and generation-lifetime coordination.

```powershell
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -v minimal
```

**Exit 0; 0 warnings, 0 errors.** No package restore, network, native feasibility suite, production-root mutation, or GC deletion test was run.

Sol's original validation log independently shows its narrower exact command and **81 passed, 0 failed, 0 skipped**. That original test-project compilation produced 220 warning lines, including platform, nullable, obsolete API and xUnit analyzer warnings; the Agent production build had no warnings. The 147-test rerun was incremental, so its zero warning output does not establish a clean full test-project recompile.

### Negative-case matrix

| Negative case | Classification | Evidence / gap |
|---|---|---|
| Wrong source / generation / modality / effect | **PARTLY TESTED** | Synthetic approval effect substitution is refused; end-to-end tool binding for each field is not tested. |
| Wrong storage root / locator | **NOT EVALUATED IN NEW INTEGRATION** | Existing V2 fixture authority tests are not the new production planner root-binding path. |
| Wrong incarnation / changed payload | **PARTLY TESTED** | Synthetic incarnation change is stale; real isolated adapters verify incarnation/payload, but no approval-to-reservation race test exists. |
| Changed plan artifact digest / trailing bytes | **TESTED** | Plan digest mutation test; V2 artifact tests also cover canonical persistence. |
| Wrong / expired / replayed approval | **PARTLY TESTED** | Fake evidence source covers wrong effect, expiry and repeated reservation; new signed receipt tampering and real host authorization are not tested. |
| Duplicate same-slot reservation | **TESTED (SYNTHETIC/FILE STORE)** | Two concurrent calls produce one create; repeated request conflicts. |
| Missing operation record / corrupt record | **TESTED** | Restart inspection remains `RecoveryRequired`; corrupt bytes are preserved. |
| Orphan receipt / conflicting signed receipt | **PARTLY TESTED** | Synthetic orphan is surfaced; new production signer corruption/duplicate publication is not independently exercised. |
| Interrupted plan/receipt/operation publication | **PARTLY TESTED** | Missing/partial slot and unexpected transition file are tested; crash injection at every write boundary is absent. |
| Ambiguous/incomplete retention | **PARTLY TESTED** | References on a synthetic target block; missing terminal-attempt generations are not covered and are a defect. |
| Concurrent rebuild/reference publication | **NOT EVALUATED** | No end-to-end writer race at approval reservation or a final effect fence. |
| Active reader / cooperating writer lock | **PARTLY TESTED** | The adapter permits a reader lease and rejects an exclusive maintenance lease; not a real query/rebuild/GC effect integration. |
| Legacy zero-argument execute | **TESTED** | Agent tool wrapper returns explicit refusal. |
| Persisted legacy execute status | **TESTED** | Runner refuses before collector construction and index exclusion. |
| Direct public collector `execute:true` | **STATICALLY VERIFIED** | The production/public construction path has `_allowLegacyExecution=false`; no dedicated runtime assertion. |
| Recovery-triggered native effect | **STATICALLY VERIFIED** | Generic worker rejects GC before claim; no GC recovery handler is wired. |
| Unauthorized native mutation attempt | **NOT EVALUATED DYNAMICALLY** | No authorized native experiment. Static search finds no new GC effect call. |
| Production host prompt, current-user new receipt MAC and restart readback | **NOT EVALUATED** | Existing tests exercise the old V2 authority and synthetic new-GC evidence, not the live new receipt path. |

Test-quality limits: the new receipt tests inject `IGenerationGcApprovalEvidenceSource`; they do not exercise `GenerationGcApprovalStore.SignGovernedApproval` end-to-end. The approval-preview test invokes a helper rather than the production console/PowerShell prompt. The protected D05 native tests were not run.

## 7. Per-domain certification matrix

| Domain | Disposition | Evidence | Limitation / remaining action |
|---|---|---|---|
| Planning | **REPAIR_REQUIRED** | Canonical one-effect plans, persisted digest, candidate dispositions, stale observation tests. | Fix missing-terminal completeness and stale approval/reservation race; test real inventory integration. |
| Identity | **PARTIAL** | `file:v2`, modality, generation incarnation, snapshot/build, store/locator and payload fingerprint bound. | No mutation-grade same-object continuity or exhaustive root-substitution test. |
| Retention enforcement | **REPAIR_REQUIRED** | All target references block; no permissive terminal-release rule. | Missing terminal-attempt generations do not currently invalidate inventory; owner release policy remains blocked. |
| Durable evidence | **REPAIR_REQUIRED** | Canonical create-only plans, HMAC receipt infrastructure, create-only slot, corruption and restart classifications. | Persist `Rejected`; derived recovery classifications and failure/audit chain need focused tests. No physical attempt/outcome record is active. |
| Authorization | **REPAIR_REQUIRED** | Trusted invocation, destructive policy, single-use scope, exact plan/effect binding, 15-minute expiry and multiple execution refusals. | Repair freshness-to-reservation race. Exact host authorization flow not exercised. |
| Approval signing | **NOT EVALUATED (NEW GC RECEIPT)** | New implementation uses the existing current-user key store with separate HMAC domain; older V2 receipt signer tests passed using temporary roots. | Test new signed-GC receipt publication, tampering, restart verification and issuer/decision bindings in an isolated root; live host remains untested. |
| Legacy execution isolation | **PASS WITH LIMITATIONS** | Tool, runner, collector, durable store and worker barriers; legacy and stale-job tests pass. | Direct collector refusal was statically checked, not separately dynamically tested; arbitrary external code/store API is outside this call-graph certification. |
| Quarantine contracts | **BLOCKED / DEFERRED** | Storage-neutral quarantine operation and deterministic destination identity exist; effect execution flags are false. | No physical quarantine adapter, same-volume/unoccupied destination proof, native execution, or purge. |
| Recovery | **PARTIAL / BLOCKED** | Pre-effect missing/corrupt/orphan evidence is fail-closed; worker cannot replay. | No authoritative `Applied`/`NotApplied` result, mutation crash windows, or native reconciliation. |
| Concurrency | **REPAIR_REQUIRED** | Existing per-generation coordination and synthetic same-slot race tests pass. | Stale observation-to-reservation window; no authoritative publication/ledger fence under an effect lock. |
| Production integration | **PARTIAL** | Feature-gated tools and lifecycle composition are reachable; old maintenance and CLI behavior remains bounded. | No production-root end-to-end invocation or live host approval; current source identity integration is file-store specific. |
| Storage abstraction | **PARTIAL** | Plan/approval contract uses opaque store, locator and destination identities; no filesystem mutation is in governance layer. | Production observation and verification are directory-backed; `file:v2` is explicitly supported, but no SQLite adapter or migration has been tested. |
| Test evidence | **PASS WITH LIMITATIONS** | Independent build and 147 isolated tests passed; Sol's 81-test log reconciles. | Does not cover the three findings, new receipt signer live path, native/physical effects, P2, or full crash matrix. |
| Repository preservation | **PASS** | HEAD/gitlink unchanged, no staged files, manifest 27/27, five protected gate hashes match. | Existing owner worktree changes remain; they were deliberately not altered. |

## 8. Deferred governance gates

| Gate | Certification status |
|---|---|
| Retention-release policy authorization | **BLOCKED**. Current policy preserves and blocks references; no retirement disposition is authorized. |
| Native quarantine qualification | **BLOCKED / NOT EVALUATED**. No native feasibility or mutation test was run. |
| Authoritative physical-outcome reconciliation | **BLOCKED / NOT IMPLEMENTED**. No proof of `Applied`/`NotApplied` exists. |
| Irreversible purge | **DEFERRED**. No purge effect, adapter, approval or test. |
| P2 / Stage 2 activation | **INACTIVE / UNAUTHORIZED**. No activation evidence or execution occurred. |
| Native destructive execution | **DISABLED / UNAUTHORIZED**. The reviewed Agent GC paths refuse it. |

The implementation respects these gates in the inspected production call paths. None is closed by this report or by the 147 passing tests.

## 9. Consolidated Sol High repair handoff

No repair is authorized by this certification. If the owner separately authorizes repair, Sol should treat these as one bounded non-mutating delta campaign:

1. **Complete inventory gate:** reconcile all reference kinds, including missing terminal-attempt references, into inventory completeness. Add dense/lexical and historical-ledger fixtures proving an incomplete reference set cannot produce a plan.
2. **Freshness/reservation gate:** make exact lifecycle/physical freshness an authoritative precondition of the durable approval reservation, with concurrency/lock behavior matching the governing lock order. Add deterministic fault injection between final observation, receipt publication, and slot creation; verify stale changes cannot yield `Authorized`.
3. **Durable negative-decision evidence:** record exact rejected/denied/stale/expired decisions as authenticated append-only evidence without creating a reservation or attempt. Add corruption, partial publication, duplicate, restart, and no-effect assertions.
4. **Focused production-path tests:** exercise the actual GC receipt signer and verifier in a temporary key/store root; verify the single-use host context and exact action digest through the real dispatch pipeline; assert no detached child or index lock is acquired. Retain existing independent worker/store/collector fail-closed barriers.
5. **Certification package:** provide the exact source manifest, commands, exit codes, warnings, test counts, and new test evidence. Do not run native feasibility or mutate an index under this delta campaign.

### Luna's focused delta-certification exit evidence

- The three findings above have dedicated regression tests that fail on current behavior and pass on the repair.
- The exact current signer/host binding is validated through temporary storage and synthetic single-use invocation context without production roots or physical effects.
- Inventory complete/incomplete behavior is tested against real isolated dense and lexical stores, including the absent terminal-reference case.
- Worker, transition-store, runner, collector, and direct tool boundaries still reject execution.
- Independent review confirms no code path or test activates native quarantine, deletion, purge or P2.
- Updated source manifest has no unexplained drift; all five protected native-gate files remain byte-identical.

**Final certification: REPAIR_REQUIRED.** The read-only and legacy-isolation foundation is promising and the execution gates remain closed, but exact admission and durable decision evidence do not yet meet the architecture.
