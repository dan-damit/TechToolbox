# Semantic-index GC: GC-CERT-04 independent delta certification

**Reviewer:** Luna High  
**Review date:** 2026-12-31  
**GC-CERT-04 disposition:** **CLOSED**  
**Overall non-destructive integration milestone:** **PASS_WITH_LIMITATIONS**  
**Scope:** Independent certification of the GC-CERT-04 advisory completeness repair and focused preservation review of GC-CERT-01 through GC-CERT-03. This certifies no positive reservation or physical effect. P2 / Stage 2 remains inactive and unauthorized.

## 1. Executive determination

The confirmed defect was reproduced against the pre-repair source, and all seven reported regression cases then passed independently against the repaired source. The legacy collector, governed planner, and production lifecycle composition now use one fail-closed inventory-completeness predicate. An incomplete modality, ownership snapshot, or unknown classification prevents `WouldDelete` candidates. The maintenance worker persists a failed-but-readable dry-run result, preserves inventory diagnostics, and returns exit code 2. The complete-inventory control continues to produce advisory candidates.

**GC-CERT-04 is CLOSED.** The regression was an advisory correctness inconsistency, not a physical deletion bypass; the repair closes that inconsistency in both planning surfaces and the maintenance report.

**Overall result: PASS_WITH_LIMITATIONS** for the non-destructive production integration only: complete-inventory read-only planning, plan/evidence inspection, and legacy maintenance dry-run. The certification does **not** say that the whole repository worktree is ready to commit, nor that reservation or deletion is operational. GC reservation still fails closed, `execute:true` remains unauthorized, the worker/store refuse GC, and no native or physical-effect behavior was tested. Native quarantine, retention-release policy, authoritative physical-outcome reconciliation, purge, and P2 / Stage 2 remain blocked and unauthorized.

No new finding was identified in the bounded delta review.

## 2. Reviewed source and evidence identity

The report certifies the current worktree inputs below, not merely the Agent commit:

| Input | SHA-256 |
|---|---|
| Operational task | `41D0F6C17AFF24A816612EAC56D5068BB2E2EE348BB24A27678699AD45CCEC5D` |
| [Governing architecture](./IA-0002-D05-P2-production-integration-architecture.md) | `8A709EF22F6F6B7335145A6714860A56539F28FE6B252FC2F36DC6BCFB7E969A` |
| [Previous full recertification](./IA-0002-D05-P2-production-integration-full-recertification-20261231.md) | `B9990EAEEA9E736B7BBC8489BF7996B1ED78D4A49FD00BFBB76B29FD7AD7EFDA` |
| [Sol's GC-CERT-04 repair closeout](./IA-0002-D05-P2-production-integration-gc-cert-04-repair-closeout-20261231.md) | `6ABD1830E80308B02520BB0FA7F9CDA1D6DE65748BF217BADB062C8852E49FE9` |
| [Earlier consolidated repair closeout](./IA-0002-D05-P2-production-integration-repair-closeout-20261231.md) | `CCECC656A2067499A657B103E090B4A9253B2FE030D25DE35F0FD394B5F216FA` |
| [Earlier 47-entry source manifest](./IA-0002-D05-P2-production-integration-repair-source-sha256.txt) | `ABD736E205D3ED7C68037A38A7A44DB0D9C6AD0EB4E2A21E9FEEB06BCF32FAEA` |

I independently applied Sol's 10-entry delta overlay to that manifest and recomputed **47/47** current source hashes: **10/10** overlaid paths and **37/37** untouched paths matched. The task and all prior reports/manifests listed above were read and remained unchanged through validation.

### Repository preservation

- Parent `HEAD`: `f5ac69ac8977c7c135f2635bccab598a33b7468a`.
- Agent `HEAD`: `b2630a09d56cd38c932ddd7c927c127a330c0280`.
- Parent Agent gitlink equals Agent `HEAD`.
- Both indexes were empty; no paths were staged. Parent and Agent `git diff --check` exited 0. Agent Git printed seven existing CRLF-to-LF notices.
- All five protected native-gate hashes matched the earlier independent certification, with the same three modified / two untracked statuses. No protected source was edited during certification.
- Existing owner changes in `.gitignore`, `TechToolbox.psd1`, Agent D05 tests, and authorization documents remain unrelated and untouched. There are substantial existing unstaged and untracked changes; this report does not authorize staging or committing them as a group.
- No P2 activation or GC execution gate was enabled. No source-generation deletion, quarantine, purge, native feasibility, package acquisition, or intentional network access occurred.

## 3. Reproduction and regression-test strength

Before the production repair, the new adversarial tests were run against the baseline. The output records **7 failed, 0 passed, 0 skipped**:

- Five theory rows covered missing completed dense, completed lexical, superseded dense, superseded lexical, and repair-required lexical attempt generations. Each began with unrelated dense and lexical candidates; the baseline legacy collector returned both.
- The missing historical-ledger test produced two unrelated candidates on an inventory containing missing dense and lexical historical references.
- The persisted maintenance dry-run returned exit 0 where exit 2 was required and reported the incomplete run as successful.

This is direct before/after evidence that the regression tests detect the original false-positive selection and result-reporting behavior. The baseline run is recorded in `sol-gc-cert04-before.txt` in the session `files` directory; its final summary is **7 failed**. I independently replayed the exact seven cases against the repair: **7 passed, 0 failed, 0 skipped**.

The scenarios are meaningful production-path tests rather than assertions about the new predicate alone:

- The attempt-reference theory constructs real isolated persistent dense/lexical stores, manifests, attempts, read-only ownership snapshots, and both planners. It first demonstrates two eligible `WouldDelete` control candidates, then adds a missing reference in one modality and asserts both candidates disappear, the governed planner emits no plan artifact, the read-only revalidation rejects both prior candidates, and the direct public collector execution remains refused.
- The ledger scenario keeps a valid completed ledger, creates both missing historical references, and has otherwise eligible unrelated dense/lexical generations. It proves both modalities are incomplete and the legacy plan has no candidates.
- The maintenance scenario invokes `SemanticIndexMaintenanceRunner` using isolated persistent readers and a simulated detached process. It checks a successful complete-inventory result, then a persisted failed result with `GC_INVENTORY_INCOMPLETE`, original `MISSING_DENSE_GENERATION` evidence, zero candidate/outcome counts, and the unrelated lexical generation still readable. `ReadResult` reads the persisted status and result rather than merely inspecting an in-memory return value.
- The repaired stale-inventory regression removes a commit marker only from a synthetic temporary fixture, confirms revalidation blocks both modalities and leaves the unrelated lexical generation intact, then restores that fixture marker and confirms the complete-inventory dry-run control. It does not invoke the collector delete path.

## 4. Authoritative completeness contract and planning consistency

`SourceIndexGenerationInventoryReport.IsCompleteForGc` in [SourceIndexGenerationInventory.cs](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs) requires:

1. `DenseComplete` and `LexicalComplete`;
2. a present ownership snapshot with `IsComplete == true`; and
3. no generation classified `Unknown`.

The inventory service sets modality completeness false for enumeration failure, lifecycle failure, missing references, non-committed or invalid observations, and duplicate physical identity. Lifecycle/ownership failures set `lifecycleComplete` false and propagate `Unknown` classifications. Missing references of any collected kind are synthesized as `Unknown` and invalidate only their modality; a malformed or unsupported ownership record invalidates lifecycle completeness. This is a global candidate gate: one healthy modality cannot mask the other modality's incomplete evidence.

Both [GovernedGenerationGcPlanner](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs) and [SourceIndexGenerationGarbageCollector](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs) call this shared predicate. The collector returns no candidates and places its inventory rows in `Excluded` when incomplete. Its fresh reachability revalidation independently refuses incomplete evidence, including when a previously complete plan has become stale. The governed exact-target path refuses before artifact creation. [ProductionSourceIndexLifecycleConfiguration](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs) composes the legacy collector with the same read-only inventory factory used by governed planning, including validated ledger observations.

The [maintenance runner](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceRunner.cs) preserves diagnostic detail, summarizes zero candidates/outcomes, writes the result, then writes `Failed` status with `GC_INVENTORY_INCOMPLETE`, and returns 2. On a complete report it writes the compatible `Succeeded` status and retains `WouldDelete` counts. The public result schema remains unchanged.

### Required-case disposition matrix

“Dynamic” describes the evidence actually exercised, not a claim about a native physical effect.

| Case | Certification classification | Evidence and limits |
|---|---|---|
| Dense inventory incomplete | **DYNAMICALLY TESTED** | Missing completed and superseded dense attempt rows; production maintenance dry-run also tests missing dense completed reference. |
| Lexical inventory incomplete | **DYNAMICALLY TESTED** | Missing completed and superseded lexical attempts, plus repair-required lexical attempt. Opposite modality remains complete. |
| Both modalities incomplete | **DYNAMICALLY TESTED** | Valid historical-ledger fixture has missing dense and lexical generations and verifies no unrelated candidate survives. |
| Ownership snapshot incomplete | **DYNAMICALLY TESTED at ownership reader; STATICALLY VERIFIED through GC gate** | Existing read-only ownership reader test creates malformed/unsupported records and verifies `IsComplete == false`; inventory rejects incomplete ownership before returning a GC-complete report. No separate corrupt-ownership maintenance-runner fixture was run. |
| Missing terminal-attempt generation | **DYNAMICALLY TESTED** | Completed and superseded dense/lexical theory rows plus repair-required recoverable lexical input; diagnostics retain exact reference kind. |
| Missing historical ledger generation | **DYNAMICALLY TESTED** | Valid completed ledger attribution produces missing dense/lexical physical references without corrupting ledger attribution. |
| Unknown generation classification | **DYNAMICALLY TESTED** | Missing-reference, duplicate-identity, and malformed physical inventory tests create `Unknown`; the shared predicate statically blocks such reports in both planners. |
| Incomplete lifecycle enumeration | **DYNAMICALLY TESTED at inventory boundary; STATICALLY VERIFIED through GC gate** | Enumeration and unsupported-attempt fixtures emit lifecycle failure and `Unknown`; the global predicate prevents candidate planning. No separate runner fixture for malformed ownership was run. |
| Mixed complete/incomplete modalities | **DYNAMICALLY TESTED** | Every modality-specific theory case confirms the opposite modality remains complete yet both unrelated candidates are excluded. |
| Unrelated otherwise-eligible generation | **DYNAMICALLY TESTED** | Both unrelated candidates are present on the complete control and absent after the missing reference appears. |
| Complete inventory with valid advisory candidates | **DYNAMICALLY TESTED** | Collector returns both `WouldDelete` rows; runner persists the complete-inventory success control with one lexical `WouldDelete`. Neither path mutates the generation. |
| Persisted dry-run status/result consistency | **DYNAMICALLY TESTED** | Runner result query reads the stored failed status/result, failure code, diagnostics, and zero counts; source confirms status publication follows result publication. |
| Repeated planning | **DYNAMICALLY TESTED for governed planning; STATICALLY VERIFIED for legacy planning** | `RepeatedExactPlanningPersistsDistinctRunsWithTheSameEffectAndVerifiesBytes` is in the executed governed suite. The legacy collector has no writes in `PlanAsync`; completeness is re-read for each new plan. No dedicated repeated-incomplete maintenance test was added. |
| Legacy execution refusal | **DYNAMICALLY TESTED** | Regression asserts public `execute:true` refusal. Runner execute launch, persisted job, durable store create/transition, worker-before-claim, and tool-policy refusal tests also ran. No delete method was invoked. |

## 5. Cross-cutting safety regression assessment

The repair changes only the completeness contract, the production collector's inventory composition, status selection, adjacent tests, and user documentation. It does not change source-ID normalization, generation identity, manifest/attempt/ledger schemas, retention-release rules, the approval receipt, the rejection MAC/store protocol, or the generation lifetime lock implementation.

- **GC-CERT-01:** still safely blocked, not functional. A matching observation still cannot authorize reservation because freshness is not atomically fenced across target, writers, attempts, and ledger. The planner records refusal; the durable operation store refuses GC creation; worker refuses before claim. No approval was found to activate mutation.
- **GC-CERT-02:** still closed for authoritative inventory and governed planning. Missing references remain synthesized and preserved; this repair makes the legacy consumer honor the resulting incompleteness.
- **GC-CERT-03:** rejection evidence remains separate authenticated create-only negative evidence. It is not a receipt, reservation, attempt, or worker request. The PowerShell blank-response ambiguity remains accurately limited to “approval not granted.”
- **Retention and source identity:** complete-inventory candidate retention logic is not relaxed. The changed early return is more conservative and does not classify completion as a retention release. Terminal and historical ledger identity evidence remains represented. Existing absent release policy still blocks effects.
- **Recovery:** no mutation/replay handler is introduced. Uncertain durable evidence stays unverified/recovery-required; generic recovery cannot execute GC.
- **Legacy entry points:** the public collector defaults `_allowLegacyExecution` false and checks it before per-candidate processing; tool launcher throws `GC_EXACT_PLAN_REQUIRED`; persisted legacy execute fails `not_attempted`; operation creation and transitions refuse; worker rejects GC before claim. Low-level store delete methods remain for non-GC source-deletion lifecycle and are not made reachable from approval or dry-run.
- **Exact-plan and approval boundary:** `RecordApprovalAsync` continues to refuse on stale evidence or unavailable lifecycle fence. Rejection persistence remains independent and cannot become positive authority.

These are source-path conclusions supported by targeted isolated tests, not proof against reflection or arbitrary code directly invoking low-level storage methods. Complete inventory observation is not an atomic freshness fence and does not authorize an effect.

## 6. Independent offline validation

Environment: Windows, .NET SDK **10.0.405**, `net10.0`, xUnit v2 / VSTest. No restore was run, package acquisition was not attempted, and the test runner used a unique temporary `TT_LocalDataRoot`, removed afterward.

### Agent production build

```powershell
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -v minimal
```

**Exit 0. Build succeeded; 0 warnings, 0 errors.**

### Exact seven regression cases

```powershell
$env:TT_LocalDataRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('luna-gc-cert04-seven-' + [guid]::NewGuid().ToString('N'))
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-build --no-restore --filter 'FullyQualifiedName~MissingAttemptGenerationMakesOnlyItsModalityIncompleteAndBlocksAnUnrelatedPlan|FullyQualifiedName~DryRunPersistsIncompleteInventoryInsteadOfReportingAnUnrelatedCandidate|FullyQualifiedName~ValidCompletedLedgerWithMissingHistoricalGenerationsMakesInventoryIncomplete' -v minimal
```

**Exit 0; 7 passed, 0 failed, 0 skipped.** `--no-build` reuses the independently built test assembly.

### Broader safe regression selection

```powershell
$env:TT_LocalDataRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('luna-gc-cert04-' + [guid]::NewGuid().ToString('N'))
$selectors = @(
  'GovernedGenerationGcTests', 'GenerationRetentionDecisionAdapterTests',
  'SourceIndexGenerationInventoryTests', 'GenerationReferenceRetentionLifecycleTests',
  'DurableOperationStoreTests', 'ProductionGcV2AuthorityTests', 'ProductionGcV2C1ContractsTests',
  'SemanticIndexMaintenanceRunnerTests', 'MaintenanceToolArgumentBindingTests.LegacyDestructiveLaunch',
  'MaintenanceToolArgumentBindingTests.ReadStatusAndReadResult',
  'MaintenanceToolArgumentBindingTests.ToolWrapperJsonStringArguments',
  'MaintenanceToolArgumentBindingTests.MaintenanceExecutorRejectsMalformed',
  'ToolPolicyTests.GenerationGcExecutePolicy', 'SourceIndexGenerationGarbageCollectorTests.ReceiptlessCompletedAttempt',
  'SourceIndexGenerationGarbageCollectorTests.PhysicalStateChangedAfterPlanningBlocksBothModalitiesUntilInventoryIsComplete',
  'HostDestructiveApprovalInputSeamTests',
  'SourceIndexRecoveryIdentityResolutionTests.ValidCompletedResolution',
  'SourceIndexRecoveryIdentityResolutionTests.ValidCompletedLedger'
)
$filter = '(' + (($selectors | ForEach-Object { "FullyQualifiedName~$_" }) -join '|') +
  ')&FullyQualifiedName!~SourceDeletionPublishesTombstone&FullyQualifiedName!~MixedCompleteAuditContract'
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --filter $filter -v minimal
```

**Exit 0; 217 passed, 0 failed, 0 skipped.** Test invocation produced no warnings because the already-built test assembly was reused; the separately recorded Agent build produced 0 warnings. This is a filtered selection, not a full test suite.

The incomplete-ownership fixture was also run independently:

```powershell
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-build --no-restore --filter 'FullyQualifiedName~PersistentSourceIndexReadOnlyOwnershipSnapshotStoreTests.ReadOnlyAndWritableOwnershipCaptureShareSemanticPathAndMatchIncompleteEvidence' -v minimal
```

**Exit 0; 1 passed, 0 failed, 0 skipped.** Together with the broader selection, these runs covered 218 distinct tests. The ownership fixture uses malformed records under its own temporary root; no source generation is deleted.

The `GenerationLifetimeCoordinationTests` class was not selected because it includes a source-deletion test. `MixedCompleteAuditContract` was excluded because that fixture directly removes a generation directory. Collector tests that call `execute:true` and physical deletion were excluded; the modified completeness test's marker removal/restoration is limited to an isolated fixture and invokes no delete method. Native feasibility tests were not run. The complete logs are in the session `files` directory: `luna-gc-cert04-independent-build.txt`, `luna-gc-cert04-independent-tests.txt`, and `luna-gc-cert04-seven-regressions.txt`.

## 7. Fingerprints and bounded commit scope

Sol's ten-file source delta overlay independently verified against the repair closeout:

```text
A9DF026377D5E63E1CC557FDA4537EBA2B0A085751C6C1423634172E96B39F75  src\TechToolbox.Agent\README.md
004747CAF5234E3D7F0B55ED406830C0DDDA8C69C5F40680692C3E9F5DE0F08D  src\TechToolbox.Agent\Retrieval\GovernedGenerationGcPlanner.cs
05C51B42DDE1DAAD418F0FA8F31C51A743B15C9E30F383D6D1820B86107EB78E  src\TechToolbox.Agent\Retrieval\ProductionSourceIndexLifecycle.cs
AA6039DD8FFA7956B8230C90F3ADD6713B10EA1623E952398BC11E3DEB681F6C  src\TechToolbox.Agent\Retrieval\SemanticIndexMaintenanceRunner.cs
DAB03391AFCAE3EAC3F57FA7AC25772984248059BDEED2C9C7DB48CB9085B4A4  src\TechToolbox.Agent\Retrieval\SourceIndexGenerationGarbageCollector.cs
6C1DB93BAD05D32D38BB09E3BB4DBC685A5CC7F856A8534106DA3635A984974A  src\TechToolbox.Agent\Retrieval\SourceIndexGenerationInventory.cs
01F3F7931F3582760E0CFE5398D01F9237D6F7EDFC83B2D52C44D064B3A2B619  src\TechToolbox.Agent\Tests\SemanticIndexMaintenanceRunnerTests.cs
ADEF3082975770EFDE2F30FC28B4C164F238496304587A558B558C197B7FBF31  src\TechToolbox.Agent\Tests\SourceIndexGenerationGarbageCollectorTests.cs
C5238058C608DD07FB9AE9F38C8D138B2532F9CB243135BA9F1E44E0588ECF97  src\TechToolbox.Agent\Tests\SourceIndexGenerationInventoryTests.cs
A9CF560FAA4AB6A4D1900C40C63866D49DBFCDD25284F29E703915A9D8339E7B  src\TechToolbox.Agent\Tests\SourceIndexRecoveryIdentityResolutionTests.cs
```

The source overlay is an integrity statement, not a staging instruction. If the owner elects to commit the non-destructive production-integration milestone, the eligible scope is the reviewed GC foundation plus this ten-file delta, its directly related focused tests/documentation, and additive GC closeout/certification reports. Exclude all five protected native-test files, other D05 preparation/authorization changes, unrelated owner edits, and any native/effect/P2 work. In particular, do not stage the entire parent or Agent worktree. No commit was created by this certification.

## 8. Remaining limits and milestone recommendation

Safe to close and, subject to owner review, commit as **non-destructive GC production integration with limitations**:

- complete-inventory advisory planning and dry-run reporting;
- durable plan/rejection inspection under the previously reviewed boundaries;
- fail-closed handling of incomplete physical, ownership, lifecycle, and reference evidence;
- legacy GC execute, reservation creation, store transitions, and worker claim remain disabled.

Not certified or authorized by this report:

- positive reservation or an atomic lifecycle freshness fence;
- production quarantine or deletion, native identity continuity, or native feasibility;
- `Applied` / `NotApplied` physical-outcome authority or mutation recovery;
- terminal/historical reference retirement policy or purge;
- SQLite migration, P2 / Stage 2, or production destructive rollout.

The current source manifest and exact overlay permit reproducible review, but the broad existing dirty worktrees include unrelated owner changes. Only a narrowly selected GC implementation/report set can be committed; all other work must remain untouched. Independent certification does not itself stage or commit that set and grants no consequential authorization.
