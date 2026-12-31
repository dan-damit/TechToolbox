# Semantic-index GC: GC-CERT-04 repair closeout

**Date:** 2026-12-31  
**Disposition:** Implementation validated; ready for Luna High's independent delta certification. This is not independent certification or an authorization to enable effects.

## Finding and repair

[Luna's full recertification, section 4, GC-CERT-04](./IA-0002-D05-P2-production-integration-full-recertification-20261231.md#gc-cert-04--legacy-maintenance-dry-run-ignores-repaired-inventory-completeness) confirmed an advisory correctness defect, not an execution bypass. Legacy planning and revalidation rejected enumeration exceptions by diagnostic prefix but did not check reconciled completeness. A missing referenced generation produced an `Unknown` row and an incomplete modality, while an unrelated committed row could remain `Unreferenced` and be reported as `WouldDelete`.

The invariant is global: GC cannot select a candidate unless the dense and lexical inventories, ownership evidence, and reference reconciliation are all complete. An observational `Unreferenced` row is not eligibility on its own. A healthy opposite modality does not override incomplete evidence.

- The [inventory report](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationInventory.cs) now owns the shared GC completeness predicate: both modality flags, complete ownership, and no unknown reachability classification. Missing terminal, ledger, and other references are already reflected in those flags and classifications; no consumer needs to parse diagnostic strings to detect them. [Governed planning](../../src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs) uses the predicate without changing its prior checks.
- [Production composition](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs) routes both planners through the same read-only inventory factory. The [legacy collector](../../src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs) places every observed row in `Excluded` and emits no candidate on incomplete evidence; its read-only revalidation also refuses an incomplete fresh inventory. The underlying per-reference retention decisions and exact governed-plan checks are unchanged.
- The [maintenance runner](../../src/TechToolbox.Agent/Retrieval/SemanticIndexMaintenanceRunner.cs) persists a readable failed dry-run with `GC_INVENTORY_INCOMPLETE`, original inventory diagnostics, and zero candidate/outcome counts. Exit code is 2. A complete inventory with legitimate candidates still yields advisory `WouldDelete` rows and exit 0. No result schema change or historical result rewrite was made. The [Agent README](../../src/TechToolbox.Agent/README.md) documents the distinction.

## Regression evidence

| Test | Contract exercised |
|---|---|
| [MissingAttemptGenerationMakesOnlyItsModalityIncompleteAndBlocksAnUnrelatedPlan](../../src/TechToolbox.Agent/Tests/SourceIndexGenerationInventoryTests.cs) | Both complete modalities initially have legitimate candidates. Completed and superseded missing references in dense and lexical, plus a repair-required lexical reference, all block both unrelated candidates. The opposite modality stays complete. Governed exact planning emits no artifact, legacy planning emits no `WouldDelete`, and read-only revalidation of the prior candidates refuses both. The public collector's execute request is rejected before effects. |
| [DryRunPersistsIncompleteInventoryInsteadOfReportingAnUnrelatedCandidate](../../src/TechToolbox.Agent/Tests/SemanticIndexMaintenanceRunnerTests.cs) | The actual runner with a simulated launcher and isolated persistent readers writes a successful, readable result for a legitimate lexical candidate. After adding a missing completed dense reference it writes a readable failure, preserves the missing-reference diagnostic, and reports zero candidates and no `WouldDelete` in either modality. The lexical generation still verifies. |
| [ValidCompletedLedgerWithMissingHistoricalGenerationsMakesInventoryIncomplete](../../src/TechToolbox.Agent/Tests/SourceIndexRecoveryIdentityResolutionTests.cs) | Canonical generations exist and the ledger is valid. Missing historical ledger generations alone block otherwise eligible dense and lexical candidates for an unrelated source without reclassifying the ledger as corrupt. |
| [PhysicalStateChangedAfterPlanningBlocksBothModalitiesUntilInventoryIsComplete](../../src/TechToolbox.Agent/Tests/SourceIndexGenerationGarbageCollectorTests.cs) | Replaces the prior partial-delete expectation: changing only a synthetic dense commit marker after complete planning blocks read-only revalidation of both candidates. The lexical generation remains intact; restoring the fixture marker restores legitimate dry-run eligibility. No legacy delete branch is invoked. |

The selection also covers the existing runner/dispatch execute refusals, durable store and worker boundaries, governed freshness/admission refusal, authenticated rejection, lifetime coordination, and receiptless terminal-attempt retention.

## Validation and replay

SDK **10.0.405**, `net10.0`, xUnit v2/VSTest. Commands ran from the parent repository against cached dependencies, with an isolated process-local `TT_LocalDataRoot` removed afterward. No restore or intentional network access was performed.

Before production changes, the first three regression groups above ran against the baseline. The test process exited **1: 7 failed, 0 passed, 0 skipped**. The baseline runner reported exit 0 rather than the expected 2; the other six cases returned unrelated candidates. Exact selector:

```powershell
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --filter 'FullyQualifiedName~MissingAttemptGenerationMakesOnlyItsModalityIncompleteAndBlocksAnUnrelatedPlan|FullyQualifiedName~DryRunPersistsIncompleteInventoryInsteadOfReportingAnUnrelatedCandidate|FullyQualifiedName~ValidCompletedLedgerWithMissingHistoricalGenerationsMakesInventoryIncomplete' -v minimal
```

Final validation:

```powershell
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -v minimal
$env:TT_LocalDataRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sol-gc-cert04-' + [guid]::NewGuid().ToString('N'))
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
  'SourceIndexGenerationGarbageCollectorTests.PhysicalStateChangedAfterPlanningBlocksBothModalitiesUntilInventoryIsComplete',
  'HostDestructiveApprovalInputSeamTests',
  'SourceIndexRecoveryIdentityResolutionTests.ValidCompletedResolution',
  'SourceIndexRecoveryIdentityResolutionTests.ValidCompletedLedger'
)
$filter = '(' + (($selectors | ForEach-Object { "FullyQualifiedName~$_" }) -join '|') +
  ')&FullyQualifiedName!~SourceDeletionPublishesTombstone&FullyQualifiedName!~MixedCompleteAuditContract'
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --filter $filter -v minimal
```

- Agent build: **exit 0; 0 warnings, 0 errors**.
- Targeted test run: **exit 0; 229 passed, 0 failed, 0 skipped**. The test compile emitted 220 existing warning lines, none in the four edited test files. This is not a full-suite result. The unsafe selections from the prior filter remain excluded, and no destructive collector or native feasibility tests were selected.
- Full outputs: `sol-gc-cert04-before.txt`, `sol-gc-cert04-build.txt`, and `sol-gc-cert04-tests.txt` in the session's `files` directory.

## Source fingerprint manifest and preservation

This ten-entry SHA-256 manifest is a delta overlay, relative to the parent root. For a full verification set, replace these ten entries in the [47-entry prior source manifest](./IA-0002-D05-P2-production-integration-repair-source-sha256.txt) with the hashes below. The prior manifest matched **47/47** on entry; the other **37/37** entries still match. No prior manifest/report was overwritten.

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

- Parent HEAD `f5ac69ac8977c7c135f2635bccab598a33b7468a`; Agent HEAD and the parent gitlink both `b2630a09d56cd38c932ddd7c927c127a330c0280`. Both indexes remained unstaged. Both `git diff --check` commands exited 0; Agent Git emitted seven existing CRLF notices.
- All five protected native-gate hashes and their three modified/two untracked statuses matched the prior baseline. Other owner changes were left untouched. No staging, commit, reset, clean, stash or push.
- Luna's full recertification SHA-256 stayed `B9990EAEEA9E736B7BBC8489BF7996B1ED78D4A49FD00BFBB76B29FD7AD7EFDA`. The prior manifest stayed `ABD736E205D3ED7C68037A38A7A44DB0D9C6AD0EB4E2A21E9FEEB06BCF32FAEA`; the prior repair closeout stayed `CCECC656A2067499A657B103E090B4A9253B2FE030D25DE35F0FD394B5F216FA`. The governing architecture is among the unchanged manifest entries. The prompt's SHA-256 stayed `FF4C6BA7914A85CC0BA9E54F176EA70DF6611FE3B3C0D5FA32D47B200077BFB7`.

## Independent Luna delta-certification handoff

1. Recompute the overlaid fingerprints and compare the five protected files and historical evidence to the prior recertification.
2. Verify that both production planners consume the read-only inventory and shared completeness predicate. Trace a missing terminal or historical ledger reference through the modality flags, collector exclusion, stale-candidate revalidation, and persisted maintenance failure. Verify the complete-inventory success control.
3. Replay the filtered offline test run against isolated fixtures. Confirm the trusted dispatch, public collector, runner, store and worker still refuse legacy GC execution or new reservations. No effect claim follows from advisory output, including a historical dry-run artifact.
4. Keep the prior limitations explicit: a complete observation is not an atomic lifecycle fence; positive GC reservation and effects remain disabled. This delta does not change exact planning, retention-release semantics, durable approval binding, rejection evidence, restart inspection, or generation lifetime coordination. The PowerShell non-grant ambiguity remains. Live production roots, physical-outcome reconciliation, native feasibility/quarantine, deletion, purge and P2/Stage 2 were not exercised and remain unauthorized.
