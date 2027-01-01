# IA-0002 D05: post-repair independent recertification

**Reviewer role:** Luna High, independent adversarial certifier
**Disposition:** **PASS_WITH_LIMITATIONS** for containment by refusal; production metadata coordination remains unavailable.
**Effect status:** Positive GC reservations, native effects, irreversible purge, P2, and Stage 2 remain disabled and unauthorized.

## 1. Executive determination

The repair safely contains the previously confirmed mixed-version freshness defect **by withholding all production metadata freshness authority**. Production composition uses current-user authority, not the internal test authority. With no coordination markers, production reports `Unconfigured` and supplies no stamp. With any binding, head, or head-stage marker, production reports `WriterExclusionUnavailable`; it supplies neither a stamp nor a captured ownership/ledger snapshot. Production does not authenticate a seemingly valid marker and treat it as permission to coordinate.

The managed negative control reproduced old-format manifest, attempt, and ledger mutations without advancing the fixture head. The cooperative fixture could still report its old stamp as `Current` after those mutations. The production observer and capture instead refused before, during, and after that interleaving. All six tested production mutation entry points refused configured access. This supports containment, not a claim that the marker protocol can constrain an old process.

**Choice among the task’s architectural alternatives: A, conditionally.** This is a safe, explicitly bounded containment with a *possible future* enrollment path only if deployment first supplies enforceable single-writer exclusion, drains in-flight and older writers, and qualifies root identity and rollback boundaries. No such production enrollment path exists today. If those external controls cannot be made enforceable, production coordination must remain permanently fail-closed or be replaced by a new architecture.

## 2. Exact reviewed state and preservation

| Repository state | Observed |
|---|---|
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent Agent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` (matches Agent HEAD) |
| Parent / Agent staged indexes | Both empty before and after validation |
| Runtime | Windows; .NET SDK `10.0.405`; `net10.0`; xUnit v2/VSTest |

The reviewed Agent worktree is broader than its HEAD and contains pre-existing owner changes, including changes to GC barriers. Certification therefore applies to the fingerprinted **working-tree** inputs, not to Agent HEAD alone. I inspected the relevant GC deltas and tested their fail-closed behavior. I made no production or test edits; only this additive report was created. No staging, commit, reset, clean, stash, push, restore, package acquisition, or intentional network access occurred.

The 47-entry certified source overlay matched **46/47** entries. Its sole mismatch remains the already-declared `ProductionSourceIndexLifecycle.cs` composition delta; that working-tree file matches the repair closeout’s recorded hash. All five protected native-test files match their recorded hashes. No native feasibility or destructive test was run.

### Governing evidence hashes

```text
2DE0205E34932F19CFFE494A922A9CEE741C359E4E4D938EC5C03C8249C14A7F  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-independent-certification-20261231.md
6DE4E9DA78EF283B2C7B58256D29E2340C61D576D7C80360FBD88E431BF42273  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-certification-repair-closeout-20261231.md
2FBAC6AE1F85B934B8B5F149F80205CA95A7523B574988EC09FCE7E1FEEAD0C7  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md
D34002A0B541AB5DF85CAB48578AB5115ED4D75DE7CEA972AE470D3EF9EB3712  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-engineering-closeout-20261231.md
0164CE1E9C8B2A9E3B3A3C49CF79A8CBA9C7E2189EB728B83D7485C034AD4FA8  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

### Reviewed source fingerprints

```text
71D86BBEFFCC5E09F4284C59F4045403802669FB72D55B362EDDED6F36E8C6C0  src\TechToolbox.Agent\Retrieval\CanonicalPublicationTrustAuthority.cs
F425DEEBD098074C5012CF0D3C517A5DC4C2C9A029FA085E7D8E210E169DB2F1  src\TechToolbox.Agent\Retrieval\PersistentSourceIndexManifestStore.cs
0C0734A344C649D1D0F7F77636F1BB0F6FE6D5426E4BB880994D7781343DF65E  src\TechToolbox.Agent\Retrieval\ProductionSourceIndexLifecycle.cs
70F35F51E5419E54825F4B47556A782025502F82CFCB5F4F35A06BBCBFA7F7DD  src\TechToolbox.Agent\Retrieval\SemanticIdentityResolutionLedgerStore.cs
DFCE59968C9F26E65168B90777867071F79CA532C84B91CAAF91D5B583827106  src\TechToolbox.Agent\Retrieval\SourceIndexMetadataPublication.cs
D34C938822287185429741AB6B4849A690E8D489CEF51B98705094BEE45192A0  src\TechToolbox.Agent\Tests\SourceIndexMetadataPublicationTests.cs
E19E0259BA5AC95E197FD034BB285F1107B05B9F6951BF1213DD5549F948B228  src\TechToolbox.Agent\Operations\FileDurableOperationStore.cs
73B113C497B64DCBC29197BE302577CE85B1D30213B149B32EA77C578A40A96A  src\TechToolbox.Agent\Operations\DurableOperationWorker.cs
6DAF2E3CFE64C0685986F882AFCB335062721E93607724C9A7D92988C67BB55F  src\TechToolbox.Agent\Retrieval\GenerationGcPlanStore.cs
004747CAF5234E3D7F0B55ED406830C0DDDA8C69C5F40680692C3E9F5DE0F08D  src\TechToolbox.Agent\Retrieval\GovernedGenerationGcPlanner.cs
6893ED30362F01374E3C6C601D8858D30283069F6F340EC27744EA220612894F  src\TechToolbox.Agent\Tests\GovernedGenerationGcTests.cs
```

Protected native-gate hashes, all matching:

```text
FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808  src\TechToolbox.Agent\Tests\D05IncrementANativeTests.cs
78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2  src\TechToolbox.Agent\Tests\D05NativeExecutionGate.cs
B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338  src\TechToolbox.Agent\Tests\D05NativeExecutionGateTests.cs
A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C  src\TechToolbox.Agent\Tests\D05NativeProbe.cs
51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133  src\TechToolbox.Agent\Tests\D05WindowsNativeFeasibilityTests.cs
```

## 3. Separate dispositions

| Dimension | Disposition | Basis |
|---|---|---|
| Mixed-version safety | **PASS_WITH_LIMITATIONS** | No production freshness stamp or snapshot is issued on a configured root; all production writer entry points refuse. Older writers remain capable of altering ordinary files. |
| Current metadata coordination functionality | **UNAVAILABLE IN PRODUCTION** | Only the internal test authority can acquire a coordinated lease or encode genesis. Production roots are unconfigured or explicitly refused. |
| Future enrollment feasibility | **CONDITIONAL / NOT IMPLEMENTED** | Feasible only after a new, externally enforceable sole-writer deployment boundary, writer drain, stable storage identity, and rollback/restore controls are established. Marker creation is not enrollment. |
| Production compatibility | **PASS_WITH_LIMITATIONS** | Legacy indexing/recovery paths remain available on unconfigured roots and selected compatibility tests pass. Configured roots intentionally lose metadata access and writes rather than falling back. |
| GC authority/effects | **DISABLED** | Planner, durable operation admission/transitions, and worker refuse. No GC operation, native effect, quarantine, deletion, or purge was attempted. |

## 4. Concrete production wiring and mixed-version analysis

`SourceIndexMetadataPublication.IsConfigured` treats the binding, head, or head-stage path as configured. `SelectCoordinatedAccess` first checks this condition and then requires test authority; `AcquireAsync` repeats the test-authority gate. `ObserveAsync` maps the production gate to `WriterExclusionUnavailable`, while `CaptureAsync` returns that status without a stamp, ownership, or ledger. With no markers, observe/capture return `Unconfigured`, not a synthetic clean version. Production composition constructs `ForCurrentUser`, while the genesis encoder is also test-authority-gated ([boundary](../../src/TechToolbox.Agent/Retrieval/SourceIndexMetadataPublication.cs#L65), [production composition](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs#L60)).

The manifest/attempt store selects the same gate before source-fence selection for manifest publication, attempt save, and both normal and recovery CAS paths. Its legacy lock path rechecks markers before returning the lock to a writer. The ledger store applies the gate to intent and CAS transitions and rechecks configuration under its legacy ledger lock. Correlated canonical publication and prepared-head resolution also refuse configured roots ([manifest and attempt writers](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexManifestStore.cs#L70), [manifest lock admission](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexManifestStore.cs#L583), [ledger writers](../../src/TechToolbox.Agent/Retrieval/SemanticIdentityResolutionLedgerStore.cs#L24)).

These checks are an **admission refusal**, not an OS write barrier. Marker files do not stop old binaries, and a writer already past a legacy-mode recheck is not atomically fenced by marker creation. This does not permit a production freshness claim: production has no coordinated authority before markers, and refuses freshness after markers. It does mean enrollment must quiesce and drain writers before installing any marker; a marker alone cannot establish the condition.

### Adversarial negative-case matrix

| Scenario | Evidence / result | Disposition |
|---|---|---|
| Legacy manifest replacement, attempt transition, and ledger replacement | Managed child installs valid old-format successors without advancing the coordinated head. Fixture negative control still reports `Current` and captures changed records. | Confirms the original bypass is reproducible; fixture protocol alone is not mixed-version-safe. |
| Same mutations under production authority, including ledger write while M is held | Production observer/capture return `WriterExclusionUnavailable`, with no stamp/snapshot; tested production manifest, attempt, recovery-attempt, and ledger mutation entry points throw the same refusal. | No production authoritative freshness claim. |
| Binding-only, head-only, or head-stage-only markers; malformed marker contents | Each individual marker causes refusal before creating/touching protocol locks or metadata. | Fail-closed. Removing every marker still yields `Unconfigured`, not a stamp. |
| Authenticated or apparently clean marker with production authority | Production admission refuses before accepting marker contents as authority. | Fail-closed; authentication does not enroll production. |
| Dirty publication, process termination, unexplained record stage, corrupt inventory, missing mutex, changed last record | Existing fixture tests retain `RecoveryRequired`/`Conflict` and do not auto-repair to clean. | Fail-closed for tested fixture protocol; no power-loss claim. |
| Current-version coordinated writer contention | Separate-process ledger writer waits for M; capture sees a coherent fixture version and the older stamp becomes stale afterward. | Cooperative fixture behavior passes; not production functionality. |
| Cancellation while capture is contended | Cancellation releases the mutex; a later fixture write succeeds. | No stranded lock in tested path. |
| Root substitution / storage identity | Binding checks derived path strings and relevant paths reject reparse ancestors. There is no stable native storage-object identity or external rollback anchor. | No root-identity or rollback-resistance certification; irrelevant to production stamp issuance while authority is disabled. |
| Configuration change while a legacy writer is active | Store paths recheck markers under legacy locks, but marker creation is not synchronized with every writer and is not a drain protocol. | No accepted freshness claim; mandatory enrollment precondition, not a viable mixed-version control. |
| Unrecognized/custom manifest root | No metadata boundary is composed; capture is `Unconfigured` and cannot issue a stamp. | Ordinary custom-root behavior is not metadata freshness authority. |
| GC reservation and dispatch | Planner reports unavailable fence; `FileDurableOperationStore` refuses GC pending creation and transitions; worker exits `GC_NOT_AUTHORIZED` before claiming. Selected tests assert these refusals, including approval and post-observation cases. | Disabled; no positive reservation or effect. |

## 5. Legacy behavior and compatibility

When no coordination markers exist, the production manifest/attempt and ledger stores retain their legacy semantics. The mixed-version regression creates legacy-format writes using unconfigured stores, and existing manifest/attempt CAS, historical ledger, and recovery suites remain in the independent selection. Read-only/advisory access is not upgraded to freshness authority. When any marker exists, production deliberately rejects metadata writes and lock-taking manifest operations instead of silently using legacy locking.

This is a compatibility boundary: **unconfigured roots continue ordinary indexing/recovery; configured roots are intentionally unavailable in production.** It does not mean ordinary writes are safe to continue during an attempted enrollment. The enrollment procedure must stop writers before configuration and verify a sole-writer boundary.

## 6. GC and consequential-operation barriers

The checked-in-in-worktree GC changes strengthen refusal: `CreatePendingAsync` returns `GC_RESERVATION_FENCE_UNAVAILABLE` for `GenerationGcQuarantine`; transitions return `GC_NOT_AUTHORIZED`; and the worker checks the operation kind and returns `GC_NOT_AUTHORIZED` before claim/dispatch. The governed plan store reports execution disabled or reservation-fence unavailable. `GovernedGenerationGcTests` exercise exact planning, historical approvals, concurrent reservation attempts, missing native observation, and state changes after approval; these cases do not authorize a native effect.

No GC reservation, production operation record, quarantine, physical deletion, purge, native feasibility call, P2 activation, or Stage 2 execution occurred. The metadata protocol covers only manifest/attempt/ledger metadata and is not a GC lifecycle stamp.

## 7. Independent validation

Tests ran offline with cached dependencies, `--no-restore`, a fresh `TT_LocalDataRoot`, and no native or destructive selectors:

```powershell
$env:TT_LocalDataRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-luna-postrepair-' + [guid]::NewGuid().ToString('N'))
$filter = 'FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~PersistentAttemptCompareExchangeTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.DryRunPersistsIncompleteInventory|FullyQualifiedName~SourceIndexGenerationInventoryTests.MissingAttemptGeneration|FullyQualifiedName~GenerationIncarnationTests.DifferentIncarnationAlreadyPresent|FullyQualifiedName~GenerationLifetimeCoordinationTests.RetrievalRevalidatesPublication'
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --filter $filter
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0
```

- Test command exit **0**: **94 passed, 0 failed, 0 skipped**. No warning lines were emitted in this incremental test run. The subprocess legacy writer was exercised by the mixed-version test; the helper-only test was excluded from outer discovery.
- Production Agent build exit **0**: **0 warnings, 0 errors**.
- The isolated temporary data root and command logs were removed. Parent and Agent indexes remained empty. The source/test files were not changed by this review.

Passing tests are corroborating evidence, not proof of OS-level writer exclusion, power-loss durability, or rollback resistance.

## 8. Consolidated defect ledger

| ID | Finding | Status | Required action |
|---|---|---|---|
| F1 | Older manifest/attempt and ledger writers can mutate metadata without advancing a cooperative head; the fixture negative control confirms unchanged-stamp behavior. | **Contained for production claims by explicit refusal.** | Keep production coordination disabled. Before any enrollment, enforce version/identity exclusion outside the marker protocol, drain all writers, and add an enrollment/recovery design that verifies this boundary. |
| L1 | Production coordinated metadata freshness is not operational. | **Intentional limitation, not a successful feature.** | Do not consume internal fixture stamps or expose them as GC authority. |
| L2 | The protocol lacks stable storage-object identity, external anti-rollback, full historical record authentication, and power-loss/storage qualification. | **Deferred architecture.** | Address before any future freshness guarantee. |
| L3 | Marker creation/removal does not fence already-running processes or establish enrollment. | **Known deployment limitation.** | Require quiescence and verified sole-writer controls before a future enrollment attempt. |
| L4 | Captured scope excludes physical generation writers, handoff evidence, release/policy, retention, and other lifecycle state. | **Out of scope.** | No GC lifecycle freshness or destructive authorization may be inferred. |

No new defect was found that lets a production caller obtain a misleading metadata stamp through the reviewed composition. The fixture protocol remains vulnerable to uncooperative writers by design and is not certified for deployment.

## 9. Final certification and next action

**Final disposition: PASS_WITH_LIMITATIONS — mixed-version freshness safely contained by production refusal; metadata coordination functionality not certified or enabled.**

Preserve the current refusal and GC barriers. The next engineering action, if production coordination is still desired, is a separately authorized architecture/design increment for enforceable single-writer admission and safe enrollment (including writer drain, root identity, and rollback/restore controls). Do not enable by creating markers, changing a runtime setting, or reusing the test authority. Positive reservations, native effects, and P2/Stage 2 remain disabled.
