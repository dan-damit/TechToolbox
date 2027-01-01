# IA-0002 D05: portable storage ownership independent certification

**Reviewer:** Luna High, independent adversarial engineering certifier
**Disposition:** **REPAIR_REQUIRED** for the synthetic ownership foundation. Production route activation, enrollment, GC reservation and effects remain disabled; the reviewed production boundary stays fail-closed.
**Scope:** Read-only source review, safe offline build/tests and this additive report only. No production or test source was changed.

## 1. Executive determination

The implementation does **not** provide a production portable storage route. The production change is an internal, read-only planner factory; there is no production caller, enrollment command, reader/writer adapter, or activation path. Existing production indexing/retrieval continue through their prior legacy roots. If `SemanticIndexOwnership` already exists, the production inspector returns `Unsupported` rather than selecting legacy or interpreting the portable route. No positive GC reservation or physical-effect path was enabled.

The Windows-only synthetic fixture has meaningful useful properties: exact selected-route history, fail-closed handling of malformed/dirty evidence, shared/exclusive file locks, conditional transitions, and a two-process same-predecessor race. These support **fixture-only** results, not root-object identity, legacy-writer exclusion, production enrollment or native durability.

Two confirmed contract defects prevent certifying the fixture as a faithful portable ownership foundation:

1. Its lifecycle chain prohibits a generation incarnation from being shared across modalities. The existing production coordinator deliberately assigns the same incarnation to a dense/lexical pair, so the fixture refuses a valid production-shaped population.
2. It writes the route transition/allocation evidence *after* building the candidate domain. A process loss during candidate creation leaves an unrecorded domain allocation. The route inspector does not inventory domain candidates, and later ID-reuse protection depends on that candidate directory still existing.

Both findings are confined to the unused synthetic adapter and currently cause refusal or an unclassified inert candidate, not a production index mutation or GC authorization. Fix and re-review them before using the synthetic protocol as evidence for further architecture or considering any separately authorized activation.

## 2. Exact reviewed state and preservation

| Identity | Independently observed |
|---|---|
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent Agent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` (matches Agent HEAD) |
| Staged index, parent / Agent | Empty / empty |
| Runtime | Windows, `dotnet --version` = `10.0.405`; SDK pin `10.0.112`, `rollForward=latestFeature`; target `net10.0` |
| Test platform | VSTest, xUnit v2 (`Microsoft.NET.Test.Sdk` 17.11.1, xUnit 2.9.2, VS adapter 2.8.2); no MTP runner signal |

The worktrees were already dirty before this review. Parent changes include `.gitignore`, `TechToolbox.psd1` and untracked architecture handoffs. Agent contains numerous existing tracked and untracked GC/D05 changes, including the reviewed portable sources. The reviewed implementation files match the hashes in Sol's engineering closeout. Certification applies to these exact working-tree bytes, not to Agent HEAD alone.

The five protected native-gate files' current working-tree hashes match the five hashes in the earlier lifecycle-freshness independent certification. They are **not** all present as unchanged files in Agent HEAD: three are modified there and two are untracked. This review did not change or execute those files. No native feasibility or destructive tests were selected. Both Git indexes were empty at the end of validation; there was no staging, commit, reset, clean, stash, or remote operation.

### Reviewed implementation fingerprints

These six bytes match Sol's closeout manifest (6/6):

```text
E5C7B6425AD10C7A3A494416FD03791C6602AF2A60AE9CE810F9CD6E27F2E2C6  src/TechToolbox.Agent/Retrieval/PortableStorageEvidence.cs
7CEF9BC2E47BD3EE2A8A27B900BEE4389831C94EA60A04311001894BB8203F25  src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs
847AE9BA582A05515D0B1E677F3E82A6CB08826602A95E73FC409E65AB20F897  src/TechToolbox.Agent/Retrieval/PortableStoragePlanning.cs
703F08AC4A4C6B06DE4962051E7DEC21840DDC4ACBF3618426190987481BF776  src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs
BE2671ECDA0D287C6890E2A9AABB8ADC4D382DB6EB8FA388D2118BE9A87DF2CC  src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs
09F2E69B9011E1AB5AC912A804A4F99A2F5B57A44D646FD84DAE84C0F711BA2E  src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs
```

Relevant pre-existing production semantics and GC barriers:

```text
AAAD9ADCF42FD06C5338D9BEC175ABB2231807E3B9DCF5A3AE1566D24B9825D0  src/TechToolbox.Agent/Retrieval/CompositeSourceIndexCoordinator.cs
D297DD572CCBA8AF8E40DB922F69E4EA3326EF12A519917FDBA17CC3E288D231  src/TechToolbox.Agent/Tests/GenerationIncarnationTests.cs
E19E0259BA5AC95E197FD034BB285F1107B05B9F6951BF1213DD5549F948B228  src/TechToolbox.Agent/Operations/FileDurableOperationStore.cs
73B113C497B64DCBC29197BE302577CE85B1D30213B149B32EA77C578A40A96A  src/TechToolbox.Agent/Operations/DurableOperationWorker.cs
004747CAF5234E3D7F0B55ED406830C0DDDA8C69C5F40680692C3E9F5DE0F08D  src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs
DAB03391AFCAE3EAC3F57FA7AC25772984248059BDEED2C9C7DB48CB9085B4A4  src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs
```

### Governing evidence integrity

The main portable architecture, implementation closeout, lifecycle freshness architecture and post-repair certification below are untracked in the parent worktree. Their current hashes pin the exact reviewed text, but untracked files have no committed-parent provenance. The GC milestone closeout is tracked.

```text
E86AF1A9DCA653667F200A3B8A6A89226A5F20EC9ACD8A416EDBA1395B292CF7  AI/Architecture/IA-0002-D05-P2-portable-storage-ownership-and-lifecycle-authority-20261231.md [untracked]
F17B08D92BCE7E356284EBEDC0412A9E8CDEE55405D7C5C78E7FEB6487562A21  AI/Architecture/IA-0002-D05-P2-portable-storage-ownership-engineering-closeout-20261231.md [untracked]
2FBAC6AE1F85B934B8B5F149F80205CA95A7523B574988EC09FCE7E1FEEAD0C7  AI/Architecture/IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md [untracked]
154128F7A85905F34C46E817A81704B3995EB1D73D25DE1F52152067E09BF2E4  AI/Architecture/IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md [tracked]
537E014F07E45E21A3ADA94ADC2767FE86BDFB06E91C261A54F5B6D22EF5AE02  AI/Architecture/IA-0002-D05-P2-cross-process-lifecycle-freshness-post-repair-independent-recertification-20261231.md [untracked]
12BD7A55F1E5D76B19AC01504EE5E7D673EF213F4A3E51D669D2401A2F0CCAC4  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

The protected files match the prior certification's recorded hashes:

```text
FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808  src/TechToolbox.Agent/Tests/D05IncrementANativeTests.cs
78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2  src/TechToolbox.Agent/Tests/D05NativeExecutionGate.cs
B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338  src/TechToolbox.Agent/Tests/D05NativeExecutionGateTests.cs
A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C  src/TechToolbox.Agent/Tests/D05NativeProbe.cs
51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133  src/TechToolbox.Agent/Tests/D05WindowsNativeFeasibilityTests.cs
```

## 3. Architecture conformance matrix

| Contract | Classification | Independent finding |
|---|---|---|
| Versioned scope/domain/route/stamp value contracts | **PARTIALLY IMPLEMENTED** | Versioned internal records exist for the fixture. Production does not issue a scope, domain descriptor, active route or lifecycle stamp. |
| Canonical root identity and domain binding | **PARTIALLY IMPLEMENTED** | Lexical local-path validation, scope path binding and marker bytes are checked in the fixture. No OS principal binding, stable volume/file identity, hard-link proof, or handle-pinned root descriptor exists. |
| Durable route integrity and stale/conflict rejection | **PARTIALLY IMPLEMENTED** | Canonical JSON plus purpose-separated SHA-256 and linked transition history detect ordinary corruption/forks in the fixture. SHA-256 is unkeyed integrity, not authentication; no anti-rollback anchor exists. The production inspector refuses rather than parses a route. |
| Cross-process route and fixture writer coordination | **IMPLEMENTED FOR FIXTURE PARTICIPANTS ONLY** | On Windows, a stable route file uses shared/exclusive `FileShare` gates; active-domain reads/writes take the domain mutex after the route gate. Two-process tests exercise one-winner route and publication races. No production writer uses these gates. |
| Complete semantic identity preservation | **PARTIALLY IMPLEMENTED** | Fixture facts carry modality, source, generation, incarnation and payload digest, but the global incarnation uniqueness rule rejects valid dense/lexical pairs (F1). Manifest/attempt/ledger/handoff/reference projections are absent. |
| Crash/restart recovery | **PARTIALLY IMPLEMENTED** | Explicit incomplete and conflicting fixture states refuse without repair. Tests seed interrupted bytes and reopen; they do not terminate the portable fixture process at publication boundaries. Candidate allocation before transition publication is not durably accounted (F2). |
| Read-only legacy census/planning | **PARTIALLY IMPLEMENTED** | Bounded observational scan and independently recomputed raw digest exist. Every result is `AdvisoryUnstable`; no stable capture, parser registry, logical/physical projection or production migration API exists. |
| Production route/service composition | **NOT IMPLEMENTED** (deliberately inactive) | `CreatePortableStoragePlanning` is internal and has no production caller. Search found its production-factory call only in the B5 test harness. The fixture is likewise only referenced by tests/harness. No public or PowerShell route-selection surface exists. |
| Existing indexing/retrieval compatibility | **PASS_WITH_LIMITATIONS** | Existing paths/composition were not redirected. The targeted persistent manifest, composite indexing, retrieval and identity tests passed. No production portable route is used. |
| Production enrollment/activation | **DEFERRED BY GOVERNANCE** | No production enrollment or writer admission exists. If the ownership namespace parent is present, production planning returns `Unsupported`; otherwise it reports `LegacyUnenrolled`. |
| Positive GC reservations and physical effects | **DEFERRED BY GOVERNANCE / FAIL-CLOSED** | Planner observation lacks the required authority; durable operation creation refuses GC and worker refuses before claim. Existing collector composition has `allowLegacyExecution:false`. |
| SQLite/storage-neutral future backend | **DEFERRED BY GOVERNANCE** | There is only a minimal observer interface and fixture-specific transition/publication methods; no production mutation interface or SQLite adapter. |

The triplet publication (`intent`, `payload`, `commit`) is a material but plausibly fail-closed deviation from a mutable `Publishing/Clean` head: a complete fixture scan holds the domain mutex, and an intent without a matching commit refuses. It is **not** lifecycle-wide production freshness, and `Flush(true)`/same-directory move does not prove directory durability or power-loss behavior.

## 4. Identity and route assessment

`PortableStorageEvidence.CanonicalLocalPath` requires an absolute, lexical full path; rejects UNC paths, non-fixed Windows drives and non-NFC/unsupported segments. `RequirePath` checks ancestors for reparse/offline/device attributes. The fixture restricts itself to a GUID-named direct child of the system temp path, derives `domains\d-<id>`, binds the scope namespace string and verifies root/lock marker bytes.

Those are useful fixture guardrails, not canonical object identity. Paths and marker contents do not prove volume/file identity, exclusive custody, hard-link uniqueness, principal binding, or resistance to path replacement between checks. A complete coherent copy/rewind of route, history, descriptor, markers and payload can remain valid; no monotonic external anchor is present. The architecture accepts some whole-local-state rollback ambiguity and explicitly defers native qualification. No such guarantee is certified here.

Route records bind scope, checked sequence/epoch, mode, active domain and descriptor digest to the digest of an immutable transition record. The reader verifies each predecessor chain, rejects unknown schema/corrupt or unexpected authority entries, and compares an expected stale route against actual history rather than only accepting a lower sequence. Conditional route replacement is the route-selection linearization point; readback determines acknowledgement. A stage or an unselected transition record causes refusal. Route transition exact replay returns historical evidence only.

These route properties apply solely to cooperating fixture callers. The production inspector does not authenticate or activate route evidence. It has no active-root selection point, and no API can use a locally valid route to authorize mutation.

## 5. Confirmed defect ledger

### F1 — Fixture incarnation uniqueness contradicts the production composite identity

**Status:** Confirmed correctness defect; fixture-only.

- **Location:** [PortableStorageFixture.PublishAsync](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L156) and [`ReadLifecycle`](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L261) reject when *any* earlier fact has the same incarnation, even when the modality differs. The key comparison itself is modality-qualified at [`SameGeneration`](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L289).
- **Violated invariant:** Preserve the existing source/generation/incarnation identity and allow the supported multi-modality publication model. The production [composite coordinator](../../src/TechToolbox.Agent/Retrieval/CompositeSourceIndexCoordinator.cs#L382) intentionally generates one nonce and assigns it to both dense and lexical builds; [GenerationIncarnationTests](../../src/TechToolbox.Agent/Tests/GenerationIncarnationTests.cs#L59) writes both and asserts that same nonce is persisted in both modalities.
- **Static reproduction:** Publish a dense fact and then a lexical fact with different generation keys but the same nonzero incarnation and expected next stamp. The first can commit; the second is refused as `PORTABLE_FIXTURE_GENERATION_REUSED`. The lifecycle reader likewise rejects a valid pair as `PORTABLE_LIFECYCLE_CHAIN_CONFLICT`.
- **Consequence:** The fixture cannot represent a valid existing composite index. This is fail-closed (no wrong publication), but it invalidates its suitability as an identity-preserving model and prevents a complete fixture census of a valid dense/lexical pair.
- **Repair:** Define incarnation uniqueness against the exact logical identity/producer semantics, not global equality across modalities. Preserve exact modality/source/generation identity and still reject a reused physical generation key with conflicting incarnation.
- **Required regression:** Seed and publish a production-shaped dense/lexical pair sharing an incarnation, verify both and their original IDs; also retain negatives for same-slot conflicting incarnation and duplicate logical key.

### F2 — Candidate domain creation precedes durable allocation evidence

**Status:** Confirmed recovery/identity accounting defect; fixture-only.

- **Location:** [TransitionAsync](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L118) checks only existing domain-directory presence and selected route history, then creates and populates the domain. The immutable transition record is installed later by [`Select`](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L163). [`ReadRoute`](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L217) inventories authority entries, not unselected domain candidates.
- **Violated invariant:** Reserve transition/domain identity and durably preserve preparation/allocation evidence before candidate creation; abandoned IDs remain consumed, and restart must classify interruption rather than infer identity from path presence.
- **Static reproduction:** Terminate after `Directory.CreateDirectory(path)` (or any candidate file creation) but before `Select` installs transition history. Reopening the prior route does not inventory that orphan domain. While it remains, reuse is blocked only by `Present(path)`; after an accidental cleanup removes that one candidate directory, neither route history nor another durable allocation record remembers its ID, so the same ID passes the reuse test.
- **Consequence:** A pre-selection crash is not represented by durable preparation evidence; an abandoned domain ID can be reused after an in-scope accidental candidate cleanup. This does not select the candidate or change a production route, but it violates the identity and restart contract.
- **Repair:** Persist create-only bounded allocation/preparation evidence under the exclusive route gate before creating domain objects. Include the transition request, predecessor, consumed domain ID and candidate binding; inspect/inventory this evidence on restart and never reuse an allocated ID. Keep unresolved residue fail-closed.
- **Required regression:** Use process-death barriers at every candidate-creation and route-selection edge. Restart and classify each state, then remove only the candidate tree and prove its ID remains consumed; verify no candidate is auto-selected.

### Coverage/design gap — exact generation replay evidence

`PublishAsync` compares the expected stamp before checking generation identity and returns `Stale` for an exact retry with the old stamp; the current test explicitly expects that stale result. It does not report exact committed evidence as the architecture's replay rule requires. This is not an unsafe success or a production path, but idempotent publication-outcome inspection is incomplete. Provide a read-only exact replay classification bound to the same logical fact and intent; same identity/different payload must remain `Conflict`, and stale state must never be re-authorized.

## 6. Coordination and recovery classification

The implemented fixture lock order is route gate `P` then per-domain mutex `M`; route transitions take exclusive `P`, while inspection/publication take shared `P`. A route transition therefore waits for participating operations to release `P` before inspecting or changing the selected domain. Publication rereads the exact route and lifecycle stamp under these gates before writing. The two-process tests use ready/release barriers and verify a single route or publication winner; they are stronger than sleep-only race tests.

The lock files are opened without recreation on use and checked for expected marker bytes. On a local Windows filesystem, `FileShare.None` provides the intended cooperative process exclusion for these handles. The fixture does not prove stable file IDs, root/lock handle custody against replacement through uncoordinated access, all supported filesystems, reparse race safety, or power-loss ordering. Same-user hostile tampering is outside the governing default threat model; no hostile-user guarantee is inferred.

Fixture recovery behavior is conservative:

| Observed evidence | Actual ruling |
|---|---|
| Unknown schema | `Unsupported` |
| Noncanonical/corrupt digest, route fork, descriptor mismatch or conflicting chain | `Conflict` |
| Missing route/lock, incomplete route publication, pending intent, missing/changed committed payload or unexplained entries | `RecoveryRequired` |
| Valid exact expected route/stamp | `FixtureCurrent` |
| Expected prior route/stamp after a later committed change | `Stale` where prior identity is known; an arbitrary fork conflicts |
| Exact route-transition replay | Historical `FixtureCommitted` evidence without a lifecycle stamp |
| Interrupted/ambiguous state | Never automatically replayed, cleaned, promoted to clean, or converted into a successful mutation |

Dirty evidence tests construct on-disk interrupted states and reopen them. They do not kill the portable fixture process after each actual write edge. The separate Epoch lock-crash test exercises a different protocol and is not portable-adapter crash certification. No recovery path invokes native mutation; the fixture has no native effect API.

## 7. Production integration, compatibility and GC

The [production lifecycle factory](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs#L64) builds an internal `PortableStoragePlanning` with manifest/attempt, dense, lexical, runtime, operations and canonical-head roots. It does not create directories or select an index root. The actual factory call in the Agent tree is the [B5 test harness](../../src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs#L32); the planner and fixture have no production command, `AgentCore` caller, PowerShell export or user-visible invocation. `PlanLegacy` is internal; it returns only an `AdvisoryUnstable` digest and entries and is not called by production composition.

The closed root list is incomplete for authoritative planning. The canonical-publication `HeadRoot` is listed, but the separate current-user `authority.json` key root from [CanonicalPublicationTrustAuthority](../../src/TechToolbox.Agent/Retrieval/CanonicalPublicationTrustAuthority.cs#L25) is not. The generic `runtime` role is intentionally coarse. These gaps do not create an authoritative cut because all scans are advisory and no enrollment exists; they block any interpretation as complete migration evidence.

The new code does not change `SemanticIndexingArtifactPaths`, the existing lifecycle's `CreateManifestStore`, coordinator, query readers, retrieval, ingestion, or public PowerShell surface. The PSM1 static parser reported 0 errors; no live module import was run because bootstrap may create user state. There is no change to active legacy root selection.

GC barriers were independently reviewed and included in regression tests: `FileDurableOperationStore.CreatePendingAsync` refuses `GenerationGcQuarantine` as `GC_RESERVATION_FENCE_UNAVAILABLE`; operation transitions return `GC_NOT_AUTHORIZED`; the [worker](../../src/TechToolbox.Agent/Operations/DurableOperationWorker.cs#L160) refuses before claim; the governed planner keeps execution disabled; and the production legacy collector is composed with `allowLegacyExecution:false`. Targeted GC/maintenance tests pass. No reservation, native operation, quarantine, deletion, purge or P2 action was run.

## 8. Test quality and independent validation

SDK/global.json and project files identify .NET 10, `net10.0`, xUnit v2 and VSTest (no MTP runner property). All build/test commands used cached dependencies and `--no-restore`; .NET telemetry was disabled. `TT_LocalDataRoot` was set to a newly created temporary directory inherited by child processes, and that directory was removed. The test filter excludes `SourceIndexMetadataPublicationTests.ChildProcessOnly`, a helper-only test method. No native feasibility or collector deletion test was selected.

```powershell
$isolated = [IO.Directory]::CreateTempSubdirectory('tt-luna-portable-cert-').FullName
$env:TT_LocalDataRoot = $isolated
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$filter = 'FullyQualifiedName~PortableStorageOwnershipTests|FullyQualifiedName~EpochB5CrossProcessCertificationTests|FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests|FullyQualifiedName~Phase9BKnowledgeRetrievalRuntimeTests|FullyQualifiedName~CompositeSourceIndexCoordinatorTests|FullyQualifiedName~GenerationLifetimeCoordinationTests|FullyQualifiedName~PersistentSourceIndexManifestStoreTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexGenerationInventoryTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GenerationIncarnationTests.DenseAndLexicalMetadataPersistAndReadTheSameNonce'
dotnet build .\src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity quiet
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity quiet --filter $filter
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --no-build -p:NuGetAudit=false --framework net10.0 --nologo --filter $filter
Remove-Item -LiteralPath $isolated -Recurse
```

| Validation | Exit | Warnings | Failures / skips / count |
|---|---:|---:|---|
| Production Agent build | 0 | 0 | 0 errors |
| Filtered test build/run (quiet) | 0 | 0 warning lines | 0 failures; output suppressed by quiet verbosity |
| Same filtered run, no-build replay | 0 | 0 warning lines | **203 passed, 0 failed, 0 skipped** |
| PowerShell module static parse | 0 | — | 0 parse errors |

The 203 tests cover the portable fixture, cross-process Epoch selector tests, metadata publication (excluding helper-only entry), governed GC, maintenance refusal/dry-run, retrieval, composite indexing, generation lifetime, persistent manifest, ledger, inventory and recovery identity. The focused existing `DenseAndLexicalMetadataPersistAndReadTheSameNonce` test independently confirms the exact legitimate shared-incarnation case that F1 rejects in the portable adapter.

Passing tests are corroboration, not certification of OS-level identity or durability. Remaining gaps include process termination at each portable route/domain/payload publication boundary; actual old-writer interference against a selected domain (there is no production domain); power-loss simulation; complete schema/role/reference census; and native filesystem qualification. Test-created synthetic files were confined to unique temporary fixtures. No existing semantic-index data was intentionally accessed or modified.

## 9. Adversarial negative-case matrix

| Challenge | Evidence and classification |
|---|---|
| Root substitution/replacement | Replacing only the fixture root marker is **DETECTED** by descriptor-bound marker comparison. A coherent copied root/marker set or same-object/handle substitution is **UNPROVEN**; no native identity pinning. |
| Path traversal/reparse | Noncanonical path/segments, UNC, and observed reparse ancestors are **BLOCKED** in current managed checks. Race-free object containment/hard-link aliases are **UNPROVEN**. |
| Domain identity reuse | Selected domain IDs are checked against reachable route history and extant candidate path; reusing a selected ID is **BLOCKED**. Abandoned pre-history allocation can be reused after candidate cleanup (F2), so full consumed-ID invariant is **NOT IMPLEMENTED**. |
| Epoch rollback | A supplied known prior route is **DETECTED** as stale; malformed/forked transitions are **BLOCKED**. A coherent restore without external monotonic evidence is **UNPROVEN** and accepted as a product limit. |
| Conflicting route heads/history | A route inconsistent with its selected transition/history is **DETECTED** as conflict/recovery-required. There is one file selector in the fixture; hostile reserialization is outside default scope. |
| Unknown schema / corrupt bytes | **BLOCKED** with unsupported/conflict status; no legacy fallback. |
| Interrupted route publication | Leftover stage or unselected transition evidence is **BLOCKED** by reads. Actual process-death at each edge is a **COVERAGE GAP**. |
| Interrupted generation publication | Constructed missing/present/changed payload cases are **BLOCKED** as `RecoveryRequired`; no automatic promotion. Process death is a **COVERAGE GAP**. |
| Duplicate publication | Route exact replay returns prior evidence; exact generation retry is reported `Stale` rather than exact replay evidence (coverage/design gap). Concurrent different requests have one winner in the synthetic test. |
| Concurrent writer/observer | Cooperative Windows fixture participants are **PREVENTED** from overlapping commit decisions by route/domain locks. Nonparticipants and production legacy writers are **UNPROVEN**; production has no route. |
| Missing route/lock | **BLOCKED**; lock files are not recreated. |
| Legacy-root aliasing | Lexical role overlap is **BLOCKED** by the planner. Actual object aliases and the complete deployment path graph are **UNPROVEN**. No legacy root is passed to the fixture. |
| Incomplete migration evidence | No stable import/capture is produced; planner result stays `AdvisoryUnstable`. **BLOCKED** from activation by absent production API. |
| Stale authorization reuse | No production portable authorization/reservation capability exists. GC plan/approval evidence cannot produce an operation or effect. **BLOCKED** by current refusal boundaries; no portable stale-grant semantics are certified. |

## 10. Remaining limits and governance separation

**Explicitly deferred / not defects in this review:** production enrollment, writer admission, all-manifest/attempt/canonical/ledger/handoff/recovery participation, verified import, stable legacy custody, native no-follow/object identity, power-loss durability, independent anti-rollback, SQLite, migration, production root cutover, positive reservations, native effects, quarantine, deletion, purge, P2 and Stage 2. These are not authorized and cannot be inferred from fixture results.

**Architectural gaps that must remain visible:** no user-accessible production planner; no complete role/parser registry (including canonical trust-key authority and authoritative operation/evidence projection); no logical reference/provenance census; no portable process-kill campaign; and no complete storage-neutral publishing API.

## 11. Final disposition and Sol High repair handoff

**Overall: REPAIR_REQUIRED** for independent certification of the synthetic portable ownership foundation, due to F1 and F2. **PASS_WITH_LIMITATIONS** for the current production containment claim only: no production portable route/enrollment is reachable, legacy selection is unchanged, and GC execution/reservation remains fail-closed. Production deployment, migration, native effects and P2 remain **BLOCKED** by governance and unqualified prerequisites.

Sol's next authorized engineering increment should be limited to:

1. Correct incarnation identity semantics and add a regression proving the existing dense/lexical shared nonce is accepted without permitting same-slot substitution.
2. Persist unique transition/domain allocation and preparation evidence before creating candidate domain files; classify abandoned candidates on restart and prove IDs remain consumed after cleanup.
3. Add actual child-process termination barriers for candidate creation, transition evidence, route replacement, generation intent, payload and commit. Require deterministic restart outcomes; never manufacture a clean/success status after ambiguity.
4. Add exact committed-generation replay inspection or explicitly revise the contract with owner approval; keep stale retries non-authorizing.
5. Re-run the same offline suite with a fresh `TT_LocalDataRoot`, update only additive engineering evidence, and request a new independent review. Do not expose production planning/activation or alter the GC/native gates as part of this repair.

No independent certification authorizes production activation. Preserve existing legacy behavior and all GC refusal boundaries.
