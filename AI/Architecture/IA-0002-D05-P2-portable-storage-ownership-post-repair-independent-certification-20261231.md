# IA-0002-D05-P2: portable storage ownership post-repair independent certification

**Reviewer:** Luna High, independent adversarial engineering certifier
**Overall disposition:** **REPAIR_REQUIRED** for certification of the synthetic ownership identity contract. **PASS_WITH_LIMITATIONS** for the exercised process-crash allocation protocol and current production containment only.
**Effect status:** Production route activation, enrollment, migration, positive GC reservations, native effects, P2 and Stage 2 remain disabled and unauthorized.

## 1. Executive determination

Sol's repair resolves the original F1 defect in its central case: dense and lexical facts from the same exact source can share an incarnation. It also changes route allocation ordering so an immutable, read-back-verified transition record is installed before any candidate domain directory is created. The expanded offline selection passes, including process-kill checkpoints and two-process route/publication races.

**F1 is not fully resolved.** The fixture's slot identity predicate still compares source and generation IDs with `OrdinalIgnoreCase` at [SameGeneration](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L377). Production stores derive physical keys from the exact UTF-8 source/generation strings and validate the persisted IDs with exact string equality. Thus case-distinct IDs are distinct production identities but collide in the fixture. This is fail-closed (false conflict, not wrong publication), yet violates exact identity preservation and means the fixture is still not a faithful model.

**F2 passes only within the tested managed process-crash model.** The intent is flushed to the OS and renamed before directory creation; restart refuses staged, absent, incomplete, mismatched and unselected allocations, and the surviving intent prevents candidate-only cleanup from freeing the ID. Tests force-terminate child processes at representative hook points. These results do not establish OS-crash or power-loss durability: the implementation does not qualify directory-entry persistence/rename ordering, and no machine-crash or power-loss experiment was run.

No path from this fixture to a production reader, writer, route selector or GC effect was found. The production factory is an internal advisory planner, called in the harness only. Existing legacy indexing/retrieval composition is unchanged; the tested GC reservation and worker gates remain fail-closed.

## 2. Exact reviewed state and preservation

| Item | Independently observed |
|---|---|
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent Agent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` (matches Agent HEAD) |
| Parent / Agent staged indexes | Empty / empty |
| Runtime | Windows, SDK `10.0.405` selected by `global.json` `10.0.112` with `latestFeature`; `net10.0` |
| Test platform | VSTest, xUnit v2; `Microsoft.NET.Test.Sdk` 17.11.1, xUnit 2.9.2, VS adapter 2.8.2 |

The parent and Agent worktrees were already dirty, with numerous owner changes and untracked architecture, authorization, GC and native-preparation files. Certification covers the current fingerprinted working-tree bytes, not Agent HEAD alone. This review changed no production or test source, did not alter prior reports, and did not stage, commit, reset, clean, stash, or push. Both indexes were empty before and after. No existing semantic-index roots were intentionally accessed or modified; all invoked tests use disposable fixture roots and a fresh `TT_LocalDataRoot`.

All governing text matched the recorded hashes:

```text
E86AF1A9DCA653667F200A3B8A6A89226A5F20EC9ACD8A416EDBA1395B292CF7  AI/Architecture/IA-0002-D05-P2-portable-storage-ownership-and-lifecycle-authority-20261231.md
F17B08D92BCE7E356284EBEDC0412A9E8CDEE55405D7C5C78E7FEB6487562A21  AI/Architecture/IA-0002-D05-P2-portable-storage-ownership-engineering-closeout-20261231.md
D1DE18848EE816F11DC95AA8CCC6EEC3F340F22EAF02EB15F0DB8853A3F992C6  AI/Architecture/IA-0002-D05-P2-portable-storage-ownership-independent-certification-20261231.md
A5E0E40093FA8E08BA1050DCF071DF9BD85961AA7D36D95AEB8C7A6C0CA9B62C  AI/Architecture/IA-0002-D05-P2-portable-storage-ownership-certification-repair-closeout-20261231.md
2FBAC6AE1F85B934B8B5F149F80205CA95A7523B574988EC09FCE7E1FEEAD0C7  AI/Architecture/IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md
537E014F07E45E21A3ADA94ADC2767FE86BDFB06E91C261A54F5B6D22EF5AE02  AI/Architecture/IA-0002-D05-P2-cross-process-lifecycle-freshness-post-repair-independent-recertification-20261231.md
154128F7A85905F34C46E817A81704B3995EB1D73D25DE1F52152067E09BF2E4  AI/Architecture/IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md
2DE0205E34932F19CFFE494A922A9CEE741C359E4E4D938EC5C03C8249C14A7F  AI/Architecture/IA-0002-D05-P2-cross-process-lifecycle-freshness-independent-certification-20261231.md
137989FDB4F52AFABB91D1517CF86FF3B0F4FAFBB129002F99AC8D679E72BB7E  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

Six reviewed portable implementation/test fingerprints:

```text
E5C7B6425AD10C7A3A494416FD03791C6602AF2A60AE9CE810F9CD6E27F2E2C6  src/TechToolbox.Agent/Retrieval/PortableStorageEvidence.cs
BD14FD21E9E502F2F897C8502EAA321F85CF11D13F502C1DCCBA527ADF15090C  src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs
847AE9BA582A05515D0B1E677F3E82A6CB08826602A95E73FC409E65AB20F897  src/TechToolbox.Agent/Retrieval/PortableStoragePlanning.cs
703F08AC4A4C6B06DE4962051E7DEC21840DDC4ACBF3618426190987481BF776  src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs
FB302B8DB88235B9CAF62960036ED24BC21C423C2506B546C371FA40AF6C5C2C  src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs
EFE0ABC1514243C3C57BD4FCF75DB76002EE0B4555BEF9F1B2BD1228CF7E8BC2  src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs
```

Relevant unchanged production identity and GC barriers:

```text
AAAD9ADCF42FD06C5338D9BEC175ABB2231807E3B9DCF5A3AE1566D24B9825D0  src/TechToolbox.Agent/Retrieval/CompositeSourceIndexCoordinator.cs
D297DD572CCBA8AF8E40DB922F69E4EA3326EF12A519917FDBA17CC3E288D231  src/TechToolbox.Agent/Tests/GenerationIncarnationTests.cs
E19E0259BA5AC95E197FD034BB285F1107B05B9F6951BF1213DD5549F948B228  src/TechToolbox.Agent/Operations/FileDurableOperationStore.cs
73B113C497B64DCBC29197BE302577CE85B1D30213B149B32EA77C578A40A96A  src/TechToolbox.Agent/Operations/DurableOperationWorker.cs
004747CAF5234E3D7F0B55ED406830C0DDDA8C69C5F40680692C3E9F5DE0F08D  src/TechToolbox.Agent/Retrieval/GovernedGenerationGcPlanner.cs
DAB03391AFCAE3EAC3F57FA7AC25772984248059BDEED2C9C7DB48CB9085B4A4  src/TechToolbox.Agent/Retrieval/SourceIndexGenerationGarbageCollector.cs
```

All five protected native-gate working-tree fingerprints match the previous certification, and none was run:

```text
FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808  src/TechToolbox.Agent/Tests/D05IncrementANativeTests.cs
78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2  src/TechToolbox.Agent/Tests/D05NativeExecutionGate.cs
B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338  src/TechToolbox.Agent/Tests/D05NativeExecutionGateTests.cs
A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C  src/TechToolbox.Agent/Tests/D05NativeProbe.cs
51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133  src/TechToolbox.Agent/Tests/D05WindowsNativeFeasibilityTests.cs
```

## 3. F1 — incarnation and exact identity certification: PARTIALLY FIXED

The original invalid global-incarnation rejection was removed. `ConflictingIdentity` now permits one dense/lexical pair to share an incarnation only when the source strings compare ordinally equal; it still blocks same-modality incarnation reuse, a reused identity slot, and cross-source nonce reuse. `GenerationIncarnationTests.DenseAndLexicalMetadataPersistAndReadTheSameNonce` confirms the production composite coordinator generates and persists the shared nonce across modalities.

However, the slot predicate remains:

```csharp
left.Modality == right.Modality
&& OrdinalIgnoreCase(left.SourceId, right.SourceId)
&& OrdinalIgnoreCase(left.GenerationId, right.GenerationId)
```

at [SameGeneration](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L377), and this predicate feeds both publication collision handling and chain validation through [ConflictingIdentity](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L381). This is not production's identity relation:

- [Dense `PathFor`](../../src/TechToolbox.Agent/Retrieval/PersistentDenseGenerationIndexStore.cs#L42) hashes each exact UTF-8 identifier; metadata validation compares source and generation strings with exact equality at [DenseGenerationPhysicalCodec.ValidateMetadata](../../src/TechToolbox.Agent/Retrieval/DenseGenerationPhysicalCodec.cs#L66).
- [Lexical `PathFor`](../../src/TechToolbox.Agent/Retrieval/PersistentLexicalGenerationIndexStore.cs#L52) likewise hashes exact UTF-8 identifiers; [LexicalGenerationPhysicalCodec.CheckMeta](../../src/TechToolbox.Agent/Retrieval/LexicalGenerationPhysicalCodec.cs#L65) validates exact string equality.
- `RetrievalSourceDocument.Validate` rejects blank/control source IDs but does not case-fold them; build contracts preserve the supplied generation ID. The architecture requires exact canonical identity and ordinal field ordering, not implicit case normalization.

**Violated invariant:** preserve exact `(modality, source ID, generation ID, incarnation)` semantics.
**Static reproduction:** publish a dense fact with source `Source`, generation `Generation`, incarnation A; then publish source `source`, generation `generation`, incarnation B. These exact strings hash to different dense store keys and production metadata treats them as distinct. The fixture treats the second fact as `SameGeneration` and returns `PORTABLE_FIXTURE_GENERATION_REUSED`. Case-distinct identifiers in only one field also collide.
**Consequence:** false conflict and lost representability of valid case-distinct production identities. It does not permit wrong publication or merge the two payloads.
**Recommended repair:** compare source and generation IDs ordinally in the logical-key predicate, or require and verify a production-equivalent canonicalizer before identity comparison. Add both case-distinct source and generation regressions; retain exact duplicate-key, shared dense/lexical nonce, same-modality reuse, cross-source incarnation and conflicting-payload negatives.

F1 disposition: **PARTIALLY FIXED**; confirmed residual defect. No repair was made during certification.

## 4. F2 — allocation ordering and crash classification: PASS_WITH_LIMITATIONS

[TransitionAsync](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L94) acquires the exclusive route gate, validates the selected predecessor and active lifecycle, constructs the descriptor binding, then installs the next immutable transition record before [creating the domain directory](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L146). [Install/WriteBytes](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L481) writes a create-only stage with `WriteThrough`, flushes the file, renames it to the history path and verifies readback. The transition record binds scope, next sequence/epoch, predecessor digest, transition ID, mode, domain ID and descriptor digest.

`ReadRoute` validates selected history plus at most one exact next transition, inventories domain names and refuses unexplained entries. It classifies missing, incomplete and verified-but-unselected candidates as recovery-required, never selects them. [Select](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L210) rechecks the staged allocation and exact predecessor immediately before route replacement; route readback distinguishes committed selection. A pending intent blocks future transitions, including an exact retry. Thus exact *selected* route replay is evidence-only/idempotent, while pending allocation replay is deliberately fail-closed and requires an unimplemented separate repair/abandon procedure.

Child-process termination tests at [ProcessDeathAtRouteEdgesNeverAdoptsAnUnselectedCandidate](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L98) cover before intent, intent stage, installed intent, domain creation, first marker, verified candidate, route stage and post-selector replacement. They reopen in a new process context, prove there was no success acknowledgement before selector commit, preserve selector bytes before commit, and prove deleting only the candidate tree does not free the still-recorded ID. Allocation corruption, duplicate IDs, wrong predecessor, missing route history, orphan domain, missing pending evidence and descriptor drift have refusal assertions. Two child writers contesting the same domain ID from one predecessor yield one transition and one stale result.

**Durability classification:** managed process termination/restart at tested hooks is **TESTED**. OS crash/reboot durability is **UNPROVEN**. Power-loss durability is **UNPROVEN**. File bytes are flushed before rename, but no platform qualification proves parent-directory entry persistence, rename ordering across a machine crash, or storage-device behavior. No OS crash, power cut, native filesystem experiment, or full-displacement test was run. The governing architecture explicitly defers these guarantees. Therefore F2 is repaired against the certified process-crash model, not universally durable.

**Coverage gap, not an unsafe-success finding:** hooks do not kill after every individual domain write (for example lifecycle-lock/evidence-directory creation or descriptor-stage/install edges), nor inside a filesystem rename. The existing restart logic is statically fail-closed for such partial states, but the report does not claim every syscall edge was dynamically exercised. Repeating an exact request after a durable but unselected intent returns `RecoveryRequired`, not a resumable success; this preserves safety but can strand the fixture until separately authorized reconciliation.

F2 disposition: **PASS_WITH_LIMITATIONS** for tested process-crash ordering; OS-crash and power-loss qualification remain **BLOCKED/UNPROVEN**.

## 5. Identity, route, publication and coordination assessment

- **Shared incarnation:** same exact source across dense and lexical is admitted and round-tripped; source binding is ordinal. Same-modality nonce reuse is blocked. Residual case-folded slot matching is F1.
- **Duplicate/replacement/ABA:** same logical slot cannot be newly republished; different generation identity can advance the chain with a new incarnation; prior facts cannot be republished after a later revision as new work. Exact retry binds the original predecessor and full fact, then returns the original historical stamp without appending. Same-slot changed payload conflicts. Arbitrary old stamps conflict; known old routes are stale. Tests cover representatives, not all cross-store/index schemas.
- **Cross-domain:** old route/stamp cannot authorize a new domain. The new domain has its own genesis and may represent the same semantic identity; domain scoping is intentional. Selected and pending allocation IDs remain in route evidence. Coherent rewind/removal of all authority evidence is not detectable without an external anchor.
- **Canonical serialization:** envelope serialization uses `OperationCanonicalJson`, whose deserializer requires byte-for-byte canonical JSON; each purpose/version and value has a SHA-256 integrity digest. This is unkeyed integrity, not authentication, anti-rollback, native identity, or protection from a coherent rewrite by an untrusted same-user actor.
- **Route linearization:** installation of the next transition is reservation evidence, not route selection. The one route replacement in `Select` is selection; readback classifies acknowledgement. Exclusive `P` serializes route transitions, shared `P` covers inspection/publication, and `M` serializes active-domain lifecycle checks/writes in `P -> M` order. No lock upgrades were found in the reviewed methods.
- **Generation linearization:** intent is create-only before payload, payload is digest-verified, commit is create-only last. Readers hold `P` shared plus `M` while validating the full chain and payload bytes. A missing commit, stage, unrecognized file, changed payload or corrupt chain blocks; no automatic repair or replay of mutation.
- **Cross-process guarantee:** the cooperative Windows fixture uses stable route-file `FileShare` gates and a domain mutex, checks marker bytes, does not recreate missing locks, and has bounded cancellation-aware waits. Separate-process same-predecessor route and publication races passed. This is evidence only for fixture participants on this tested local environment, not arbitrary writers, hostile same-user access, stable file identity, all filesystems, or production service paths.
- **Pending exact transition replay:** a selected exact transition returns historical route evidence without a lifecycle stamp. An unselected intent is classified as recovery-required before a retry can inspect it by ID; no new mutation occurs. This is safe but lacks a read-only `InspectOutcome`/idempotent result for a pending request.

## 6. Architecture conformance matrix

| Contract | Classification | Evidence / boundary |
|---|---|---|
| Versioned scope/domain/route/lifecycle records | **PARTIALLY IMPLEMENTED** | Internal V1 fixture contracts only; no production issuance or authenticated principal binding. |
| Exact source/generation/modality/incarnation identity | **PARTIALLY IMPLEMENTED** | Shared cross-modality nonce corrected; case-insensitive logical-key comparison still violates exact production semantics (F1). |
| Route integrity, one selection point, stale/fork refusal | **IMPLEMENTED FOR FIXTURE PARTICIPANTS** | Canonical purpose-bound records, predecessor history, create-only transition, exact route replacement/readback. SHA-256 is not authentication or anti-rollback. |
| Durable allocation intent before candidate creation | **IMPLEMENTED FOR TESTED PROCESS CRASHES** | Transition record installed before directory creation; pending state is inventory-checked and refused. OS/power-loss guarantee unproven. |
| Cross-process fixture coordination | **IMPLEMENTED FOR COOPERATING WINDOWS FIXTURE PROCESSES** | `P -> M` locks and actual child races; no production adapter uses these locks. |
| Exact publication/replay and restart classification | **PARTIALLY IMPLEMENTED** | Intent/payload/commit chain, exact committed generation replay, fail-closed pending states. Pending route replay has no outcome API; syscall-level fault coverage is incomplete. |
| Root containment and storage-object identity | **PARTIALLY IMPLEMENTED** | Canonical local-path, segment, observed reparse/offline/device and marker checks. No handle-pinned identity, hard-link/alias proof, lock-object custody, or race-free no-follow guarantee. |
| Read-only legacy census/planning | **PARTIALLY IMPLEMENTED** | Bounded observational scan with deterministic digest, but every plan is `AdvisoryUnstable`; root/parser/role coverage is incomplete for authoritative capture. |
| Production service composition and route selection | **NOT IMPLEMENTED / DEFERRED BY GOVERNANCE** | Internal planner factory only; no production caller, enrollment, route reader/writer, migration, or activation. Fixture appears only in tests/harness. |
| Legacy indexing/retrieval compatibility | **PASS_WITH_LIMITATIONS** | Production lifecycle, artifact roots and public PowerShell surface are unchanged; selected indexing/retrieval regressions pass. No portable route exists. |
| Production enrollment and migration | **DEFERRED BY GOVERNANCE** | No stable capture, verified import, writer admission, or complete role/reference projection. |
| Positive GC reservation and native effect | **DEFERRED BY GOVERNANCE / FAIL-CLOSED** | Planner/store/worker refuse; production collector is configured `allowLegacyExecution:false`; no effect API is wired to fixture. |
| SQLite/storage-neutral mutation adapter | **DEFERRED BY GOVERNANCE** | Only observer contract and file-backed synthetic fixture exist. |

## 7. Production integration, legacy isolation and GC boundary

`CreatePortableStoragePlanning` at [ProductionSourceIndexLifecycle](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs#L64) resolves existing roots and constructs an internal planner. Search of the Agent source found its only call in the B5 harness at [Program.cs](../../src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs#L36); `PortableStorageFixture` is likewise referenced only from tests/harness. No startup, `AgentCore`, tool executor, public PowerShell entry point, indexing coordinator, retrieval reader or ingestion writer selects a portable route.

The planner probes the ownership namespace without creating it and refuses any existing namespace as non-adoptable. The `PlanLegacy` output is explicitly `AdvisoryUnstable`, not a stable capture or import. Its standard role list is not a complete authoritative registry: canonical trust-key authority and other reference/operation roles are absent or coarse. This is a declared planning limitation, not an enabled production migration path.

Legacy stores and service composition were not redirected. The production advisor does not mutate roots. Read-only/retrieval/indexing compatibility regressions passed in the selection. No live PowerShell import/startup was performed; a static `TechToolbox.psm1` parse found zero syntax errors.

Unchanged GC barriers were verified by fingerprints and targeted tests: durable pending creation refuses `GenerationGcQuarantine` with `GC_RESERVATION_FENCE_UNAVAILABLE`, transitions return `GC_NOT_AUTHORIZED`, the worker refuses before claim, and production legacy collector execution remains disabled. No reservation, native operation, quarantine, deletion, purge or P2 action occurred.

## 8. Independent offline validation

Windows; `dotnet --version` **10.0.405**; `global.json` pins `10.0.112` with `rollForward=latestFeature`. Project configuration identifies VSTest/xUnit v2. All commands used restored local assets (`--no-restore`), `NuGetAudit=false`, telemetry disabled, and an isolated temporary `TT_LocalDataRoot`; the temporary root was removed.

```powershell
$isolated = [IO.Directory]::CreateTempSubdirectory('tt-luna-portable-recert-').FullName
$env:TT_LocalDataRoot = $isolated
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$filter = 'FullyQualifiedName~PortableStorageOwnershipTests|FullyQualifiedName~EpochB5CrossProcessCertificationTests|FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests|FullyQualifiedName~Phase9BKnowledgeRetrievalRuntimeTests|FullyQualifiedName~CompositeSourceIndexCoordinatorTests|FullyQualifiedName~GenerationLifetimeCoordinationTests|FullyQualifiedName~PersistentSourceIndexManifestStoreTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexGenerationInventoryTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GenerationIncarnationTests.DenseAndLexicalMetadataPersistAndReadTheSameNonce'
dotnet build .\src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity quiet
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity minimal --filter $filter
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore --no-build -p:NuGetAudit=false --framework net10.0 --nologo --verbosity minimal --filter $filter
Remove-Item -LiteralPath $isolated -Recurse
```

| Validation | Exit | Warnings | Result |
|---|---:|---:|---|
| Agent production build | 0 | 0 | 0 errors |
| Filtered test build/run | 0 | 0 emitted in this incremental run | **226 passed, 0 failed, 0 skipped** |
| Same filtered selection, no-build replay | 0 | — | **226 passed, 0 failed, 0 skipped** |
| PowerShell static parser (`Parser.ParseFile` on `TechToolbox.psm1`) | 0 | — | 0 parse errors; no live import |
| Parent and Agent `git diff --check` | 0 | Existing CRLF-to-LF working-copy advisories | No whitespace errors |

The test selection includes portable ownership, Epoch cross-process certification, metadata publication (excluding helper-only `ChildProcessOnly`), governed GC, maintenance runner, retrieval, composite coordinator, lifetime, persistent manifest, ledger, inventory, recovery identity and the production shared-incarnation regression. It ran twice, with fresh test fixtures. No package restore/acquisition, intentional network access, native/destructive test, or full solution suite was run.

### Test-quality observations

- Strong evidence: child processes synchronize on ready/release files for same-predecessor races; process-death tests pause within fixture publication and forcibly terminate a child, then reopen evidence. These are stronger than single-process tests or timing-only race assumptions.
- The case-folded identity bug is not only uncovered but partly enshrined: the collision test lowercases the generation ID, assigns a new incarnation, and still expects `Conflict`. Production hashes the exact UTF-8 ID, so that case is a distinct slot. There is no corresponding source-case test.
- Process-kill hooks cover representative route and generation boundaries but not every domain file creation/descriptor stage/install boundary, nor termination within rename/readback syscalls. OS crash and power-loss are distinct and untested.
- Pending allocation retry is tested as recovery-required, not as an exact read-only pending-request outcome.
- Passing tests do not establish native identity, all-writer participation, power-loss durability, rollback resistance, or production enrollment.

## 9. Adversarial negative-case matrix

| Challenge | Result / classification |
|---|---|
| Root marker substitution | **DETECTED** for a selected domain; coherent copied root/markers and handle substitution **UNPROVEN**. |
| Traversal and observed reparse/offline/device entries | **BLOCKED** by lexical validation/attribute checks; race-free object containment, hard-link aliases and no-follow custody **UNPROVEN**. |
| Domain ID reuse | Selected IDs and surviving pending intent **PREVENTED** from reuse; candidate-only deletion retains reservation. Joint removal/rewind of all local authority evidence **UNPROVEN** (declared limitation). |
| Case-distinct source/generation identity | **CONFIRMED FALSE CONFLICT** in the fixture (F1); production paths hash exact UTF-8 IDs. |
| Stale route/stamp | Known prior route **DETECTED** as stale; arbitrary forks conflict. |
| Conflicting route head/history or unknown schema | **BLOCKED/DETECTED** by canonical decode, linked history and version checks. |
| Corrupt allocation or descriptor binding | **BLOCKED** as conflict/recovery-required; no route selected. |
| Intent stage, pending intent, missing/incomplete candidate, unselected candidate | **BLOCKED** as recovery-required; no automatic resume, cleanup or selection. |
| Duplicate committed transition/publication | Exact selected route and exact committed generation return historical evidence; conflicting parameters/payload conflict. Pending transition exact retry remains recovery-required. |
| Concurrent fixture writers | Cooperative same-predecessor route and publication races **PREVENTED** from double commit in tested Windows fixture processes. Nonparticipating writers and other filesystems **UNPROVEN**. |
| Process termination/restart | Representative managed process-kill cuts **TESTED** and classify fail-closed until selector/commit is installed. OS crash/power-loss **UNPROVEN**. |
| Missing route/history/lock | **BLOCKED**; no fallback to legacy and no lock recreation on access. |
| Legacy-root aliasing | Lexical path overlap **BLOCKED** by planner; actual object aliases and full deployment path graph **UNPROVEN**. Fixture never receives a legacy root. |
| Incorrect active-root selection | Production **NOT IMPLEMENTED**; planner cannot select a root. Fixture returns only its route-selected domain. |
| Cross-domain publication/stale authority | Old route/stamp **BLOCKED** against successor domain; clean new-domain publication requires its own current stamp. |
| Incomplete migration evidence | **BLOCKED** from authority: output stays `AdvisoryUnstable`, no verified capture/import or enrollment API. |
| Stale authorization or GC evidence | **BLOCKED**: no fixture-to-GC authority path; pending creation, transitions and worker remain refusing. |

## 10. Consolidated defect ledger and limitations

| ID | Type | Status | Required action |
|---|---|---|---|
| F1 residual | Confirmed identity defect | **REPAIR_REQUIRED** | Replace implicit case-folding with production-equivalent exact canonical key semantics and add case-distinct source/generation regressions. |
| F2 allocation ordering | Confirmed prior defect | **PASS_WITH_LIMITATIONS** for process crash | Intent precedes candidate creation; preserve refusal. Do not claim OS-crash or power-loss durability without qualification. |
| C1 pending request replay | Design/coverage limitation | **PARTIALLY IMPLEMENTED** | A pending intent fails closed but has no read-only exact pending-outcome API; keep blocked unless a separately safe reconciliation contract is designed. |
| C2 publication crash coverage | Test coverage gap | **PARTIALLY EVALUATED** | Add hooks/tests at remaining descriptor/lock/evidence creation and install edges if claiming complete process-crash edge coverage. No unsafe success was demonstrated. |
| L1 root/object identity and anti-rollback | Deferred architecture/native qualification | **BLOCKED** | No handle-pinned identity, principal custody, hard-link proof or external monotonic anchor. |
| L2 production route/enrollment and complete census | Deferred by governance | **NOT IMPLEMENTED** | Remain inactive; current scan is advisory and role registry incomplete. |
| L3 storage durability | Deferred platform qualification | **UNPROVEN** | Separate process-crash, OS-crash and power-loss evidence before any consequential use. |
| L4 production GC/native effects | Deferred by governance | **DISABLED** | Keep planner/store/worker/collector barriers unchanged; no inference from fixture evidence. |

## 11. Final disposition and milestone readiness

**Overall: REPAIR_REQUIRED** because F1 still rejects legitimate exact production identities distinguished only by case. Sol's central F1 and F2 changes are materially correct for the common shared-nonce and managed process-crash cases, but this certification cannot endorse the full synthetic identity contract yet.

**Production containment: PASS_WITH_LIMITATIONS.** The production planner remains read-only/advisory, no portable route is wired into normal service composition, existing legacy roots are unchanged, and GC reservations/effects remain fail-closed.

**Milestone readiness:** not ready for closure as an identity-preserving synthetic ownership foundation; absolutely not ready for production enrollment, migration, consequential GC, native effects, P2 or Stage 2. These remain independently blocked by governance and unqualified prerequisites even after the residual F1 repair.

## 12. Sol High repair handoff

1. Make slot-key comparison match production's exact canonical identity semantics. Do not loosen incarnation uniqueness across modalities or source binding.
2. Add dense/lexical fixture cases for case-distinct source IDs and generation IDs, proving distinct records survive restart while exact duplicate keys, same-modality incarnation reuse, cross-source nonce reuse and conflicting payloads still refuse.
3. Clarify pending-allocation retry semantics: either preserve explicit `RecoveryRequired` as a deliberate non-idempotent refusal and update the claim, or add a read-only exact pending outcome without resuming candidate creation.
4. If process-crash edge completeness is claimed, add bounded child-kill checkpoints around all candidate lock/evidence/descriptor stage/install boundaries. Do not represent them as OS-crash or power-loss evidence.
5. Re-run the offline suite and fresh-root replay, update only additive engineering evidence, and request another independent delta review. Preserve production refusal and all GC/native gates.

No production source or tests were changed in this certification. No independent certification in this report authorizes any activation or effect.
