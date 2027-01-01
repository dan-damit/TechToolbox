# IA-0002 D05-P2: portable storage ownership certification repair closeout

**Engineering disposition:** F1 **FIXED**; F2 **FIXED** in the synthetic Windows fixture. The exact-generation replay gap is also repaired. This is not independent certification or deployment authorization.

Governing evidence: [Luna independent certification](./IA-0002-D05-P2-portable-storage-ownership-independent-certification-20261231.md), [engineering baseline](./IA-0002-D05-P2-portable-storage-ownership-engineering-closeout-20261231.md), and [portable lifecycle architecture](./IA-0002-D05-P2-portable-storage-ownership-and-lifecycle-authority-20261231.md).

## Confirmed finding ledger

### F1 — Fixture incarnation uniqueness contradicts the production composite identity: FIXED

Luna's baseline locations were `PortableStorageFixture.PublishAsync:156`, `ReadLifecycle:261`, and `SameGeneration:289`. Both write admission and committed-chain validation treated incarnation as globally unique within a domain, contradicting the [production composite coordinator](../../src/TechToolbox.Agent/Retrieval/CompositeSourceIndexCoordinator.cs#L382).

[Write admission](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L161) and [restart reads](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L331) now share [one identity predicate](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L381). A nonce may pair one dense and one lexical fact for an ordinally identical source. Each retains its exact generation ID and payload digest; paired generation IDs need not be equal. Same-modality nonce reuse, cross-source nonce reuse, duplicate slots, case-alias slots, and conflicting incarnations for an occupied slot still refuse. The fixture is create-only: a new generation key/incarnation may advance the chain but cannot replace an occupied slot or replay it as a new publication. Identical semantic identity can be represented in a distinct domain under that domain's current stamp; a prior domain's route, stamp, or outcome cannot authorize it.

The [round-trip regression](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L10) checks both persisted facts and IDs after reopening. [Collision and ABA coverage](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L56) tests slot alias/substitution, reuse after a later generation, cross-source conflicts and old-domain refusal. The existing production shared-nonce persistence regression also passed.

### F2 — Candidate domain creation precedes durable allocation evidence: FIXED

Luna's baseline locations were `TransitionAsync:118`, `Select:163`, and `ReadRoute:217`. Domain creation preceded immutable transition history, and candidate path presence was the only pre-selection reuse check.

[TransitionAsync](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L94) now prepares the descriptor binding in memory, then publishes and reads back the create-only next transition row under the existing exclusive route gate before creating any candidate object. The row is both the allocation intent and, only once reachable from the selector, the history row. It binds scope, predecessor route digest, next sequence/epoch, transition ID, mode, domain ID and exact descriptor digest. No new selector, schema change, or parallel allocation log. Candidate verification checks descriptor and markers, lock bytes, layout and empty genesis. [Select](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L210) rechecks the intent and predecessor before replacing the selector, the sole selection point.

[Restart inspection](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L229) validates reachable history and at most one next intent, rejects conflicting IDs/bindings, and inventories domain names against those records. It distinguishes absent, incomplete and fully prepared but unselected candidates. Unknown paths, staged evidence, missing history and corrupt or conflicting bindings refuse; no classification returns an unselected route or usable stamp. The retained intent consumes the domain and transition IDs even if only the candidate directory disappears. No restart action resumes, adopts, erases, or retires pending evidence. Exact selected transition replay still returns historical evidence.

## Cross-process and crash evidence

Tests launched the [B5 child harness](../../src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs#L40), waited for its barrier within a bounded interval, terminated that child PID without unwinding the writer, awaited exit, and reopened the same synthetic evidence. The test verifies there was no child acknowledgement. These are managed process-death checkpoints, not fault injection into a running filesystem syscall.

| Route/candidate checkpoint | Observed on restart |
|---|---|
| Before intent | Predecessor route unchanged, no intent/stage/domain; normal retry succeeds |
| Intent staged | `PORTABLE_TRANSITION_INTENT_STAGED`; no candidate |
| Intent installed | `PORTABLE_ALLOCATION_DOMAIN_ABSENT`; intent retained |
| Candidate directory just created / first marker written | `PORTABLE_ALLOCATION_DOMAIN_INCOMPLETE`; intent retained |
| Candidate verified | `PORTABLE_ALLOCATION_DOMAIN_UNSELECTED`; no selection |
| Selector staged | `PORTABLE_ROUTE_MISSING_OR_STAGED`; old selected bytes unchanged |
| Selector replaced, before response | Exact new selected route and historical replay |

The [route crash tests](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L98) remove only the explicitly identified disposable candidate when present and prove restart still refuses reallocation and preserves the exact intent. The [allocation integrity tests](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L159) cover standalone orphan, missing selected and pending evidence, corrupt record, duplicate domain and transition IDs, wrong predecessor and descriptor mismatch. The same-predecessor [process race](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L385) now contests one domain ID with distinct transition IDs and verifies a single allocation and selection; the separate publication race still has one winner.

The [generation crash tests](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L211) cover before intent, staged intent, installed intent, written payload, staged commit and installed commit. Only the installed commit produces an exact historical outcome after process death. Exact generation retries on the current route are now read-only branches: they require the original recorded predecessor and complete fact/payload binding, return the original committed stamp without appending or making it current, and reject a changed fact for the same slot. Arbitrary historical stamp digests conflict; an old route is still stale, and dirty/ambiguous state refuses before replay.

## Changed files and containment

- [PortableStorageFixture.cs](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs): internal synthetic protocol implementation in the Agent assembly. No production service composition changes.
- [PortableStorageOwnershipTests.cs](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs) and [Program.cs](../../src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs): regression coverage and child checkpoints.
- This additive closeout. No previous architecture, closeout or certification text changed.

Route selection still uses the fixture route gate and generation publication/inspection retain route-before-domain lock ordering. Epoch uses separate infrastructure; the harness adds only fixture commands, with no Epoch authority integration. Metadata publication, lifecycle factory, legacy artifact resolution, runtime composition, indexing and retrieval entry points are unchanged. The production planning factory remains internal and advisory-only, with no production caller, and the fixture is referenced only by tests/harness. Governed GC/maintenance tests corroborate the unchanged creation, transition and worker refusals and disabled production legacy collector. No production route activation, enrollment, real semantic-index access or modification, migration, positive reservation, native effects, P2 or Stage 2 execution was performed or enabled.

## Offline validation

Windows, .NET SDK `10.0.405`, `net10.0`, xUnit v2/VSTest. Commands (from the parent repository; output filtering only counted warning lines):

```powershell
$isolated = [IO.Directory]::CreateTempSubdirectory('tt-sol-portable-repair-').FullName
$env:TT_LocalDataRoot = $isolated
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$filter = 'FullyQualifiedName~PortableStorageOwnershipTests|FullyQualifiedName~EpochB5CrossProcessCertificationTests|FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests|FullyQualifiedName~Phase9BKnowledgeRetrievalRuntimeTests|FullyQualifiedName~CompositeSourceIndexCoordinatorTests|FullyQualifiedName~GenerationLifetimeCoordinationTests|FullyQualifiedName~PersistentSourceIndexManifestStoreTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexGenerationInventoryTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GenerationIncarnationTests.DenseAndLexicalMetadataPersistAndReadTheSameNonce'
dotnet build .\src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity quiet
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity minimal --filter $filter
Remove-Item -LiteralPath $isolated -Recurse
```

| Validation | Exit | Result |
|---|---:|---|
| Final production Agent build | 0 | 0 warnings, 0 errors |
| Final filtered test build/run | 0 | **226 passed, 0 failed, 0 skipped**; 220 warning lines, none in changed sources |
| PowerShell `Parser.ParseFile` on `TechToolbox.psm1` | 0 | 0 parse errors; no live module import |
| Parent and Agent `git diff --check` | 0 | No whitespace errors; Git emitted working-copy line-ending advisories |

The initial test compilation exited 1 with CS0165 and one nullable warning from the newly introduced harness closure; moving the timeout declaration before delegate construction fixed both. The intermediate and final expanded test runs each passed 226/226. No restore, dependency download, intentional network access, native gate execution or full solution test run.

## Repository preservation and SHA-256 manifest

Parent HEAD `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc`; Agent HEAD and parent Agent gitlink `d473d19d914057e70f5ca0e3b8ef09434306becb`. Both indexes remained empty. Pre-existing owner edits remain in place. The three changed implementation/test files matched Luna's baseline fingerprints before this campaign; only they and this additive report were edited. The five protected native-gate files and the GC store, worker, planner and collector match Luna's recorded hashes. No staging, commits, reset, clean, stash or remote operations were performed.

```text
E5C7B6425AD10C7A3A494416FD03791C6602AF2A60AE9CE810F9CD6E27F2E2C6  src/TechToolbox.Agent/Retrieval/PortableStorageEvidence.cs
BD14FD21E9E502F2F897C8502EAA321F85CF11D13F502C1DCCBA527ADF15090C  src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs
847AE9BA582A05515D0B1E677F3E82A6CB08826602A95E73FC409E65AB20F897  src/TechToolbox.Agent/Retrieval/PortableStoragePlanning.cs
703F08AC4A4C6B06DE4962051E7DEC21840DDC4ACBF3618426190987481BF776  src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs
FB302B8DB88235B9CAF62960036ED24BC21C423C2506B546C371FA40AF6C5C2C  src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs
EFE0ABC1514243C3C57BD4FCF75DB76002EE0B4555BEF9F1B2BD1228CF7E8BC2  src/TechToolbox.Agent/Tests/EpochB5Harness/Program.cs
```

Governing evidence SHA-256 in the order linked above: `D1DE18848EE816F11DC95AA8CCC6EEC3F340F22EAF02EB15F0DB8853A3F992C6`, `F17B08D92BCE7E356284EBEDC0412A9E8CDEE55405D7C5C78E7FEB6487562A21`, `E86AF1A9DCA653667F200A3B8A6A89226A5F20EC9ACD8A416EDBA1395B292CF7`.

## Limitations and Luna High delta-certification handoff

The 128-row fixture bounds and cooperative gate remain; unresolved preparation deliberately blocks further service, with no repair/abandon command. Losing or coherently rewinding both intent and candidate evidence can be unobservable. Managed flush/move and process termination do not prove power-loss durability, filesystem-syscall atomicity, native object/handle custody, hostile same-user isolation, or anti-rollback. No complete role/participant registry, verified import, stable legacy capture, SQLite adapter or production portable mutation path was added.

Recompute the manifest and rerun the expanded offline selection with a fresh isolated root. Review the exact shared-nonce predicate and stale replay behavior independently. Trace create-only intent installation, verification and route replacement under the gate; repeat the child termination tests and check retained bytes after candidate cleanup. Verify the unchanged production and GC refusal boundaries, and issue separate dispositions for fixture correctness, production containment and deferred qualification. A passing delta review would not authorize deployment or native effects.
