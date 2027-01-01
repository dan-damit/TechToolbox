# IA-0002-D05-P2: portable storage identity contract repair closeout

**Engineering disposition:** Luna High F1 **FIXED** in the synthetic portable-storage fixture. F2 remains unchanged and retains its previously certified process-crash limitation. This is an implementation and regression closeout, not independent certification or deployment authorization.

**Effect status:** Existing indexes, route activation, real storage migration, production enrollment, positive GC reservations, native effects, P2 and Stage 2 remain disabled and unauthorized.

## 1. Luna High F1 finding disposition

Luna confirmed that `PortableStorageFixture.SameGeneration` compared source and generation IDs with `OrdinalIgnoreCase`, while production dense and lexical stores preserve exact UTF-8 strings, derive case-sensitive SHA-256 path keys, and validate exact source/generation metadata.

F1 was a residual false-conflict defect. Case-distinct source or generation strings could be rejected as an occupied logical slot even though production treated them as distinct identities.

## 2. Root cause

The fixture used the same logical-slot predicate for exact publication identity and lifecycle-chain conflict validation:

```text
modality + source ID (ordinal ignore-case) + generation ID (ordinal ignore-case)
```

This did not match the production contract:

```text
modality + exact source ID + exact generation ID + incarnation
```

The production stores use exact UTF-8 identity and exact metadata equality. The filesystem and route containment comparers are separate concerns and were not changed.

## 3. Code repair

Updated [PortableStorageFixture.cs](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L377) so `SameGeneration` uses `StringComparer.Ordinal` for both `SourceId` and `GenerationId`.

The repair preserves the existing `ConflictingIdentity` rules:

- exact duplicate logical slots remain conflicts;
- differing incarnations for the exact same modality/source/generation slot remain conflicts;
- one dense/one lexical fact may share an incarnation when the exact source ID matches;
- cross-source incarnation reuse remains blocked;
- same-modality incarnation reuse remains blocked.

No path, route, allocation, GC, enrollment, or filesystem containment comparator was changed.

## 4. Regression coverage

Strengthened [PortableStorageOwnershipTests.cs](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs).

The collision test now rejects a conflicting incarnation for the exact logical slot instead of treating a case-distinct generation ID as a false collision.

Added `ExactCaseSensitiveSourceAndGenerationIdsRemainDistinct`, covering:

- case-distinct source IDs publish in the same active domain;
- case-distinct generation IDs publish in the same active domain;
- the same exact source/generation pair can be shared across dense and lexical modalities with the same incarnation;
- an exact dense slot with a replacement incarnation is rejected;
- reopened evidence readback preserves exact source and generation strings.

The existing portable suite also retains coverage for:

- same-modality exact duplicates and conflicting incarnation bindings;
- shared dense/lexical incarnation behavior;
- cross-domain binding and stale replay;
- route and generation idempotency;
- process-death route/generation checkpoints;
- allocation evidence integrity;
- cross-process same-predecessor races.

## 5. Offline validation

Windows, .NET SDK `10.0.405`, `net10.0`, VSTest, xUnit v2. Cached dependencies only; `--no-restore` and `NuGetAudit=false` were used. No package acquisition or intentional network access was performed.

Commands:

```powershell
$env:TT_LocalDataRoot=[IO.Directory]::CreateTempSubdirectory('tt-sol-f1-repair-').FullName
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
dotnet build .\src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity quiet
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity minimal --filter 'FullyQualifiedName~PortableStorageOwnershipTests'
```

Focused result:

| Validation | Exit | Result |
|---|---:|---|
| Agent production build | 0 | 0 warnings, 0 errors |
| `PortableStorageOwnershipTests` | 0 | 41 passed, 0 failed, 0 skipped |

Expanded command:

```powershell
$isolated=[IO.Directory]::CreateTempSubdirectory('tt-sol-f1-validation-').FullName
$env:TT_LocalDataRoot=$isolated
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'
$filter='FullyQualifiedName~PortableStorageOwnershipTests|FullyQualifiedName~EpochB5CrossProcessCertificationTests|FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests|FullyQualifiedName~Phase9BKnowledgeRetrievalRuntimeTests|FullyQualifiedName~CompositeSourceIndexCoordinatorTests|FullyQualifiedName~GenerationLifetimeCoordinationTests|FullyQualifiedName~PersistentSourceIndexManifestStoreTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexGenerationInventoryTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GenerationIncarnationTests'
dotnet test .\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --nologo --verbosity minimal --filter $filter
Remove-Item -LiteralPath $isolated -Recurse -Force -ErrorAction SilentlyContinue
```

Expanded result:

| Validation | Exit | Result |
|---|---:|---|
| Portable, epoch/cross-process, publication, coordinator, incarnation, GC, maintenance, inventory, and recovery selection | 0 | 234 passed, 0 failed, 0 skipped |

Both Agent and parent `git diff --check` exit 0. The parent emitted existing CRLF-to-LF working-copy advisories on unrelated files, but no whitespace error.

## 6. Source SHA-256 fingerprint evidence

Final campaign files:

```text
D7B157EAC191343449E505EAE9B711FBDE3CB313C563FD5C402852B142B49CA9  src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs
AA4A8BC1F581D04707C87D2E76AFF98EEFD929978EA33EA29A5A70F077E96A73  src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs
```

Pre-repair Luna fingerprint and final fingerprint for the repaired fixture/test files:

```text
BD14FD21E9E502F2F897C8502EAA321F85CF11D13F502C1DCCBA527ADF15090C  pre-repair PortableStorageFixture.cs
D7B157EAC191343449E505EAE9B711FBDE3CB313C563FD5C402852B142B49CA9  final PortableStorageFixture.cs
FB302B8DB88235B9CAF62960036ED24BC21C423C2506B546C371FA40AF6C5C2C  pre-repair PortableStorageOwnershipTests.cs
AA4A8BC1F581D04707C87D2E76AFF98EEFD929978EA33EA29A5A70F077E96A73  final PortableStorageOwnershipTests.cs
```

Related production identity and containment fingerprints:

```text
ACDCE8D1DB302520C58D6EDB450F498E83773D514B01AD1CC9FE91423476F1E6  src/TechToolbox.Agent/Retrieval/PersistentDenseGenerationIndexStore.cs
4B98A9981FDDBEF7F4C7DDFCEB332032AD2A07B0E9B1A6CC257EEDF01C55207C  src/TechToolbox.Agent/Retrieval/PersistentLexicalGenerationIndexStore.cs
ACD1D3AABCF0742652F61F1195F6F2C20CAA66AACA171F04FE082E23C71D82A9  src/TechToolbox.Agent/Retrieval/DenseGenerationPhysicalCodec.cs
0C1F1A29F66D47B11DC14E9719CB4E4B2C18BE004AA405B6453D627265E8B329  src/TechToolbox.Agent/Retrieval/LexicalGenerationPhysicalCodec.cs
D297DD572CCBA8AF8E40DB922F69E4EA3326EF12A519917FDBA17CC3E288D231  src/TechToolbox.Agent/Tests/GenerationIncarnationTests.cs
08075F1741A7AA32BFF263B8E80DD2022EC2BD1D3D9DC006F76E235A08F87F33  src/TechToolbox.Agent/Tests/CompositeSourceIndexCoordinatorTests.cs
6893ED30362F01374E3C6C601D8858D30283069F6F340EC27744EA220612894F  src/TechToolbox.Agent/Tests/GovernedGenerationGcTests.cs
```

The pre-repair test hash shown above is Luna's recorded value. The final values were computed from the post-repair working-tree bytes.

Governing evidence:

```text
174D85BB1D3BC9613ED6002D738B3E8CC062431CF3DAFC0A2893B36A85F597A7  IA-0002-D05-P2-portable-storage-ownership-post-repair-independent-certification-20261231.md
A5E0E40093FA8E08BA1050DCF071DF9BD85961AA7D36D95AEB8C7A6C0CA9B62C  IA-0002-D05-P2-portable-storage-ownership-certification-repair-closeout-20261231.md
E86AF1A9DCA653667F200A3B8A6A89226A5F20EC9ACD8A416EDBA1395B292CF7  IA-0002-D05-P2-portable-storage-ownership-and-lifecycle-authority-20261231.md
E50F63189DDCFF1A0ADB7AA8CC80563F2E6C54F24D1791B77E36FB9DF131CC5F  CurrentTask.txt
```

## 7. Repository preservation evidence

Parent HEAD `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc`; Agent HEAD `d473d19d914057e70f5ca0e3b8ef09434306becb`; parent/Agent staged indexes contain 0 entries.

Campaign edits are limited to:

- `src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs`
- `src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs`
- this additive closeout

Both repaired Agent files remain untracked in the Agent repository's working-tree state, as they were before this campaign. Pre-existing Agent and parent owner edits were preserved. No staging, commits, resets, cleaning, stashing, remote pushes, or history operations were performed.

All five protected native-test files retained their recorded SHA-256 fingerprints:

```text
FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808  src/TechToolbox.Agent/Tests/D05IncrementANativeTests.cs
78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2  src/TechToolbox.Agent/Tests/D05NativeExecutionGate.cs
B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338  src/TechToolbox.Agent/Tests/D05NativeExecutionGateTests.cs
A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C  src/TechToolbox.Agent/Tests/D05NativeProbe.cs
51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133  src/TechToolbox.Agent/Tests/D05WindowsNativeFeasibilityTests.cs
```

## 8. Remaining limitations

F2 remains restricted to the tested managed process-crash model. OS-crash, reboot, power-loss, filesystem syscall atomicity, native handle custody, hostile same-user, and cross-machine portability remain unproven or outside scope.

The fixture is still synthetic and cooperative. It does not provide production route activation, enrollment, migration, an abandon/repair API for pending allocation evidence, production physical storage participation, or positive GC effects.

No existing semantic-index root was accessed or modified by the campaign. No native feasibility test was run.

## 9. Luna High delta-certification handoff

Luna should independently review the exact `Ordinal` field comparison and rerun the case-distinct source/generation regressions. The key delta is that source and generation identity must remain exact through:

- write admission;
- lifecycle-chain validation;
- exact readback/reopen;
- dense/lexical shared-incarnation behavior;
- same-modality duplicate and conflicting-incarnation rejection;
- cross-domain and stale replay behavior.

The delta-certifier should verify the new test would fail against `OrdinalIgnoreCase` and should retain F2's process-crash-only disposition. A passing fixture delta review does not authorize production activation or positive GC/native effects.
