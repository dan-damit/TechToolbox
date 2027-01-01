# IA-0002-D05-P2: portable storage final independent certification

**Certifier:** Luna High, independent adversarial engineering certifier
**Final disposition:** **PASS_WITH_LIMITATIONS**
**Scope:** Non-destructive synthetic portable-storage foundation and exact-identity repair; no production activation or milestone commit was performed.

## 1. Executive determination

The final repair resolves the residual F1 exact-identity defect. `SameGeneration` now compares source and generation IDs with `StringComparer.Ordinal`, matching the production dense and lexical metadata and path identity model. The independently reproduced case-distinct source and generation identities publish as distinct facts, while the exact duplicate slot and incarnation protections remain fail-closed.

F2 remains independently supported only for the tested managed process-crash model. Its intent-before-candidate ordering, restart refusal, route replay, and cross-process behavior are materially correct, but OS-crash and power-loss durability remain unproven. No stronger durability claim is made.

The complete non-destructive portable-storage foundation is ready for a scoped milestone commit **with explicit documentation of the process-crash-only allocation boundary and deferred production/native activation**. This certification does not authorize production route cutover, migration, enrollment, positive GC reservations, native effects, P2, or Stage 2.

No confirmed defect remains in the synthetic identity, allocation, restart, or cross-process scope reviewed.

## 2. Exact reviewed state

| Item | Independently observed |
|---|---|
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent Agent gitlink | `160000 commit d473d19d914057e70f5ca0e3b8ef09434306becb src/TechToolbox.Agent` |
| Parent staged index | Empty |
| Agent staged index | Empty |
| SDK/runtime | Windows, SDK `10.0.405`, `net10.0` |
| Test platform | VSTest, xUnit v2 |

This review made no source or test edits, staged no files, created no commits, and performed no reset, clean, stash, push, migration, native test, package acquisition, or intentional network access.

## 3. Governing evidence hashes

```text
174D85BB1D3BC9613ED6002D738B3E8CC062431CF3DAFC0A2893B36A85F597A7  post-repair independent certification
A5E0E40093FA8E08BA1050DCF071DF9BD85961AA7D36D95AEB8C7A6C0CA9B62C  portable-storage certification repair closeout
E86AF1A9DCA653667F200A3B8A6A89226A5F20EC9ACD8A416EDBA1395B292CF7  portable-storage ownership and lifecycle authority
5CF58783C993B2ECA2D15D693955AE8951DAA074CCF83B6B5064C6365A6E6D29  identity-contract repair closeout
DDCDEE3919FC914626821754AD5668146553B48DFCE3BE834D7118A1A66B464B  current task
```

## 4. F1 exact identity assessment

The repair was inspected in [PortableStorageFixture.cs](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L377). The remaining fixture `OrdinalIgnoreCase` predicate is absent. `SameGeneration` now uses:

```text
modality equal
AND source ID StringComparer.Ordinal equal
AND generation ID StringComparer.Ordinal equal
```

This matches production behavior:

- Dense path identity hashes exact UTF-8 source and generation strings.
- Lexical path identity hashes exact UTF-8 source and generation strings.
- Dense metadata validation compares source and generation exactly.
- Lexical metadata validation compares source and generation exactly.

The [case-sensitive regression](../../src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs#L90) publishes `Source` and `source`, then `Generation` and `generation`, and verifies reopened intent readback. It also confirms that a dense and lexical fact for the exact source/generation can share an incarnation. It would fail under the original case-insensitive predicate.

F1 disposition: **PASS**.

## 5. Identity and collision cross-cutting assessment

The following protections remain in the implementation and tests:

- Exact same-modality duplicates are rejected.
- A new incarnation for an exact occupied same-modality slot is rejected.
- Exact source/generation facts with unchanged content retain exact replay behavior.
- Same exact source across dense and lexical may share an incarnation.
- Cross-source reuse of an incarnation is rejected.
- Same-modality reuse of an incarnation is rejected.
- Cross-domain stale and expected-stamp substitution is rejected.
- Changed payload, old route, old stamp, and changed logical fact bindings do not replace committed facts.
- Exact selected route replay is evidence-only and exact selected generation replay is historical/idempotent.

No cross-cutting collision defect was found.

## 6. F2 allocation, recovery, and process-crash assessment

[TransitionAsync](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L94) acquires the exclusive route gate, constructs an immutable transition, installs and readbacks the transition history before creating a candidate domain. [ReadRoute](../../src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs#L229) inventories route history and domain evidence and refuses staged, absent, incomplete, mismatched, or unselected states.

The route/candidate crash, generation crash, allocation integrity, exact replay, and same-predecessor cross-process tests remain green. Deleting only a disposable candidate does not release its retained transition/domain ID. Pending evidence intentionally remains fail-closed and has no separate repair/abandon API.

F2 remains `PASS_WITH_LIMITATIONS`:

- Managed process termination/restart: tested.
- Representative filesystem and child-process checkpoints: tested.
- Cross-process cooperating fixture writers: tested.
- OS crash/reboot: unproven.
- Power-loss persistence: unproven.
- Full syscall-edge and storage-device qualification: unproven.
- Hostile same-user or arbitrary writer isolation: outside the threat model.

## 7. Independent validation

Offline commands used `--no-restore`, `NuGetAudit=false`, an isolated `TT_LocalDataRoot`, and cached dependencies.

| Validation | Exit | Exact result |
|---|---:|---|
| Agent build | 0 | 0 warnings, 0 errors |
| Portable ownership suite | 0 | 41 passed, 0 failed, 0 skipped |
| Expanded portable/epoch/publication/coordinator/incarnation/GC/recovery selection | 0 | 234 passed, 0 failed, 0 skipped |
| Parent `git diff --check` | 0 | No whitespace errors; CRLF/LF advisories only |
| Agent `git diff --check` | 0 | No whitespace errors; CRLF/LF advisories only |

The independent run also used a fresh isolated synthetic root and did not access or modify existing indexes.

## 8. Source fingerprint verification

Final campaign fingerprints:

```text
D7B157EAC191343449E505EAE9B711FBDE3CB313C563FD5C402852B142B49CA9  src/TechToolbox.Agent/Retrieval/PortableStorageFixture.cs
AA4A8BC1F581D04707C87D2E76AFF98EEFD929978EA33EA29A5A70F077E96A73  src/TechToolbox.Agent/Tests/PortableStorageOwnershipTests.cs
ACDCE8D1DB302520C58D6EDB450F498E83773D514B01AD1CC9FE91423476F1E6  src/TechToolbox.Agent/Retrieval/PersistentDenseGenerationIndexStore.cs
4B98A9981FDDBEF7F4C7DDFCEB332032AD2A07B0E9B1A6CC257EEDF01C55207C  src/TechToolbox.Agent/Retrieval/PersistentLexicalGenerationIndexStore.cs
ACD1D3AABCF0742652F61F1195F6F2C20CAA66AACA171F04FE082E23C71D82A9  src/TechToolbox.Agent/Retrieval/DenseGenerationPhysicalCodec.cs
0C1F1A29F66D47B11DC14E9719CB4E4B2C18BE004AA405B6453D627265E8B329  src/TechToolbox.Agent/Retrieval/LexicalGenerationPhysicalCodec.cs
D297DD572CCBA8AF8E40DB922F69E4EA3326EF12A519917FDBA17CC3E288D231  src/TechToolbox.Agent/Tests/GenerationIncarnationTests.cs
08075F1741A7AA32BFF263B8E80DD2022EC2BD1D3D9DC006F76E235A08F87F33  src/TechToolbox.Agent/Tests/CompositeSourceIndexCoordinatorTests.cs
6893ED30362F01374E3C6C601D8858D30283069F6F340EC27744EA220612894F  src/TechToolbox.Agent/Tests/GovernedGenerationGcTests.cs
```

All five protected native-gate working-tree fingerprints matched the prior governance record:

```text
FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808  src/TechToolbox.Agent/Tests/D05IncrementANativeTests.cs
78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2  src/TechToolbox.Agent/Tests/D05NativeExecutionGate.cs
B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338  src/TechToolbox.Agent/Tests/D05NativeExecutionGateTests.cs
A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C  src/TechToolbox.Agent/Tests/D05NativeProbe.cs
51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133  src/TechToolbox.Agent/Tests/D05WindowsNativeFeasibilityTests.cs
```

## 9. Repository preservation

The campaign preserved the Agent and parent HEAD values and both staged indexes remained empty.

Unrelated dirty Agent files and parent architecture files were left unchanged. The campaign-specific source/test files are working-tree additions in the Agent repository; no staging was performed. Existing owner modifications, including protected/native and Epoch harness files, were not reverted.

The [identity repair closeout](./IA-0002-D05-P2-portable-storage-identity-contract-repair-closeout-20261231.md) and the historical governing reports remain additive and unchanged.

## 10. Milestone readiness

The synthetic foundation is ready for a scoped milestone commit as non-destructive portable-storage work, because:

- F1 exact ordinal identity is repaired and independently exercised.
- F2 allocation intent ordering is repaired and pass-with-limitations for process crashes.
- Dense/lexical shared incarnations and conflicting identities are covered.
- Restart, replay, ABA, route, and cross-process behavior remain fail-closed or idempotent as previously reviewed.
- Existing indexing/retrieval and GC refusal boundaries remain unchanged.
- Independent build and expanded test validation are green.
- No repository index or protected native file was altered.

Recommended Agent commit scope, excluding staging and commits in this campaign:

- `Retrieval/PortableStorageEvidence.cs`
- `Retrieval/PortableStorageFixture.cs`
- `Retrieval/PortableStoragePlanning.cs`
- `Tests/PortableStorageOwnershipTests.cs`
- the campaign-specific `Tests/EpochB5Harness/Program.cs` changes needed by portable and cross-process tests

Recommended parent commit scope:

- the four governed portable-storage reports and this final independent certification
- only campaign-specific closeout/architecture evidence; exclude unrelated dirty owner files

The exact commit recommendation is **non-destructive milestone only**. Do not include native-gate, GC activation, existing-index, migration, route, or enrollment changes.

## 11. Remaining limitations

- Synthetic fixture only; no production portable reader/writer or route selector.
- Cooperative Windows locks only; no hostile same-user, arbitrary writer, or stable-handle qualification.
- Managed process crash only; no OS-crash/power-loss certification.
- Pending allocation evidence blocks and requires separate repair/abandon governance.
- No external anchor proves or detects every coherent rewind or restoration.
- No native object/handle, ACL, reparse, hard-link, redirected-storage, or cross-device qualification.
- Production enrollment, migration, positive GC reservation, native effect, P2, and Stage 2 remain deferred.

## 12. Sol Medium commit handoff

Before any future commit operation, independently stage only the scoped files listed above and preserve the existing unstaged/unrelated owner changes. Sol should verify the exact final fingerprints, rerun the focused and expanded offline selections after staging, and confirm the Agent gitlink and both staged indexes before any commit action.

No commit was made in this certification. No production activation or destructive action was authorized.
