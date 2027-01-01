# IA-0002 D05: cross-process lifecycle freshness independent certification

**Reviewer:** Luna High
**Date:** 2026-12-31
**Disposition:** **REPAIR_REQUIRED** for any configured deployment that could overlap an older writer; **PASS_WITH_LIMITATIONS** for the exercised, single-version, cooperative metadata-writer fixture only.
**Effect status:** No positive reservation, physical GC effect, native experiment, or P2/Stage 2 execution is certified or authorized.

## 1. Executive determination

The current source implementation correctly serializes its participating manifest, attempt, and ledger writers around one authenticated dirty/clean head. Its selected offline tests pass, its production Agent build succeeds, and the observed planner/store/worker paths still refuse GC authority.

I cannot certify the configured protocol as closed against an older process. This is a confirmed writer-version bypass, not a theoretical power-loss concern:

1. The Agent at the stated baseline `d473d19d914057e70f5ca0e3b8ef09434306becb` has manifest and attempt writers that use `store.lock` but do not publish the metadata head. Once such a process releases the shared lock, its writes leave the authenticated stamp unchanged.
2. Its ledger writer takes `ledger.lock`, not the new manifest mutex M. The new capture holds M but neither acquires `ledger.lock` nor otherwise detects this writer. A baseline ledger write can therefore occur during a capture without changing the head.
3. The new code has no writer-version admission, exclusive deployment control, or enrollment/drain mechanism. Presence of binding/head markers selects the new behavior only in the new binary; it does not constrain an already-running old binary.

Consequently, a previously observed stamp can still compare as `Current` after baseline manifest/attempt writes, and a capture can race a baseline ledger write. The task and governing architecture require proving that old writers are drained or excluded before enrollment. That operational requirement is not enforced by this implementation. Keep positive reservation disabled; do not treat the metadata capture or stamp as GC freshness authority.

This finding does **not** demonstrate an enabled deletion path. The governed planner reports `GC_RESERVATION_FENCE_UNAVAILABLE`; the durable operation store refuses GC creation/transitions and the worker refuses before claim. No production enrollment or positive reservation was exercised.

## 2. Exact reviewed state and evidence integrity

| Item | Observed value |
|---|---|
| Parent `HEAD` | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent `HEAD` | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent Agent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` (matches Agent `HEAD`) |
| Parent staged index | Empty |
| Agent staged index | Empty |
| Runtime | Windows, .NET SDK `10.0.405`, `net10.0`, xUnit v2/VSTest |

The tested source is the Agent **working tree**, not the Agent `HEAD` alone. The six campaign production/test inputs and prior reports were independently hashed below. The certified 47-entry GC-CERT-04 overlay recheck matched **46/47** entries. The sole mismatch is the intended `ProductionSourceIndexLifecycle.cs` composition addition; all 46 other overlay inputs matched. The five protected native-test gate files matched their certified hashes. No protected native test was selected.

The parent and Agent worktrees contain broader owner changes and untracked files. They were not staged, reverted, committed, reset, cleaned, stashed, or pushed. Only the read-only review and this additive report were performed in this certification campaign.

### Governing and prior evidence hashes

```text
2FBAC6AE1F85B934B8B5F149F80205CA95A7523B574988EC09FCE7E1FEEAD0C7  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md
D34002A0B541AB5DF85CAB48578AB5115ED4D75DE7CEA972AE470D3EF9EB3712  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-engineering-closeout-20261231.md
8A709EF22F6F6B7335145A6714860A56539F28FE6B252FC2F36DC6BCFB7E969A  AI\Architecture\IA-0002-D05-P2-production-integration-architecture.md
154128F7A85905F34C46E817A81704B3995EB1D73D25DE1F52152067E09BF2E4  AI\Architecture\IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md
6AE28A40D4C7D4B1CE6E7E537D47372E8675533CF72C6CC8E9953149BDA78406  AI\Architecture\IA-0002-D05-P2-production-integration-gc-cert-04-independent-delta-certification-20261231.md
6ABD1830E80308B02520BB0FA7F9CDA1D6DE65748BF217BADB062C8852E49FE9  AI\Architecture\IA-0002-D05-P2-production-integration-gc-cert-04-repair-closeout-20261231.md
B9990EAEEA9E736B7BBC8489BF7996B1ED78D4A49FD00BFBB76B29FD7AD7EFDA  AI\Architecture\IA-0002-D05-P2-production-integration-full-recertification-20261231.md
0DDF7D938AA54FA0FD23A77C0635D009A3C0CE158A8F8373316CCE1FFDF72BE7  AI\Architecture\IA-0002-D05-P2-production-integration-independent-certification-20261231.md
ABD736E205D3ED7C68037A38A7A44DB0D9C6AD0EB4E2A21E9FEEB06BCF32FAEA  AI\Architecture\IA-0002-D05-P2-production-integration-repair-source-sha256.txt
6D76B2C8CE045A0EAF018A22F45FE407378FC80D6CDAC58047D9C77051BCF1A6  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

### Reviewed campaign input fingerprints

```text
792FC1B01A9D776A7E7DDA9341EBFA91ED9C5878BF367430750D23DF8A70B22E  src\TechToolbox.Agent\Retrieval\CanonicalPublicationTrustAuthority.cs
ED6C5A0BC2CE9CB4148DA3A67CCEC9B0634A139386D24E3289AE7B91256C77D6  src\TechToolbox.Agent\Retrieval\PersistentSourceIndexManifestStore.cs
0C0734A344C649D1D0F7F77636F1BB0F6FE6D5426E4BB880994D7781343DF65E  src\TechToolbox.Agent\Retrieval\ProductionSourceIndexLifecycle.cs
0286BAD2B2B3E0B7423E242A7C44052FEB09F6BE37F14ED863D3ED5CF5951A62  src\TechToolbox.Agent\Retrieval\SemanticIdentityResolutionLedgerStore.cs
792940FD21B0BDA379AE33F9D16069394362ADC5626FACF5F6CF4F3224534030  src\TechToolbox.Agent\Retrieval\SourceIndexMetadataPublication.cs
462A55007F47F19C047380E2F24BF4105304789408870239FFE827DC82A8C8A4  src\TechToolbox.Agent\Tests\SourceIndexMetadataPublicationTests.cs
```

Protected gate hashes, all matching the independently recorded overlay:

```text
FF85218623A618331E2CDE6E645395D2AC9539D592DD1DD01BA16D89A8D4C808  src\TechToolbox.Agent\Tests\D05IncrementANativeTests.cs
78FDCCE2B9E39396BC7FE971D0DBAD2D0196DB9DC852DBDF975A1ED8CAA0D3E2  src\TechToolbox.Agent\Tests\D05NativeExecutionGate.cs
B3E7277B188379DE2BB79BF57E5BB75E5F7AC02E6BC9CB3217E1610F69A80338  src\TechToolbox.Agent\Tests\D05NativeExecutionGateTests.cs
A9DABECE1CFE311AFAF4520D4621544350DA07D4054ADE8D2720943E0C53E09C  src\TechToolbox.Agent\Tests\D05NativeProbe.cs
51F02FFA1A66A6196394C7EF899E630DDDB6785A559A0C12CE2C2DC250C82133  src\TechToolbox.Agent\Tests\D05WindowsNativeFeasibilityTests.cs
```

## 3. Architecture conformance and publication semantics

### Implemented for cooperating current-version writers

- The fixed-layout binding names the semantic manifest and ledger roots. A separate purpose is derived from the existing current-user authority for the lifecycle head; canonical-head signing retains its prior purpose.
- Coordinated stores open the provisioned `SourceIndex\manifests\store.lock` mutex M with `FileShare.None` and do not create it in coordinated mode. Ledger writers use `S -> M -> ledger.lock`; manifest/attempt writers use `S -> M`. The scoped capture takes M and does not acquire generation locks.
- The writer installs authenticated `Publishing(n+1)` before creating the record stage or replacing the record. After durable record write and exact-byte digest verification, it installs authenticated `Clean(n+1)`. Local record replacement is the evidence visibility point; clean-head replacement is the writer's completion/linearization point. A dirty head is not a usable clean version.
- A crash before dirty-head replacement leaves the prior record state; an incomplete head stage, dirty head, unexplained record stage, last-record mismatch, or missing required lock fails closed. There is no cleanup-to-clean `finally`, replay, or reset.
- For one-version cooperating writers, a competing process waits on M; after release it sees either a newer clean head or unresolved dirty evidence. The cross-process lock and process-death tests exercise representative cases.
- `CaptureAsync` holds M while enumerating the ordinary manifest, attempt and ledger populations. It rejects unexpected entries, malformed records, missing required inventory roots/ledger lock, and incomplete ownership. It returns records only with a current head under that held lease. The standalone observer alone is not a full evidence census.

### Boundaries not established

- The head binds the most recently changed record and the previous head digest. It is not a persistent append-only history of every prior record mutation, and it has no independent anti-rollback anchor. A fresh observer accepts an authenticated state without proving an older, externally restored history never existed. The closeout discloses this.
- Binding uses canonicalized path strings, not stable native storage-object identities. Reparse ancestors are rejected, but there is no qualified root/file identity, sole-writer OS policy, or proof against arbitrary disk edits.
- Store records have existing checksum/integrity validation; only the last changed record's exact raw digest is bound into the head. Historical record authentication against a trusted chain is not provided.
- No production enrollment/provisioner or recovery resolver exists. A configured fixture is synthetic. Production roots remain unconfigured unless an independently controlled enrollment occurs.
- The coherent metadata capture is an internal method and no planner, reservation store, worker, or GC freshness interface consumes it. There is no complete lifecycle stamp: generation publication/retention, handoff receipts, protected heads, policy, release, and physical state are not included.

## 4. Writer participation matrix

| Path | Classification | Evidence and limits |
|---|---|---|
| Current-version ordinary manifest create/replace | **COORDINATED** when metadata markers are present | `TryPublishAsync` chooses the configured source fence, acquires M, checks local revision/state, and uses the versioned atomic writer. |
| Current-version attempt creation/save | **COORDINATED** when configured | `SaveAttemptAsync` checks lineage/phase under M; an identical attempt is a no-op. |
| Current-version attempt CAS and recovery CAS | **COORDINATED** when configured | Both route through the same CAS core and versioned write; incompatible/missing evidence does not write. |
| Current-version ledger intent and CAS transitions | **COORDINATED** when configured | Both acquire source fence, M and leaf lock; transition re-reads the current action and checks revision/state/binding. |
| Correlated canonical publication and prepared-head resolution | **INTENTIONALLY REFUSED** when configured | `PersistentSourceIndexManifestStore` checks configuration and throws `METADATA_PUBLICATION_CANONICAL_WRITER_UNAVAILABLE`; unconfigured legacy behavior remains. |
| Recovery/reconciliation attempt writes through manifest store | **COORDINATED** when configured | Normal/recovery attempt APIs route through the same manifest-store writer core. |
| Source tombstone/deleted manifest publication | **COORDINATED** when configured | Manifest state changes route through `TryPublishAsync`; physical cleanup is not part of this metadata contract. |
| Rebuild/resume/coordinator manifest and attempt writes | **COORDINATED** when configured | They use the injected persistent manifest-store interfaces. Physical dense/lexical generation writes are not enrolled. |
| Handoff receipt, separate canonical-head, release/policy and retention writers | **INTENTIONALLY OUT OF SCOPE / BLOCKED** | Not versioned by this head; cannot be included in lifecycle freshness claims. No discovered production direct canonical-head writer bypasses the current refusal path, but other evidence stores remain outside the domain. |
| Dense/lexical generation publication, repair and physical deletion | **INTENTIONALLY OUT OF SCOPE** | No M/head/lifetime composition in these stores. This is acknowledged and GC remains disabled. |
| Baseline/older manifest and attempt writers | **UNCOORDINATED DEFECT** | They share the physical `store.lock`, so they serialize with M, but do not advance the metadata head. A later observer can therefore accept an unchanged stamp after the old writer changed a record. |
| Baseline/older ledger writers | **UNCOORDINATED DEFECT** | Baseline `CreateIntentAsync`/`CompareExchangeAsync` take only `ledger.lock` after S. They can bypass M entirely; `CaptureAsync` does not hold `ledger.lock`. |
| Advisory single-record readers and legacy diagnostics | **NOT AUTHORITATIVE / NOT EVALUATED AS CUTS** | Existing reads may be atomic at record level, but do not bind their result to the metadata stamp. They cannot serve as a stable GC cut. |

### Confirmed defect F1: no old-writer exclusion or version enforcement

**Locations:** [capture](../../src/TechToolbox.Agent/Retrieval/SourceIndexMetadataPublication.cs#L116), [current ledger lock](../../src/TechToolbox.Agent/Retrieval/SemanticIdentityResolutionLedgerStore.cs#L92), [current manifest lock selection](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexManifestStore.cs#L589), [production composition](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs#L60). Baseline writer evidence was checked directly from Agent `HEAD` (`d473d19...`): old ledger `CreateIntentAsync` and `CompareExchangeAsync` call `Lock(token)`; that lock opens `ledger.lock` using `OpenOrCreate` and does not acquire M or publish a metadata head. Baseline manifest/attempt methods use `store.lock` but have no head protocol.

- **Invariant violated:** every relevant enrolled metadata mutation advances the same version or refuses.
- **Static reproduction:** with a configured tree, let an older Agent instance use the same roots. An old manifest/attempt write serializes on M but completes without changing the authenticated head; `ObserveAsync(oldStamp)` then sees the same head and can report `Current`. An old ledger write needs only `ledger.lock`, which a current `CaptureAsync` does not acquire; it can mutate while capture holds M and leave the head unchanged.
- **Consequence:** configured metadata version/capture is not an authoritative freshness contract in a mixed-version deployment. This is not a GC mutation bypass in the reviewed current code, because no GC caller consumes the stamp and all consequential GC gates remain refusing.
- **Repair required before enrollment/use:** enforce a quiescent writer-version boundary (drain and prevent older binaries/other writers from reopening the root) or introduce enforceable write capabilities/sole-writer deployment controls. Merely adding `ledger.lock` to capture is insufficient: it can serialize the scan but cannot make an old write advance the authenticated version. Add a two-process regression using an older/bypass writer proving both manifest and ledger mutations cannot yield `Current` under a prior stamp. If deployment exclusion cannot be proven, preserve disabled reservation.
- **Execution evidence:** the bypass is established statically from the checked-in baseline writer and current lock paths. A separate old-binary process test was not run; no previous Agent binary was launched.

## 5. Crash, concurrency, and negative-case assessment

| Case | Result |
|---|---|
| Current writer under competing M holder, separate process | **TESTED**; ledger child waits, no record appears before lock release, then its publication stales the prior stamp. |
| Current process terminated after dirty head | **TESTED** as managed child termination; mutex is released, observer returns `RecoveryRequired`, subsequent writer refuses. This is not power-loss evidence. |
| Evidence replaced, but a stray stage prevents clean | **TESTED**; write throws, restart remains `RecoveryRequired`. |
| Required mutex missing; last changed record tampered | **TESTED**; writes refuse on missing mutex; changed latest bytes classify conflict. |
| Authenticated older head compared to a known newer stamp | **TESTED**; known revision regression conflicts. No external monotonic anchor is claimed. |
| Duplicate attempt save and exact CAS | **TESTED**; duplicate is no-op and stale attempt CAS conflicts. |
| Clean head with corrupt metadata inventory | **TESTED**; coherent capture returns Conflict without records. |
| Unsupported correlated writer | **TESTED**; refuses rather than writing around the boundary. |
| Cancellation, lock timeout, root replacement, same-revision head fork, arbitrary historical-record rewrite with a recomputed envelope, and old-binary writer race | **NOT DYNAMICALLY TESTED**. Some fail-closed behavior is statically evident; old-writer coexistence is the confirmed F1 defect. |
| Native mutation, actual quarantine/deletion/purge, process power failure, rollback-resistant restore, and production enrollment | **BLOCKED / NOT AUTHORIZED**; not executed. |

Lock-order review found no cycle among participating current writers and `CaptureAsync`: writers take S before M, ledger writers then take L, while capture takes only M and does not call readers that reacquire S/M. The legacy ledger writer is not ordered by M, which is F1, not a deadlock. Bounded M acquisition handles recognized Windows sharing/lock errors and cancellation. Inventory scan duration under M is not bounded by that acquisition timeout; this is a scalability/availability limitation, not a safety claim.

## 6. Production composition and GC execution barriers

- `ProductionSourceIndexLifecycleConfiguration.CreateManifestStore` uses the production manifest root and current-user authority. Ledger composition uses `Runtime\SemanticIdentityResolution\ledger`; the fixed path derivation aligns it with the manifest-derived metadata domain for the standard root.
- Current store constructors select coordinated mode only when binding/head/stage markers exist. Otherwise they retain legacy behavior. Configuration switching during a writer call is checked/refused in the manifest and ledger lock paths. There is no production enrollment command, startup version handshake, or recovery publisher.
- Public API surface is unchanged by the six campaign files: the new coordinator, observation, capture, and authority argument are internal; the existing manifest store constructor and lifecycle configuration public members remain.
- The metadata code does not alter GC planner admission. The planner maps missing fence authority to `GC_RESERVATION_FENCE_UNAVAILABLE`; the durable operation store refuses GC pending creation and transitions, and the worker refuses before claim. The 89-test selection retained the governed GC fail-closed regressions.
- The five protected native-gate files are unchanged and were not run. No deletion, quarantine, native feasibility call, package restore/acquisition, intentional network access, P2 activation, or Stage 2 action occurred.

## 7. Independent offline validation

Command environment: Windows, SDK `10.0.405`, `net10.0`, xUnit v2/VSTest. Dependencies were already restored; `--no-restore` was used. `TT_LocalDataRoot` was assigned a unique temporary path and removed after the run.

```powershell
$env:TT_LocalDataRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-luna-cert-' + [guid]::NewGuid().ToString('N'))
$filter = 'FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~PersistentAttemptCompareExchangeTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.DryRunPersistsIncompleteInventory|FullyQualifiedName~SourceIndexGenerationInventoryTests.MissingAttemptGeneration|FullyQualifiedName~GenerationIncarnationTests.DifferentIncarnationAlreadyPresent|FullyQualifiedName~GenerationLifetimeCoordinationTests.RetrievalRevalidatesPublication'
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --filter $filter
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0
```

**Test command:** exit code 0; **89 passed, 0 failed, 0 skipped**. No warnings were emitted by this test invocation. `ChildProcessOnly` is excluded from the parent count; selected cross-process tests invoke that helper through `dotnet vstest` on the built test assembly.

**Production build:** exit code 0; succeeded with **0 warnings, 0 errors**.

This is a targeted suite, not the entire Agent test suite. It includes the metadata publication tests, attempt CAS, ledger-store and historical identity-resolution classes, cross-process cases, governed GC refusal, incomplete dry-run/inventory, generation-incarnation, and query-lifetime regressions. No effect-capable or protected native suite was selected.

## 8. Consolidated defect ledger and disposition

| ID | Classification | Severity / effect | Required action |
|---|---|---|---|
| F1 | **CONFIRMED: uncoordinated legacy writer** | Blocks configured-mode certification in mixed-version roots. Does not currently enable GC execution. | Enforce writer-version admission/drain/sole-writer control before enrollment; add separate-process bypass regression; otherwise keep reservation unavailable. |
| R1 | **LIMITATION: metadata-only domain** | Dense/lexical, handoff, retention, protected-head and policy changes do not advance this head. | Do not call it a GC lifecycle stamp; separately implement and certify full writer and reader coverage before any reservation. |
| R2 | **LIMITATION: no anti-rollback/storage qualification** | Restored valid head/tree and external edits cannot be excluded by this managed protocol alone. | Require approved enrollment, deployment trust, storage qualification and rollback/recovery plan. |
| R3 | **VALIDATION GAP: fault matrix incomplete** | No process death at each head/evidence boundary; no timeout/cancellation or legacy-writer process test. | Add inert, isolated fault cases before considering further certification. Do not infer power-loss behavior. |

**Final certification disposition: REPAIR_REQUIRED** for configured deployment use with legacy writers or any claim that a stamp is authoritative across versions. The single-version cooperating writer protocol and tested fail-closed GC barriers receive **PASS_WITH_LIMITATIONS** only. No global lifecycle freshness, enrollment, native outcome, power-loss, reservation, or effect certification is granted.

## 9. Sol High repair handoff

1. Keep positive reservations disabled and leave the planner, durable store, and worker refusal gates intact.
2. Define an enforceable enrollment/version policy: stop and drain old Agent instances, prevent unapproved writers from reopening the root, verify the provisioned lock/binding/head roots, and refuse activation if that sole-writer condition cannot be demonstrated.
3. Add a separate-process regression with an old/bypass writer. At minimum demonstrate that prior stamps cannot remain `Current` after an old manifest write and that a ledger writer cannot alter evidence during authoritative capture. Prefer capability-based writer refusal over attempting to infer process version from file state.
4. Independently assess whether historical metadata needs a durable authenticated change chain or trusted anchor; do not treat the one-record head digest as authentication of the entire metadata population.
5. Complete coverage of canonical/handoff/release/policy and physical-generation publishers/readers only under separate implementation authority. Re-run the safe offline tests/build, regenerate fingerprints, and request a new independent certification.
6. Do not execute native feasibility, quarantine, deletion, purge, P2, or Stage 2 without their separate explicit authorizations.
