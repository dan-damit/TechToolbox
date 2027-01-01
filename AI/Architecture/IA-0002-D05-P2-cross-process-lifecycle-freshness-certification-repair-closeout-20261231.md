# IA-0002 D05: metadata coordination certification repair

**Engineering disposition:** Luna F1 contained by explicit refusal. Production coordinated mode remains unavailable. This is a repair closeout, not independent certification or authorization to enroll a root.

## Finding and decision

[Luna's F1](./IA-0002-D05-P2-cross-process-lifecycle-freshness-independent-certification-20261231.md#L110) identified two paths to an unchanged authenticated head: the older manifest and attempt store takes `store.lock` but never advances the head; the older ledger store takes only `ledger.lock` and can publish while the same manifest mutex is held. The head's last-record digest does not bind the remainder of the population. Taking both locks would at best serialize a scan with old writers. It would not force old writes between scans to advance the head. More scans or hashes cannot prove that a change did not occur and then revert.

The current deployment has no independently enforced writer-version boundary. Neither a file marker nor the current-user trust key can prevent a downlevel same-user process from opening an ordinary writable store. The repair therefore withdraws production admission to the coordinated protocol rather than claiming mixed-version support. No runtime setting or on-disk marker authorizes enrollment.

## Enforced behavior

| Surface | Behavior after repair |
|---|---|
| Production recognized layout with none of the metadata markers | Ordinary unconfigured indexing and recovery continue via existing store semantics. Metadata capture returns `Unconfigured`, not a stamp. |
| Production recognized layout with any binding, head, or head-stage marker | Metadata observe/capture returns `WriterExclusionUnavailable` (`METADATA_PUBLICATION_WRITER_EXCLUSION_UNAVAILABLE`) with no stamp, ownership, or ledger snapshot. Marker contents, an apparently clean head, and the supplied previous stamp cannot waive the refusal. |
| Current production manifest CAS, attempt save, normal/recovery attempt CAS, ledger intent and transition | Refuse configured access at the store boundary before choosing the source fence. An in-flight legacy-mode call still rechecks markers under its relevant legacy mutex before writing. Correlated canonical publication and prepared-head resolution retain their existing explicit configured-mode refusal. |
| Existing advisory read-only paths | Not a source of authority; unlocked record readers and diagnostic inventory retain their previous semantics. Lock-taking manifest reads reject entry to configured mode with production authority. |
| Synthetic coordinated protocol | The internal test-authority constructor remains the only path able to acquire the coordinated lease or encode genesis; this is not selectable by a product setting or stored key contents. The same fixture protocol retains `S -> M -> ledger.lock` for ledger writers and dirty/clean publication, known-stale classification, and interrupted-state refusal. |
| Downlevel binaries | Not constrained by the new code. Their mutations can remain undetectable by the cooperative protocol. Production issues no authoritative metadata stamp, whether or not a legacy writer is present. |

The [boundary](../../src/TechToolbox.Agent/Retrieval/SourceIndexMetadataPublication.cs) checks admission both at mode selection and at direct lease acquisition. The existing [production composition](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs) continues to construct current-user authority, which cannot take the fixture route. The [manifest/attempt store](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexManifestStore.cs) and [ledger store](../../src/TechToolbox.Agent/Retrieval/SemanticIdentityResolutionLedgerStore.cs) share the same rule. No new locks, files, changes to on-disk formats, cleanup-to-clean behavior, or automatic repair were introduced.

If all markers vanish, ordinary legacy operations may still be selected; no authoritative stamp can result. If markers persist across restart, configured production still refuses without authenticating or rewriting them. These are admission guarantees, not a claim that older code cannot alter disk state. Enrollment would require controlled binaries and identities, quiescent drain and verified sole-writer exclusion, pinned storage identities and an independent rollback/restore boundary. Do not create or remove markers to enable production use.

## Validation

The [mixed-process regression](../../src/TechToolbox.Agent/Tests/SourceIndexMetadataPublicationTests.cs) prepares valid successor records through unconfigured stores. A managed child then reproduces the old publication edges: ledger replace with only the ledger leaf lock while the parent holds the manifest mutex; manifest replacement and attempt transition under the manifest mutex without updating the head. The child models the relevant baseline lock/write behavior; this is not a historical binary or native experiment. The negative control proves the cooperative fixture reports the same `Current` stamp even though all three record populations changed. The repaired production observer and composition refuse with no stamp or snapshot before, during and after that interleaving; all six supported production writer entry points also refuse.

Additional targeted cases cover binding-only, head-only, and head-stage-only refusal without creating a lock, plus cancelling a contended capture and successfully publishing afterward. The existing selection covers competing current-version processes, coherent fixture capture, CAS and duplicates, incomplete inventory, known stale/regressed heads, missing locks, dirty publication, managed process termination/restart, historical ledger recovery, generation incarnation, lifetime revalidation and governed GC refusals. This selection does not exhaust fault injection at every replacement phase or exercise the actual contention timeout.

Windows, .NET SDK `10.0.405`, `net10.0`, xUnit v2/VSTest. From the parent root, using cached dependencies and an isolated temporary data root:

```powershell
$env:TT_LocalDataRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('tt-metadata-repair-' + [guid]::NewGuid().ToString('N'))
$filter = 'FullyQualifiedName~SourceIndexMetadataPublicationTests&FullyQualifiedName!~ChildProcessOnly|FullyQualifiedName~PersistentAttemptCompareExchangeTests|FullyQualifiedName~SemanticIdentityResolutionLedgerStoreTests|FullyQualifiedName~SourceIndexRecoveryIdentityResolutionTests|FullyQualifiedName~GovernedGenerationGcTests|FullyQualifiedName~SemanticIndexMaintenanceRunnerTests.DryRunPersistsIncompleteInventory|FullyQualifiedName~SourceIndexGenerationInventoryTests.MissingAttemptGeneration|FullyQualifiedName~GenerationIncarnationTests.DifferentIncarnationAlreadyPresent|FullyQualifiedName~GenerationLifetimeCoordinationTests.RetrievalRevalidatesPublication'
dotnet test src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj --no-restore -p:NuGetAudit=false --framework net10.0 --filter $filter
dotnet build src\TechToolbox.Agent\TechToolbox.Agent.csproj --no-restore -p:NuGetAudit=false --framework net10.0
```

- Tests: exit **0**, **94 passed, 0 failed, 0 skipped**. The helper is excluded from the outer filter and selected by subprocess `dotnet vstest`. Test compilation emitted **220 warning lines** in unchanged test sources (platform, compiler, and xUnit analyzers); none in the changed test file.
- Production build: exit **0**, **0 warnings, 0 errors**.
- The temporary data root was removed. No restore, intentional network access, protected native test, or consequential GC operation was performed.

## Dispositions and remaining gates

| Luna item | Engineering disposition |
|---|---|
| F1: uncoordinated legacy writer | **Contained by enforced production refusal.** Configured mixed-version deployment is unsupported, not qualified or enabled. Dynamic negative control and refusal regression added. |
| R1: metadata-only scope | **Deferred, unchanged.** Physical generation, canonical heads, handoff, releases, policy and retention are not enrolled. |
| R2: no rollback or storage qualification | **Deferred, unchanged.** A checksum or a MAC of a valid head does not prove writer exclusion, root identity, population history, or power-loss durability. |
| R3: incomplete fault matrix | **Partially covered.** Mixed-process and cancellation cases added; existing process-death evidence remains managed-only. Full power-loss and storage qualification are outside scope. |

Positive GC reservations remain disabled. The planner, durable admission and worker gates are unchanged; no production record, permit, or effect authority is derived from a fixture stamp. Native quarantine/deletion, purge, P2 and Stage 2 remain unauthorized.

## Source and repository preservation

Parent HEAD `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc`; Agent HEAD and parent gitlink `d473d19d914057e70f5ca0e3b8ef09434306becb`. Both indexes were empty before and after. The 47-entry certified baseline plus GC-CERT-04 overlay still matches **46/47** paths; the sole mismatch remains the already-declared previous [production composition](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs) delta, unchanged in this repair. All five protected native-test hashes match. Campaign-scoped `git diff --check` passed with CRLF conversion notices. No unrelated owner changes or previous reports were edited; nothing was staged, committed, reset, cleaned, stashed or pushed.

SHA-256 of reviewed working-tree bytes (relative paths start at the parent root):

```text
71D86BBEFFCC5E09F4284C59F4045403802669FB72D55B362EDDED6F36E8C6C0  src\TechToolbox.Agent\Retrieval\CanonicalPublicationTrustAuthority.cs
F425DEEBD098074C5012CF0D3C517A5DC4C2C9A029FA085E7D8E210E169DB2F1  src\TechToolbox.Agent\Retrieval\PersistentSourceIndexManifestStore.cs
70F35F51E5419E54825F4B47556A782025502F82CFCB5F4F35A06BBCBFA7F7DD  src\TechToolbox.Agent\Retrieval\SemanticIdentityResolutionLedgerStore.cs
DFCE59968C9F26E65168B90777867071F79CA532C84B91CAAF91D5B583827106  src\TechToolbox.Agent\Retrieval\SourceIndexMetadataPublication.cs
D34C938822287185429741AB6B4849A690E8D489CEF51B98705094BEE45192A0  src\TechToolbox.Agent\Tests\SourceIndexMetadataPublicationTests.cs
0C0734A344C649D1D0F7F77636F1BB0F6FE6D5426E4BB880994D7781343DF65E  src\TechToolbox.Agent\Retrieval\ProductionSourceIndexLifecycle.cs
2FBAC6AE1F85B934B8B5F149F80205CA95A7523B574988EC09FCE7E1FEEAD0C7  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md
D34002A0B541AB5DF85CAB48578AB5115ED4D75DE7CEA972AE470D3EF9EB3712  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-engineering-closeout-20261231.md
2DE0205E34932F19CFFE494A922A9CEE741C359E4E4D938EC5C03C8249C14A7F  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-independent-certification-20261231.md
7512C6989E033587097EB2171420E2082368CF8DAB77053102325B16F1C93104  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

## Independent Luna High delta-certification handoff

1. Recompute the fingerprints and verify the previous certified overlay. Review the delta against the exact source fingerprints in the prior certification, not only against the Agent gitlink.
2. Trace all production constructions and the lowest coordinated lease/genesis entry points. Verify markers cannot select fixture authority, and both store boundaries refuse configured writes without falling back to legacy. Check that advisory paths still cannot create a stamp.
3. Repeat the offline build and tests in a fresh synthetic root. Examine both the unchanged-stamp negative control and the actual production refusal, including ledger writes concurrent with an M holder. Confirm unconfigured writes and the cooperative dirty/restart regression still pass.
4. Certify, if warranted, F1 containment by refusal only. Do not infer mixed-version enrollment, global freshness, power-loss behavior, rollback immunity, or GC authority.
