# IA-0002-D05-P2 Governed Storage Ownership and Legacy-Writer Transition Architecture

Date: 20261231
Campaign: Astra High, read-only architecture
Status: **ARCHITECTURE PROPOSAL. Not independently certified. Not implemented. P2 / Stage 2 remain inactive and unauthorized.**

This document is additive. It extends, and does not edit, the freshness architecture and its closeout/certification chain:

- [freshness architecture](./IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md)
- [engineering closeout](./IA-0002-D05-P2-cross-process-lifecycle-freshness-engineering-closeout-20261231.md)
- [independent certification (REPAIR_REQUIRED, F1/R1-R3)](./IA-0002-D05-P2-cross-process-lifecycle-freshness-independent-certification-20261231.md)
- [certification-repair closeout](./IA-0002-D05-P2-cross-process-lifecycle-freshness-certification-repair-closeout-20261231.md)
- [post-repair recertification (PASS_WITH_LIMITATIONS, L1-L4)](./IA-0002-D05-P2-cross-process-lifecycle-freshness-post-repair-independent-recertification-20261231.md)
- [production-integration milestone closeout](./IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md)

Nothing here authorizes production or test changes, migration, cutover, a positive GC reservation, native experiments, network access, or any git staging/commit/reset/clean/stash/push. The architecture was derived from document review plus read-only code inspection; **no build, test, or runtime experiment was run for this document.** Statements about Windows ACL, handle, and Restart Manager behavior are design premises that require native qualification (section 11) and are labeled as such.

Item labels used throughout: **IMPLEMENTABLE NOW**, **REQUIRES SEPARATE AUTHORIZATION**, **BLOCKED**, **DEFERRED**. Guarantee labels in the race matrix: **EXCLUDED** (an OS-enforced mechanism makes the event impossible for the stated actor), **DETECTED** (observed after the fact, not prevented), **NOT COVERED**.

---

## 0. Decision summary

1. **Mixed-version failure is structural.** Every coordination artifact built so far (head, binding, stage marker, `store.lock` protocol) is advisory data inside the same user-writable namespace that legacy code already opens *by well-known path*, and legacy code never reads it. Adding more markers, versions, or handshakes inside that namespace cannot change this. The certification-repair refusal is the correct containment but it is containment, not enrollment.
2. **Recommended architecture: hybrid "relocate, seal, import, and anchor"** with no broker and no database in the first tranche:
   - **(A) Namespace relocation.** Governed storage lives in a new *governed root* whose path legacy code never constructs. GC's closed world is that root only.
   - **(B) Legacy-root sealing.** After a drain, the legacy root is made non-writable for the user principal with OS-enforced ACLs applied under the legacy locks. Legacy writers then fail closed at open time (`UnauthorizedAccessException`) rather than by cooperation.
   - **(C) Copy-import, never move.** The frozen legacy root is retained as evidence and as the rollback source.
   - **(D) Domain identity + ownership epoch + population-binding head + external anchor**, so a restored, swapped, or rolled-back root is detected rather than silently adopted.
   - **(E) Participation leases** (held-open files in the governed root) provide an OS-enforced drain barrier **for protocol-aware processes only**.
   - **(F)** The freshness architecture's G -> S -> M lock order and single-head linearization are reused inside the governed root.
   - **(G)** A storage-neutral governance contract, with an explicit SQLite mapping, keeps a later database migration possible without redesigning ownership.
3. **Trust boundary, stated plainly.** The realistic legacy writer is an older/dev TechToolbox Agent build loaded in another PowerShell host **by the same Windows user** (see section 1). The design **excludes** such writers with OS-level denial and relocation. It **detects, but does not exclude,** a deliberately hostile same-user actor (who owns the objects and can reset ACLs, and who can use the DPAPI key that authenticates heads). If hostile same-user writers are in scope, the only escalation is a separate service principal (Tier S, section 3), which is **DEFERRED and REQUIRES SEPARATE AUTHORIZATION**.
4. **Why no broker or DB now:** section 3 demonstrates that relocation plus sealing already provides the required guarantee for the non-malicious legacy-writer threat, and that a broker or DB alone would not have removed the legacy writers' ability to write the legacy files (a DB is not consulted by code that does not know it exists; a broker is bypassable by same-user direct file access unless the files are also ACL-protected, which is mechanism (B) anyway).
5. **GC stays blocked.** Nothing here enables positive reservation. It defines the precondition set under which a *future, separately authorized* campaign could.

---

## 1. Current-state assessment

### 1.1 Baseline

| Item | Value |
| --- | --- |
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD = parent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent worktree at review | dirty: `.gitignore`, `TechToolbox.psd1`, `src/TechToolbox.Agent` (modified), plus untracked IA-0002-D05-P2 freshness documents (owner modifications; untouched) |
| Agent worktree at review | 47 status entries (owner modifications; untouched) |
| Evidence cited from prior chain | post-repair recertification: 94 tests passed, clean build (0 warnings/0 errors), offline, net10.0, SDK 10.0.405. **Not re-run here.** |
| Protected native-test files | not read for modification, not run, not touched |

### 1.2 Storage topology (observed in code)

- All semantic-index storage is under a user-writable root resolved by `SemanticIndexingArtifactPaths.GetPath` ([SemanticIndexingArtifactPaths.cs:180](../../src/TechToolbox.Agent/SemanticIndexing/SemanticIndexingArtifactPaths.cs)), which honors `TT_LocalDataRoot` and otherwise `%LOCALAPPDATA%`.
- The legacy layout is **hard-coded by name** in production composition: `SourceIndex\manifests|dense|lexical` ([ProductionSourceIndexLifecycle.cs:48](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs)); ledger at `Runtime\SemanticIdentityResolution\ledger` ([ProductionSourceIndexLifecycle.cs:86](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs)); terminal-handoff evidence at `Runtime\SourceIndexTerminalHandoff`; generation-lifetime locks at `<modality-root>\.generation-lifetime\<sha256>.lock` ([GenerationLifetimeCoordination.cs](../../src/TechToolbox.Agent/Retrieval/GenerationLifetimeCoordination.cs), `LockPath`).
- **Roots are not unified.** The operation root derives from `OperationPathResolver` ([OperationPathResolver.cs](../../src/TechToolbox.Agent/Operations/OperationPathResolver.cs)) and the canonical-head/trust root from `CanonicalPublicationTrustAuthority.ForCurrentUser()` ([CanonicalPublicationTrustAuthority.cs:33](../../src/TechToolbox.Agent/Retrieval/CanonicalPublicationTrustAuthority.cs)), which reads `SpecialFolder.LocalApplicationData` directly and does **not** honor `TT_LocalDataRoot`. Under a relocated data root the three authorities can disagree about what "the" root is. There is no single root descriptor.

### 1.3 Who the "legacy writers" are

- The Agent is loaded **in-process by PowerShell sessions**; `Private\AI\Resolve-TTAgentRuntimeAssemblyPath.ps1` picks the first existing of `AgentRuntime\...`, `src\TechToolbox.Agent\bin\Release\net10.0\publish\...`, `bin\Release\net10.0\...`, `bin\Debug\net10.0\...`. Multiple concurrent PowerShell hosts per user, each with a different module version or a dev build, is the **normal** case, not an edge case.
- Legacy writers therefore run as the **same principal**, cannot be assumed to read any new marker, and cannot be upgraded on a schedule the owner controls. They are non-malicious but uncooperative by construction.

### 1.4 Coordination mechanisms that exist today

| Mechanism | Where | What it actually provides | Limit |
| --- | --- | --- | --- |
| Manifest `store.lock` (`FileShare.None`) | [PersistentSourceIndexManifestStore.cs:613-617](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexManifestStore.cs) | Mutual exclusion among processes that open it | Enforced only against processes that open it; stage-then-`File.Move(overwrite:true)` at line 643 needs no cooperation from readers |
| Ledger `ledger.lock` | [SemanticIdentityResolutionLedgerStore.cs:94](../../src/TechToolbox.Agent/Retrieval/SemanticIdentityResolutionLedgerStore.cs) | Excludes ledger writers of the same build | Older ledger writers hold only this lock and never take M (certification F1) |
| Generation-lifetime locks | GenerationLifetimeCoordination | Shared use / exclusive maintenance per generation | Directory created by whoever arrives first; legacy code that predates it never takes it |
| Metadata head / binding / stage marker | [SourceIndexMetadataPublication.cs](../../src/TechToolbox.Agent/Retrieval/SourceIndexMetadataPublication.cs) (M path at line 31) | Authenticated last-change record under M | Covers manifests, attempts, ledger only; dense/lexical generations, handoff, retention not enrolled; head binds only the last record, not the population |
| Refusal containment | `WriterExclusionUnavailable` (line 19), `RequireFixtureAuthority` (line 75) | Production coordinated mode is withdrawn; any binding/head/stage marker refuses | Containment by refusal; fixture-only coordination; unconfigured roots keep legacy behavior |
| Epoch active-selector authority | [EpochActiveSelectorAuthority.cs](../../src/TechToolbox.Agent/SemanticIndexing/EpochActiveSelectorAuthority.cs) (`TransitionAsync` :914, `BootstrapAsync` :964, `ProbeFilesystem` :688) | CAS selector with authenticated payload, authority generation, receipts, lock, filesystem probe, 12 failure-injection points | **Consumed only by `EpochPromotionGovernance`/`EpochPromotionExecution` (and tests). Production SourceIndex readers and writers never consult it.** Production bootstrap is disabled (`ACTIVE_SELECTOR_PRODUCTION_BOOTSTRAP_DISABLED`, :971) |
| GC refusal chain | planner, durable store, worker; `EffectExecutionEnabled=false`, runner `allowLegacyExecution:false` | GC cannot execute | Containment |
| Head/selector authentication | DPAPI current-user key, HMAC-SHA256 | Integrity against parties without the key | The key is unprotectable by **any process of the same user** ([TerminalHandoffTrustAnchor.cs:113](../../src/TechToolbox.Agent/Retrieval/TerminalHandoffTrustAnchor.cs) `WindowsCurrentUserDpapi`); it is not a same-user authorization boundary |

### 1.5 Net state

Mixed-version safety holds **only because coordinated mode is refused in production**. Coordinated functionality is unavailable, enrollment is not implemented, and marker creation is not enrollment (recertification L1-L4). GC-CERT-04 is closed solely on refusal.

---

## 2. Root cause of the mixed-version authority failure

The failure is one design error repeated at four layers: **authority was expressed as data inside the namespace it was supposed to govern, and the only party that must obey it is the party that does not read it.**

1. **Namespace is the same.** Legacy and new code both address `SourceIndex\manifests`, `...\dense`, `...\lexical`, `Runtime\...\ledger` by literal path. A new protocol that lives there can be bypassed by the same path string.
2. **Exclusion is cooperative.** `FileShare.None` excludes only openers of that same file. A writer that never opens `store.lock` (ledger writers; any writer predating M) is unaffected. The repair closeout correctly stops pretending otherwise by refusing.
3. **No writer admission.** No property of the storage says "only protocol version >= N may write." Certification F1: "no writer-version admission or drain exists." A drain needs a population it can count, and the storage does not record its participants.
4. **Weak state binding.** The head carries the last changed record's before/after digest, not a digest of the population; no anti-rollback anchor exists outside replaceable data; no root object identity exists (R2). Restored, copied, swapped, or reparse-redirected roots cannot be distinguished from the original.
5. **Authentication is not authorization.** The DPAPI current-user key lets any same-user code, including legacy code, verify *and forge* heads. Signed data therefore proves "written by this user," not "written by an admitted writer."
6. **Parallel authority not joined.** The Epoch selector is a real versioned-root mechanism, but no production reader/writer consults it, so it cannot constrain legacy behavior.

Consequence: **enforcement has to come from a layer the legacy code cannot skip** - the path it opens and the OS access check on that path - not from a layer it can ignore.

---

## 3. Evaluated alternatives

"Excludes legacy writers?" is judged against the same-user non-malicious legacy writer defined in 1.3.

| # | Alternative | Excludes legacy writers at OS level? | Detects? | Key reason accepted/rejected |
| --- | --- | --- | --- | --- |
| 1 | **Filesystem locks only** (extend `store.lock`) | No. Exclusion only for openers of the lock | Partially | The freshness architecture's own premise; certified as insufficient (F1). **Rejected as sole mechanism; retained inside governed root.** |
| 2 | **Versioned roots** (new root path per version) | **Yes, by path**, provided the new root's path is never constructed by legacy code | Detects legacy attempts only if sealing is added | Strongest simple primitive: legacy code cannot write what it cannot name. Does not stop legacy writers from continuing to write the *old* root, which then diverges. **Accepted as component A, paired with B.** |
| 3 | **Immutable generation namespaces** (per-generation directories, write-once) | Only for generations, not for mutable metadata (manifests, ledger, attempts) | Yes for generation content | Useful within the governed root for dense/lexical content; does not solve mutable-metadata ownership. **Accepted as layout discipline inside the governed root.** |
| 4 | **Single-writer broker** (service owns all writes) | Only if storage ACLs also deny the user; else bypassable by direct file access | Yes (broker log) | Requires a service principal, install/upgrade surface, IPC, and availability story; the ACL that makes it enforceable is mechanism B. Not needed for the non-malicious threat. **DEFERRED as Tier S.** |
| 5 | **Explicit root ownership** (owner pin, domain id, owner epoch) | No on its own (advisory) | Yes (stale owner, swapped root) | Necessary for identity and anti-rollback; insufficient for exclusion. **Accepted as component D.** |
| 6 | **Storage epochs** (existing Epoch framework) | No in production today: production paths never consult it | Yes (CAS selector, receipts) | Real, tested selector/receipt/probe patterns; **reuse patterns, not the instance.** Epoch stores are forbidden from overlapping `SourceIndex`/`Runtime`/`VectorStore`/`LocalMemory` by `EpochStoreComposition`, so it does not enroll legacy data. **Reuse candidate (selector/receipt/probe/fault-injection patterns); integration DEFERRED.** |
| 7 | **Cooperative version negotiation** (legacy asks/advertises version) | No. Requires the legacy code to participate | Only cooperative parties | Fails by definition for uncooperative writers. **Rejected for exclusion; version field retained as diagnostic.** |
| 8 | **ACLs** (deny write on legacy root to the user after drain) | **Yes**, at open/create time, for writers that do not reset ACLs | Yes (access-denied probe, Restart Manager holder list as detection) | Only mechanism that acts on legacy code that is unaware. Limitations: same-user owner can reset it; applies at open time, so pre-existing handles persist (hence drain under legacy locks first). **Accepted as component B.** |
| 9 | **Transactional database** (SQLite) as sole authority | No. Legacy code writes files, not the DB. A DB cannot veto writers that never open it | Yes, for DB-resident state | Single-file transactions solve atomic multi-record publication, not legacy exclusion. Mixing DB state and directory renames is not atomic. Precedent exists (`Microsoft.Data.Sqlite` used in H1 stores with `journal_mode=DELETE`, `synchronous=FULL`, `busy_timeout=5000`; [H1Schema1SqliteExclusionStore.cs:447-454](../../src/TechToolbox.Agent/Retrieval/H1/H1Schema1SqliteExclusionStore.cs)). **DEFERRED as a storage backend behind the section 8 contract; not a first tranche.** |
| 10 | **File-watcher / extra scans** | No | Late | Detection only, racy, costs; adds no guarantee. **Rejected.** |
| 11 | **Hybrid: 2 + 3 + 5 + 8 (+ 6 patterns) with a storage-neutral contract** | **Yes for the non-malicious same-user legacy writer** | Yes | Each mechanism covers a gap in another: relocation (can't name), sealing (can't open), identity/anchor (can't silently swap), leases (can't surprise-drain). **Recommended.** |

**Demonstration that simpler mechanisms do not suffice for a broker/DB:** the failing actor is a same-user process that opens well-known files directly. Locks are skipped by it, markers are unread by it, signatures are forgeable by it, and a broker/DB is unknown to it. Only changing the *path* it can reach and the *access check* on the old path affects it. Both are filesystem mechanisms available without new runtime components. A broker or DB therefore adds no enforcement the hybrid lacks, and is introduced only when (a) hostile same-user writers are in scope (broker plus separate principal) or (b) multi-record atomic publication becomes a measured need (database).

---

## 4. Recommended ownership architecture

### 4.1 Objects

| Object | Purpose | Location / form |
| --- | --- | --- |
| **Legacy root** | Today's `SourceIndex\*` and `Runtime\*` stores | Unchanged path. After cutover: frozen and sealed |
| **Governed root** | The only store inside GC's closed world | New sibling-of-artifacts directory that no legacy code constructs, one subdirectory per `DomainId` (`d-<DomainId>`). Layout fixed by the path-authority increment; must not sit inside `Artifacts\semantic-indexing` where legacy recursive enumeration or cleanup could reach it |
| **DomainId** | Never-reused random 128-bit identity of a governed root | Stored in the domain descriptor and every head; retired ids go to the tombstone list |
| **Domain descriptor** | Canonical, digest-addressed description: DomainId, schema version, policy id (`preserve-all-references-v1`), canonical root identity (volume serial + file id of the root directory, full path for diagnostics), filesystem qualification evidence digest, import manifest digest, creation receipt | `domain.json` at governed-root top; content hashed |
| **OwnershipEpoch** | Monotone integer incremented by every ownership transfer | In descriptor and every head; a process holding a lower epoch must refuse to publish |
| **Head chain** | One authenticated head: `{DomainId, OwnershipEpoch, Revision, PopulationDigest, PreviousHeadDigest, Phase (Publishing/Clean), ...}` | Reuses the freshness architecture's Publishing(n+1) then Clean(n+1) protocol; `PopulationDigest` is the new element |
| **PopulationDigest** | Merkle-style digest over the *sorted set of all governed records* (manifests, attempts, ledger entries, generation descriptors, handoff evidence, retention obligations) | Fixes R2/authentication gap: head binds the population, not only the last-changed record |
| **Anchor** | Small receipt store *outside* the replaceable governed data recording `{DomainId, OwnershipEpoch, Revision, HeadDigest}` at each cutover and at periodic clean points | Lives beside the domain **and** in the parent trust root; a restore of one without the other is a detectable mismatch |
| **Tombstone list** | Retired DomainIds, never reusable | In the anchor area |
| **Participation leases** | Files opened (shared) and held by every protocol-aware process for the duration of its use | `participants\<pid-nonce>.lease` in governed root; transition authority acquires an exclusive open of the directory's lease set to prove zero live protocol participants |
| **Seal record** | The ACL delta applied to the legacy root, the verification evidence, and the inverse needed to unseal | `seal.json` in the anchor area, digest-bound |
| **Import manifest** | Digest-bound mapping of every legacy record to its governed counterpart; binds legacy population fingerprint, identity population fingerprint, root fingerprint | Reuse the Epoch bootstrap-evidence pattern (`CurrentManifestPopulationFingerprint`, `CurrentIdentityPopulationFingerprint`, `CurrentSourceIndexRootFingerprint`, `RootTokenSetDigest`) |

### 4.2 Mechanisms and what each one enforces

1. **Relocation (A)** - *enforces:* legacy code cannot reference governed paths, because no legacy code constructs them. This is the structural exclusion. It is independent of locks and markers.
2. **Sealing (B)** - *enforces:* after cutover, a legacy writer that still targets the legacy root fails at the OS access check. Designed ACL shape (**premise, requires native qualification**): apply deny ACEs for the user principal on the legacy **directory objects** first (deny create-file, create-subdirectory, delete-child), so new stage files, renames over existing files, and deletions are impossible immediately; then deny write-data, append-data, delete on **files**. Read access is retained so frozen evidence stays readable and legacy readers keep working. `store.lock` and `ledger.lock` are opened `FileAccess.ReadWrite` with `OpenOrCreate`, so sealing them makes a legacy writer fail *at lock acquisition, before any mutation.*
3. **Drain under legacy locks** - before applying the seal, the transition authority acquires the legacy `store.lock` and `ledger.lock` exclusively (`FileShare.None`), proving no same-build writer is mid-publication. Because an ACL applies at open time and existing handles persist, the seal is applied **while holding those locks**; any legacy writer that already holds a handle cannot be holding it past the lock acquisition.
4. **Copy-import (C)** - the importer reads the sealed legacy root (read access retained) and writes the governed root. There is no rename or hard link between the two trees, so no legacy process can affect governed bytes and a failed import leaves the legacy root intact.
5. **Identity/anchor (D)** - a reader or writer opening the governed root validates: canonical root identity equals the descriptor; head `DomainId` equals descriptor; `OwnershipEpoch` not below the anchor; `Revision` not below the anchor; `PopulationDigest` recomputed on full-verify equals head. Any mismatch refuses (`GOVERNED_ROOT_IDENTITY_MISMATCH`, `GOVERNED_ROOT_ROLLBACK_DETECTED`, etc.). Note: full population recompute is a verification operation, not a per-read operation; the per-commit check is head-chain continuity.
6. **Leases (E)** - protocol-aware processes hold a shared lease; quiescing for maintenance or transition requires an exclusive acquisition. This gives an *OS-enforced* drain **for participants**. It does not count legacy processes, which is why B and A exist.
7. **Lock order (F)** - unchanged from the freshness architecture: G (generation lifetime) -> S (source execution-edge fences) -> M (commit mutex) -> leaf locks; reservation R is one conditional head replacement.

### 4.3 Trust tiers

| Tier | Actor it contains | Mechanism | Guarantee label |
| --- | --- | --- | --- |
| **U** (this proposal) | Non-malicious, same-user, older/dev Agent builds | A + B + C + D + E + F | Legacy writers **EXCLUDED** (cannot name governed root; fail closed on sealed legacy root). Hostile same-user actors: **DETECTED** only (they own the objects and can reset ACLs or forge heads with the user DPAPI key) |
| **S** (escalation) | Hostile or tampering same-user code | Separate service principal owns governed root and anchor; user principal has read-only access; writes via a narrow broker | **DEFERRED; REQUIRES SEPARATE AUTHORIZATION** (new install surface, service identity, IPC) |

---

## 5. Enrollment and migration state machines

### 5.1 Enrollment state machine (per legacy root -> governed domain)

States are durable records in the anchor area; each transition is one conditional write guarded by the current state and a never-reused `TransitionId` (idempotent replay returns the recorded receipt).

```
 Unenrolled
    |  E1 Inventory            (reversible)
    v
 Inventoried        -- writes only an inventory receipt; no legacy/governed mutation
    |  E2 Qualify storage      (reversible)
    v
 Qualified          -- filesystem/volume qualification evidence (section 8.4) recorded
    |  E3 Provision governed root (reversible: delete unreferenced governed dir)
    v
 Provisioned        -- DomainId allocated, empty governed root + descriptor, NOT referenced by any reader
    |  E4 Quiesce              (reversible)
    v
 Quiescing          -- refuse new participant leases; acquire exclusive legacy store.lock + ledger.lock + exclusive lease set
    |  E5 Import + verify      (reversible; legacy untouched)
    v
 Imported           -- copy-import complete; PopulationDigest(governed) == PopulationDigest(legacy projection)
    |  E6 Seal legacy root     ===== FIRST IRREVERSIBLE-BY-DEFAULT STEP (unseal is possible but is a rollback event) =====
    v
 Sealed             -- ACL deny applied, verified by write-probe failure + holder list (detection only)
    |  E7 Cutover              (single linearization point: head Clean(n) with OwnershipEpoch e, anchor receipt written)
    v
 Governed           -- governed root authoritative; legacy root frozen
```

Failure/abort edges (all durable):

- Any failure in E1-E5 -> `Aborted(reason)`; governed root (if provisioned) is marked `Abandoned`, its DomainId is tombstoned, legacy root is untouched and unlocked. Re-enrollment uses a new DomainId.
- Failure in E6 (partial seal) -> `SealIncomplete`; only `Unseal` or `CompleteSeal` transitions are allowed, both driven by the seal record's inverse/forward list.
- Failure between E6 and E7 -> recovery (section 7) examines seal record and anchor; it either completes E7 (if head Clean(n) is present and verifies) or rolls forward the unseal path.
- `Governed` is terminal for this DomainId except `Retired`.

### 5.2 Migration (import) state machine inside E5

`ImportPlanned` -> `ImportSnapshotted` (legacy population enumerated under held legacy locks; fingerprint computed) -> `ImportCopying` (records copied in deterministic order: generation content first, then descriptors, then manifests, attempts, ledger, handoff evidence, retention obligations) -> `ImportVerified` (governed `PopulationDigest` equals digest computed from legacy projection; every source identity, generation identity, incarnation, and attempt history preserved) -> `ImportFinalized` (import manifest digest written and referenced by the domain descriptor).

Invariant M1: the legacy root is held exclusively from `ImportSnapshotted` to `Sealed`. Therefore no same-build writer can change it between snapshot and seal; an older writer that does not take the locks can still change it until the seal, so **population re-fingerprint is taken again under the seal** (E6 -> E7 guard): if it differs, cutover refuses and the import is repeated against the sealed (now immutable) tree.

### 5.3 Rollback and re-enrollment state machine

```
 Governed --(R1 Quiesce governed, exclusive lease set)--> RollbackQuiesced
 RollbackQuiesced --(R2 Retire: tombstone DomainId, mark governed root Evidence-Only)--> Retired
 Retired --(R3 Unseal legacy root using seal record inverse)--> LegacyRestored
 LegacyRestored --(E1..)--> re-enrollment with a NEW DomainId and import reconciliation
```

Rollback never resumes a retired domain. Records written in the governed root after cutover are *not* reimported implicitly; they are preserved as evidence and reconciled by an explicit, receipt-bound reconciliation import at re-enrollment. A retired domain cannot be made active again, even if its files are intact.

---

## 6. Linearization and concurrency contracts

### 6.1 Linearization points

| Event | Linearization point | Authority |
| --- | --- | --- |
| Enrollment cutover | One conditional replacement of the governed head from `Provisioned/Import` state to `Clean(n)` with OwnershipEpoch e, followed by an anchor receipt with the same `HeadDigest` | Governed head + anchor (the receipt is *evidence*; the head is the decision) |
| Metadata publication | Publishing(n+1) head installed **before** any visible write; Clean(n+1) after readback | Freshness architecture protocol, extended so `PopulationDigest` advances with each head |
| GC reservation R (future, BLOCKED) | One conditional head replacement under M | Freshness architecture |
| Ownership transfer | Conditional head replacement `OwnershipEpoch e -> e+1` under exclusive lease set | Head chain |
| Rollback (retire) | Tombstone-list append (durable, append-only) **then** head `Retired` marker | Anchor first, head second, so a crash leaves the domain refused, never resumed |

### 6.2 Contracts

- **C1 Single owner.** At any linearized instant, at most one `(DomainId, OwnershipEpoch)` is writable for the governed store. A writer must present its `(DomainId, OwnershipEpoch, Revision)` in every conditional head replacement; mismatch -> `GOVERNED_WRITE_STALE_OWNER`.
- **C2 Lease before read or write.** Every protocol-aware operation holds a shared participant lease for its duration. The transition authority holds the exclusive lease set for quiesce/import-finalize/seal/cutover/rollback.
- **C3 Lock order.** G -> S -> M -> leaf; lease acquisition precedes G. A process that holds M never acquires G or S.
- **C4 Head before visible write.** No visible governed mutation without a preceding Publishing(n+1). Readback after the mutation before Clean(n+1).
- **C5 Population-bound head.** Every Clean head carries `PopulationDigest`; a verifier recomputing it on a quiescent snapshot must match. A mismatch is corruption/tampering (`GOVERNED_POPULATION_MISMATCH`), never silently repaired.
- **C6 Reader contract.**
  - New readers: shared lease; read a head (Clean only) and resolve through governed records; Publishing head means "retry or report in-progress", never use of uncommitted state.
  - Legacy readers: unaffected by the seal (read access retained) and continue to see the **frozen** legacy root. This is a *stale but consistent* view and is explicitly bounded by a sunset decision recorded in the governance gates (section 12). Legacy readers never see governed data.
  - A reader that resolves a stale legacy view must not be used as a *GC closed-world input*; GC inputs come only from the governed root.
- **C7 Writer admission.** Only processes that complete protocol admission (open descriptor, verify identity and anchor, acquire lease) can write. Legacy writers do not participate and are excluded by A + B.
- **C8 Anti-rollback.** Head `(OwnershipEpoch, Revision)` must be >= the anchor's last recorded pair; lower is refused.
- **C9 Dual roots (`TT_LocalDataRoot`).** The governed root, the anchor, the trust root, and the operation root must be resolved through **one** root descriptor. Until unified (increment I1), enrollment refuses if `TT_LocalDataRoot` is set and the roots disagree (this is currently possible, section 1.2).

### 6.3 Clock and identity assumptions

No correctness claim depends on wall-clock time. Timestamps are diagnostic. Process identity in leases is `pid + creation time + random nonce`; a stale lease is detected by failure to open-exclusive (OS releases handles on process death), not by heartbeat.

---

## 7. Crash, recovery, and rollback

| # | Crash point | Durable evidence | Recovery rule | Result |
| --- | --- | --- | --- | --- |
| K1 | During E1/E2 | none/inventory receipt | Re-run | No state change |
| K2 | During E3 (partial governed root) | partial dir, no descriptor reference | Recovery deletes unreferenced governed dir or marks `Abandoned`; DomainId tombstoned | No effect on legacy |
| K3 | During E4 (locks held) | OS releases locks on process death | Re-enter quiesce; state remains `Quiescing` or earlier | Legacy usable again |
| K4 | During E5 (partial import) | import journal, partial governed records | Discard governed root (abandon DomainId) or resume if journal digest chain verifies; legacy untouched | No authority change |
| K5 | During E6 (partial seal) | seal record lists applied/remaining ACL edits | `SealIncomplete`: either complete forward or unseal via inverse list; **no cutover** until `Sealed` verified | Legacy partially protected; cutover blocked |
| K6 | After `Sealed`, before head Clean (E7) | seal record present, head `Provisioned` | Re-fingerprint legacy (must equal import manifest); if equal, perform E7; else re-import | Idempotent via `TransitionId` |
| K7 | After head Clean, before anchor receipt | head Clean(n) verifies, anchor lacks entry | Write anchor receipt from head; state `Governed` | Head is decision; anchor catches up |
| K8 | During metadata publication | Publishing(n+1) head | Existing freshness-architecture recovery: resolve prepared head by readback; Clean or refuse | Unchanged |
| K9 | Power loss with unqualified storage | possible lost/reordered flush | Recovery verifies head, anchor, and recomputed `PopulationDigest`; failure -> refuse. Qualified storage only (section 8.4) | Where storage lies about durability: **NOT COVERED** |
| K10 | During rollback R1-R3 | tombstone list, head `Retired`, seal record | Tombstone first ensures a crash never leaves the domain resumable; unseal is idempotent via inverse list | Fail-closed |

Rules:
- **Roll forward preferred** after `Sealed` with verified import, because unsealing is the rollback event and reintroduces legacy writers.
- **Never resume a retired or abandoned domain.**
- **Restore/rollback of the whole profile** (backup restore, VM snapshot) reverts *both* governed data and anchors stored in the same profile: **NOT COVERED** unless the anchor is kept outside the restored set (Tier S or external attestation; DEFERRED). The design detects *partial* restore (governed root restored but parent anchor not) and refuses.

---

## 8. Storage abstraction and SQLite compatibility

### 8.1 Storage-neutral contract

The governance logic depends only on this contract. It is a design interface, not a signature commitment.

```
IGovernedStoreAuthority
  DomainDescriptor OpenDomain(RootLocator)                      // verifies identity + anchor, returns descriptor
  ParticipantLease  AcquireParticipant(Mode shared|exclusive)   // OS-enforced drain barrier for participants
  GovernedHead      ReadHead()                                  // Clean or Publishing
  Cut               TakeStableCut()                             // {DomainId, Epoch, Revision, PopulationDigest} under M
  PublishResult     ConditionalPublish(expected: Head, mutation: Batch)  // single linearization point
  Receipt           TransitionOwnership(expected: Head, request)         // epoch e -> e+1 / retire
  AnchorReceipt     RecordAnchor(Head)
  VerifyResult      VerifyPopulation(Cut)
```

### 8.2 File-backed mapping (first tranche)

`ConditionalPublish` = acquire M, verify head `(DomainId, Epoch, Revision, Phase=Clean)`, install Publishing(n+1), write records by stage + replace, readback, install Clean(n+1) with new `PopulationDigest`, release M. This is the existing freshness-architecture protocol unchanged.

### 8.3 SQLite mapping (DEFERRED; compatibility only)

| Contract element | SQLite realization |
| --- | --- |
| `DomainDescriptor`, head | Single-row tables; `user_version` and `application_id` tag the schema/domain |
| `ConditionalPublish` | One `BEGIN IMMEDIATE` transaction: `UPDATE head SET revision=n+1, ... WHERE domain_id=? AND epoch=? AND revision=n AND phase='Clean'`; rows-affected must equal 1, else rollback -> `GOVERNED_WRITE_STALE` |
| `PopulationDigest` | Maintained incrementally in the same transaction or recomputed by `VerifyPopulation` |
| `TakeStableCut` | A read transaction; `journal_mode=DELETE` (H1 precedent) or WAL after qualification |
| Lease | Unchanged: participant lease files stay filesystem-based, because the drain barrier must be OS-enforced independent of the database |
| Generation content | **Remains files**; the database stores descriptors/digests. A transaction can commit metadata but cannot make a directory rename atomic with it, so the publication protocol must keep Publishing/Clean semantics with a DB-resident head |

Constraints carried into any SQLite tranche:
- A DB in the **legacy** namespace would not exclude legacy writers (section 3, row 9); it must live in the governed root.
- Repository precedent (`journal_mode=DELETE`, `synchronous=FULL`, `busy_timeout=5000`, `integrity_check`, `user_version`) is reusable for qualification. WAL requires shared-memory support that is unsuitable for network or non-qualified volumes; default to `DELETE` until qualified.
- Native SQLite is loaded from the runtime directory by the PowerShell loader; a DB backend adds a native-load failure mode (refuse, do not fall back to files silently, since falling back would fork authority).
- **No migration of any existing data to SQLite is proposed.**

### 8.4 Storage qualification (required before enrollment)

Enrollment refuses unless a recorded, digest-bound qualification shows: local fixed NTFS (or explicitly qualified FS), not a network share/redirected folder/cloud-sync placeholder root, not a reparse point or junction anywhere on the root path (reuses reparse-rejection pattern at `EpochActiveSelectorAuthority.Read` and `SemanticIndexingArtifactPaths`), honors `FileShare.None`, supports `File.Move(overwrite:true)`/replace atomicity, supports ACL edits (`FILE_ATTRIBUTE` and DACL support), stable volume serial + file id. The Epoch framework's `ProbeFilesystem()` (:688) is the pattern; note it defaults to Inconclusive unless test evidence is supplied, so the production probe is **new work**, and Inconclusive must refuse.

---

## 9. Adversarial race matrix

Actor: same-user process unless stated. "Authority" names the mechanism that decides. Every row has a label; none is claimed beyond what its mechanism provides.

| # | Scenario | Authority | Label | Notes |
| --- | --- | --- | --- | --- |
| A1 | Legacy writer targets legacy root after cutover | Directory-level ACL deny + file deny (B); holds `store.lock` open `ReadWrite` -> access denied | **EXCLUDED** (for writers that do not alter ACLs) | Premise requires native qualification (section 11, Q1) |
| A2 | Legacy writer holding handle opened **before** seal | Drain under exclusive legacy locks (E4) ensures same-build writers hold no lock; older writers that do not lock keep handle | **DETECTED** only for lock-less older writers (post-seal population re-fingerprint, holder list). Directory ACL still blocks renames/new stage files; in-place writes to an already-open file handle are **NOT COVERED** | Residual: lock-less writer with a pre-opened handle. Mitigation: re-fingerprint under seal; refuse cutover if changed |
| A3 | Legacy writer reopens the historical legacy path | ACL on legacy root | **EXCLUDED** (non-malicious) | Same as A1 |
| A4 | Legacy writer writes to a **new** root path | Path not constructed by legacy code (A) | **EXCLUDED** by non-reachability; not enforcement | A writer deliberately pointed at the governed path is the hostile case (H1) |
| A5 | Concurrent new-version writers (same governed root) | M + head CAS + ownership epoch | **EXCLUDED** among participants | Lease + head Publishing/Clean |
| A6 | Two protocol-aware enrollers start concurrently | `TransitionId`, anchor state CAS, exclusive lease set | **EXCLUDED** (one wins; the other observes stale state) | Idempotent replay |
| A7 | Source rebuild (ingest/index) during migration | Lease exclusive set (E4) blocks new participants; legacy rebuild is blocked by locks then ACL | **EXCLUDED** for participants; same as A2 for older writers | Import snapshot fingerprint re-verified under seal |
| A8 | ABA: root deleted and recreated with same path | Canonical root identity (volume serial + file id) + DomainId in head + anchor | **DETECTED** (refuse on mismatch) | Path-only identity insufficient |
| A9 | Reparse point/junction swapped for root or ancestor | Reparse rejection at open + canonical identity | **DETECTED**; TOCTOU between check and open: open with handle and re-verify identity from the handle | Handle-based verification required in implementation |
| A10 | Interrupted enrollment (each state) | Durable state machine + recovery table (section 7) | **EXCLUDED** from authority drift (recovery idempotent); partial artifacts cleaned or abandoned | K1-K7 |
| A11 | Power loss mid-publication | Publishing/Clean head + recovery; qualification | **EXCLUDED** on qualified storage; **NOT COVERED** on unqualified storage or when the device lies about flush | K9 |
| A12 | Duplicate migration (same legacy root imported twice) | `TransitionId` + import manifest digest + tombstone list | **EXCLUDED**: second attempt sees recorded receipt or stale state; new DomainId required after abort | |
| A13 | Rollback race: writer in flight when rollback quiesces | Exclusive lease set; writer holding lease blocks rollback until release; head `Retired` fails later publications | **EXCLUDED** among participants | |
| A14 | Recovery after rollback: retired domain reopened | Tombstone list + head `Retired` + anchor | **EXCLUDED** (refuse resume) | |
| A15 | Stale authorization (a previously issued GC or approval authorization reused after cutover/rollback) | Authorizations must bind `(DomainId, OwnershipEpoch, Revision, PopulationDigest)`; mismatch refuses | **EXCLUDED** once bound (binding is new work, BLOCKED with GC) | |
| A16 | Unsupported filesystem (network, cloud-sync, non-NTFS) | Qualification refuse (section 8.4) | **EXCLUDED** from enrollment; pre-existing legacy behavior unchanged | |
| A17 | Head/anchor tampering without the key | HMAC verification | **DETECTED** | Key protects against non-key-holders only |
| A18 | Head forged by same-user hostile code using DPAPI key | None in Tier U | **DETECTED** only through population verification; forging a consistent head + population + anchor is **NOT COVERED** | Tier S escalation |
| A19 | Hostile same-user resets DACL, writes legacy root | None | **DETECTED** (seal verification, population re-fingerprint); **NOT COVERED** as exclusion | Tier S |
| A20 | Administrator or SYSTEM | None | **NOT COVERED** | |
| A21 | Whole-profile restore / VM snapshot revert | Anchor mismatch when partial | **DETECTED** if only part restored; **NOT COVERED** if governed root and anchor restored together | |
| A22 | Direct file edit/deletion of governed data by user | Population digest on verify | **DETECTED** | |
| A23 | `TT_LocalDataRoot` divergence between authorities | Unified root descriptor (I1); until then enrollment refuses | **EXCLUDED** after I1; presently **NOT COVERED** | Section 1.2 |
| A24 | Different-root legacy process (`TT_LocalDataRoot` differs) | Separate domain; no shared state | **NOT COVERED** as a coordination matter (different store by construction); not a safety issue for GC closed world | |
| A25 | Legacy readers see frozen data | Read access retained | Staleness **DETECTED** by frozen marker (new, sealed-root marker in seal record); not prevented | Bounded by sunset gate |

---

## 10. Implementation increments

All increments keep production behavior unchanged (refusal retained) until explicitly authorized. "Isolated roots" means `TT_LocalDataRoot` pointing at a temporary directory with fixture trust authority, as used by the existing fixture paths.

| Id | Increment | Label | Depends on | Exit evidence |
| --- | --- | --- | --- | --- |
| I1 | **Single root descriptor and path authority.** One resolver for legacy root, governed root, anchor, trust root, operation root; unify `TT_LocalDataRoot` handling; canonical root identity capture (volume serial + file id); reparse rejection | IMPLEMENTABLE NOW | none | Tests in isolated roots; no production storage touched |
| I2 | **Descriptor / head / anchor / tombstone codecs** with `PopulationDigest`, canonical JSON, domain separation, determinism tests, adversarial-corruption tests | IMPLEMENTABLE NOW | I1 | Unit tests on fixtures |
| I3 | **Stable-cut and population-digest computation** over governed record kinds (F2 of the freshness architecture), verified against fixtures | IMPLEMENTABLE NOW | I2 | Stable cut equals independent recompute |
| I4 | **Enrollment and rollback state machines with durable receipts and fault injection** (F-points per state, idempotent replay), operating only on fixture roots, with the ACL seal behind an injectable interface (fake in tests) | IMPLEMENTABLE NOW | I2 | Every K-row in section 7 covered by an injected-crash test |
| I5 | **Read-only import verifier / dry-run importer**: enumerates a legacy fixture root, computes legacy projection and import manifest, performs no governed write and no ACL change | IMPLEMENTABLE NOW | I2, I3 | Dry-run digest equals expected |
| I6 | **Read-only seal capability probe**: checks whether the process could apply and verify the ACL (reads existing DACL, evaluates inherited/explicit state, reports); **applies nothing** | IMPLEMENTABLE NOW (pure read) ; live use on production roots REQUIRES SEPARATE AUTHORIZATION | I1 | Probe report on fixtures |
| I7 | **Writer-coverage inventory** (F1 of the freshness architecture): enumerate every writer entry point against the governed contract and bind a machine-checked coverage test | IMPLEMENTABLE NOW | none | Coverage test fails if a new writer bypasses the contract |
| I8 | **Production storage qualification probe** (section 8.4) as a real, non-Inconclusive check, run against isolated roots only | IMPLEMENTABLE NOW (fixtures); production volumes REQUIRES SEPARATE AUTHORIZATION | I1 | Probe evidence digests |
| I9 | **Native qualification of the ACL premises** (Q1-Q5, section 11) | REQUIRES SEPARATE AUTHORIZATION (native experiments are out of bounds here; protected native-test files stay untouched) | I6 | Native evidence bundle |
| I10 | **Real enrollment on a user's actual root** (E1-E7), including ACL seal and Restart Manager holder probe | REQUIRES SEPARATE AUTHORIZATION | I1-I9 + certification | Operator-attested cutover receipt |
| I11 | **Positive GC reservation / purge / effects** | BLOCKED (until I10 done and certified; GC-CERT chain; `EffectExecutionEnabled=false` stays) | I10 | |
| I12 | **Production coordinated mode enabled** (refusal withdrawn) | BLOCKED until I10 governs the root | I10 | |
| I13 | **SQLite backend behind the section 8 contract** | DEFERRED | I2-I5 stable | |
| I14 | **Tier S service/broker** | DEFERRED / REQUIRES SEPARATE AUTHORIZATION | decision on hostile same-user scope | |
| I15 | **Epoch framework integration** (join selector to governed root) | DEFERRED | I10 | |
| I16 | **P2 / Stage 2 activation** | BLOCKED (remains inactive and unauthorized) | | |

Sequencing: I1 -> I2 -> {I3, I5, I6, I7, I8} -> I4. Nothing in I1-I8 changes production behavior or touches real storage.

---

## 11. Certification requirements

An independent certification (fresh auditor, e.g. a Luna-style campaign) must be requested after I1-I8. **This document and the engineering work are not certification.** Required evidence:

1. **Unit/fixture tests** for all codecs, digests, state machines, and every K-row and A-row that is EXCLUDED or DETECTED; fault injection at each state transition.
2. **Model check or exhaustive interleaving test** of the enrollment state machine against concurrent enrollers and writers, in isolated roots.
3. **Writer-coverage proof** (I7): every writer enumerated, each either participating, refused, or covered by sealing.
4. **Native qualification (I9, separately authorized):**
   - Q1: deny ACE on a directory blocks create/rename/delete by the same user, and a file deny blocks `OpenOrCreate ReadWrite`.
   - Q2: an already-open handle survives the ACL change (confirming the drain-first ordering requirement).
   - Q3: `File.Move(overwrite:true)` over a sealed file fails.
   - Q4: Restart Manager reports holders of a sealed file (detection premise).
   - Q5: volume serial + file id remain stable across reboot and rename of parent directories as assumed.
5. **Negative evidence** that refusal containment still holds for unconfigured and unenrolled roots, and that production paths behave identically until authorization.
6. **Truthful scope statements**: the certification must record A2/A18/A19/A20/A21 as NOT COVERED or DETECTED-only exactly as labeled here.
7. Build/test evidence recorded with SDK and environment, offline.

---

## 12. Remaining governance gates

| Gate | Decision owner | Status |
| --- | --- | --- |
| G1 Threat scope: are hostile same-user writers in scope (Tier U vs Tier S)? | Owner | **OPEN**. Tier U is recommended unless "yes" |
| G2 Authorization for native qualification (I9) | Owner | **OPEN** |
| G3 Authorization for real enrollment and ACL seal on the user's actual profile (I10), including acceptance that unseal is a rollback event | Owner | **OPEN** |
| G4 Legacy-reader sunset policy (how long frozen legacy views are acceptable; surface staleness to operators) | Owner | **OPEN** |
| G5 Policy for unsupported/unqualified storage (refuse vs run legacy unmanaged) | Owner | Recommended: refuse enrollment, keep legacy behavior |
| G6 Anchor location (same profile vs external) and acceptance of the whole-profile-restore residual | Owner | **OPEN** |
| G7 Retention/GC policy changes (`preserve-all-references-v1` remains) | Owner | No change proposed |
| G8 Independent certification of I1-I8 | Independent auditor | **REQUIRED** before I10 |
| G9 Positive GC reservation, purge, native effects, P2/Stage 2 | Owner | **BLOCKED** |

---

## 13. Recommended next campaign

**Campaign: Governed Root Foundation (implementation, non-destructive).** Scope: I1 + I2 + I3 + I5 + I6 + I7 (I4 and I8 in the same campaign if size permits), all on isolated fixture roots.

Objective: deliver the single root descriptor, the descriptor/head/anchor/tombstone codecs with population digest, the stable-cut computation, the read-only dry-run importer/verifier, the read-only seal probe, and the writer-coverage inventory, plus the state-machine fault-injection suite. Result: everything needed to make enrollment *decidable* without enabling it.

Hard boundaries for that campaign: no change to production storage or to the refusal containment; no ACL application; no real-root enrollment; no GC; no native experiments; no SQLite; P2/Stage 2 inactive.

Exit: an engineering closeout, then a **separate independent certification** (section 11) before any authorization request for I9/I10.

Handoffs:
- **Implementation:** one campaign (above), sequenced I1 -> I2 -> {I3,I5,I6,I7,I8} -> I4.
- **Certification:** independent auditor, scoped to section 11 items 1-3, 5-7; native item 4 only after G2.
- **Owner decisions needed first:** G1 (threat scope) and G4/G6 (sunset and anchor placement) shape I2 and I4 details; defaults are stated above if no decision is given.

---

## Appendix: statements of limitation

- Not independently certified. No tests, builds, or runtime experiments were run for this document.
- P2 / Stage 2 remain inactive and unauthorized; GC remains refused.
- ACL, open-handle, Restart Manager, and identity-stability behaviors are design premises requiring native qualification.
- Tier U cannot defend against hostile same-user, administrator, or whole-profile rollback actors; these are labeled DETECTED-only or NOT COVERED above.
- The Epoch framework is referenced as a pattern source; it is not wired to production readers or writers and this document does not wire it.
