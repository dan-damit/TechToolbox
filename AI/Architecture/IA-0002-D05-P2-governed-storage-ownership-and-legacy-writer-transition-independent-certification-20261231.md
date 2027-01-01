# IA-0002-D05-P2 Governed Storage Ownership and Legacy-Writer Transition Independent Adversarial Certification

**Date:** 20261231
**Reviewer role:** Luna High, independent principal architecture certifier
**Final disposition:** **REPAIR_REQUIRED**
**Scope disposition:** The proposed root relocation and refusal boundaries are useful, but the proposal does not yet establish enforceable sole-owner cutover, crash-safe anti-rollback, or a complete legacy-writer drain.
**P2/Stage 2:** Remain inactive and unauthorized. Positive reservations and native effects remain disabled.

## 1. Exact reviewed architecture and repository state

### 1.1 Reviewed evidence

The primary proposal reviewed is [IA-0002-D05-P2-governed-storage-ownership-and-legacy-writer-transition-architecture-20261231.md](./IA-0002-D05-P2-governed-storage-ownership-and-legacy-writer-transition-architecture-20261231.md).

Supporting evidence reviewed:

- [Cross-process lifecycle freshness architecture](./IA-0002-D05-P2-cross-process-lifecycle-freshness-architecture-20261231.md)
- [Post-repair independent recertification](./IA-0002-D05-P2-cross-process-lifecycle-freshness-post-repair-independent-recertification-20261231.md)
- [Production integration milestone closeout](./IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md)
- The current task prompt

The proposal is an architecture, not an implementation. No build, test, native experiment, ACL change, migration, cutover, GC reservation, or network operation was performed for this certification.

### 1.2 Repository state

| Item | Observed |
|---|---|
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD / parent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent worktree | Existing modifications to `.gitignore`, `TechToolbox.psd1`, and `src/TechToolbox.Agent`; existing untracked D05/P2 evidence |
| Agent worktree | 47 pre-existing status entries |
| Protected native tests | Not read for modification and not executed |
| Indexed changes | No staging performed |

The proposal hash and governing input hashes are:

```text
8685D3624E186963A366A122F1B91AF125258D37B34BDB3FEF1C70C781D8FB44  AI\Architecture\IA-0002-D05-P2-governed-storage-ownership-and-legacy-writer-transition-architecture-20261231.md
537E014F07E45E21A3ADA94ADC2767FE86BDFB06E91C261A54F5B6D22EF5AE02  AI\Architecture\IA-0002-D05-P2-cross-process-lifecycle-freshness-post-repair-independent-recertification-20261231.md
154128F7A85905F34C46E817A81704B3995EB1D73D25DE1F52152067E09BF2E4  AI\Architecture\IA-0002-D05-P2-production-integration-milestone-closeout-20261231.md
F196D2AE48FEB4EDEAB56D75D208DFAF99324A04F432C529821F68C9B745431C  C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt
```

No prior document was rewritten.

## 2. Executive threat-model conclusion

The proposed hybrid is materially better than a marker-only protocol:

- It removes governed storage from legacy path construction.
- It changes an OS object, rather than relying solely on legacy code to observe a marker.
- It retains a frozen legacy evidence root.
- It adds domain, epoch, population, and anchor concepts.
- It recognizes that an existing handle and a partial ACL transition are residual races.

The proposal is **not yet certified** because:

1. The legacy drain acquires only the manifest and ledger locks, although dense, lexical, and terminal-handoff writers use independent locks.
2. Denying directory/file writes for the same user does not revoke handles that were opened before the ACL change.
3. The external anchor is not independently authoritative. It is a same-profile, same-user object and is authenticated by a same-user DPAPI key.
4. Cutover writes the governed head and anchor as separate decisions. The contract names the head as authoritative before the anchor is guaranteed present.
5. The population digest is not specified sufficiently to prove that every mutable and physical generation record is included.
6. The implementation increment does not yet define a complete legacy close-world inventory or a non-destructive process-drain primitive.

The largest safe next step is therefore a **repaired architecture foundation**, not real enrollment or cutover.

## 3. Ownership authority evaluation

### 3.1 Namespace relocation

**Disposition: ACCEPTED LIMITATION / implementation prerequisite.**

Namespace relocation is necessary and meaningful. Legacy code constructs `SourceIndex` and `Runtime` paths through `SemanticIndexingArtifactPaths.GetPath` ([SemanticIndexingArtifactPaths.cs:180](../../src/TechToolbox.Agent/SemanticIndexing/SemanticIndexingArtifactPaths.cs)) and `ProductionSourceIndexLifecycle.CreateDefault` ([ProductionSourceIndexLifecycle.cs:46](../../src/TechToolbox.Agent/Retrieval/ProductionSourceIndexLifecycle.cs)). A new root outside that namespace prevents those known implementations from discovering governed storage.

However, relocation alone is not storage ownership. It proves only path ignorance. It does not prevent:

- An old implementation from continuing to write the legacy root.
- A new implementation from finding and using the legacy root.
- A profile with divergent `TT_LocalDataRoot` values from having two authorities.
- An old process from opening a legacy file via an inherited handle or alternate path.

The proposed single root descriptor and unified resolver are required, not optional.

### 3.2 Legacy-root ACL sealing

**Disposition: UNPROVEN GUARANTEE for OS-level exclusion; CONFIRMED DEFECT for the assumed handle and drain boundary.**

The proposal correctly notes that ACL changes apply at open time and do not revoke existing handles. It then distinguishes this as DETECTED or NOT COVERED. That is honest, but it is insufficient for a migration that claims a stable historical snapshot or a post-seal cutover:

- A lockless writer can hold an existing file handle while the DACL is changed.
- Re-fingerprinting before cutover is a detection step, not a barrier.
- A writer can change the legacy population after the re-fingerprint and before or during cutover.
- The copy has already established the governed population, so the post-fingerprint mutation does not alter governed bytes, but it makes the imported snapshot stale or inconsistent without an additional stable-cut boundary.
- It can invalidate the claim that the legacy evidence root is frozen.

The proposal's re-fingerprint rule is therefore a **repair prerequisite**, not a sufficient linearization point.

The DACL also cannot distinguish an Agent version. It applies to the Windows principal, not to code identity. It can exclude an ordinary same-user writer from reopening the file, but it cannot prevent:

- A same-user process resetting the DACL.
- An existing process writing through an already-open handle.
- Elevated/admin processes or service principals.
- A process that gained rights before the ACL change.

This is consistent with the proposal's Tier U/Tier S separation. Tier U is meaningful containment for a non-malicious legacy writer, but it is not a security boundary for a hostile same-user writer.

### 3.3 Domain, epoch, and head

**Disposition: ACCEPTED architecture with implementation ambiguities.**

The domain/epoch/head chain can prevent stale protocol-aware writers from publishing once it is fully implemented. It does not establish authority by itself:

- The production DPAPI key is a same-user cryptographic key, not a separate authority.
- A same-user process can read or replace it and generate valid HMAC values.
- An administrator or elevated process is outside Tier U.
- A head lower than the anchor can be rejected only if the anchor is current and independently trusted.

The Epoch framework already provides CAS, bootstrap, receipt, and filesystem probe patterns ([EpochActiveSelectorAuthority.cs:914](../../src/TechToolbox.Agent/SemanticIndexing/EpochActiveSelectorAuthority.cs)), but it is not consumed by production SourceIndex readers/writers and its bootstrap is disabled in production ([EpochActiveSelectorAuthority.cs:964](../../src/TechToolbox.Agent/SemanticIndexing/EpochActiveSelectorAuthority.cs)). Reusing its **patterns** is reasonable. Reusing it as-is would not solve legacy storage ownership.

### 3.4 Participant leases

**Disposition: ACCEPTED for protocol-aware writers; NOT an exclusion primitive for legacy writers.**

The lease model is coherent only for processes that implement it. It cannot count legacy processes, and the proposal says so. It is useful for quiescing protocol-aware maintenance and ownership transfer, but it must not be presented as the writer-drain mechanism.

The proposal also lacks the exact lease acquisition semantics:

- Which object is opened exclusively for a lease set.
- Whether leases are directory entries, individual lock files, or a lock directory.
- Whether stale leases are deleted only after OS handle closure.
- Whether an exclusive transition lease excludes a reader or only a protocol writer.
- How a process with an earlier shared lease fails to publish after epoch/descriptor verification changes.

These are implementation details, but they are required before the enrollment state machine can be certified.

## 4. Legacy-writer exclusion analysis

### Finding D1 — incomplete legacy writer drain

**Classification:** CONFIRMED ARCHITECTURAL DEFECT
**Severity:** High
**Exact architectural assumption:** E4 acquires the manifest `store.lock` and ledger `ledger.lock`, then assumes legacy sources are stable enough for import.

**Relevant production code locations:**

- Manifest lock: [PersistentSourceIndexManifestStore.cs:613](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexManifestStore.cs)
- Ledger lock: [SemanticIdentityResolutionLedgerStore.cs:94](../../src/TechToolbox.Agent/Retrieval/SemanticIdentityResolutionLedgerStore.cs)
- Dense per-generation lock: [PersistentDenseGenerationIndexStore.cs:62](../../src/TechToolbox.Agent/Retrieval/PersistentDenseGenerationIndexStore.cs), [PersistentDenseGenerationIndexStore.cs:181](../../src/TechToolbox.Agent/Retrieval/PersistentDenseGenerationIndexStore.cs)
- Lexical per-generation lock: [PersistentLexicalGenerationIndexStore.cs:82](../../src/TechToolbox.Agent/Retrieval/PersistentLexicalGenerationIndexStore.cs), [PersistentLexicalGenerationIndexStore.cs:345](../../src/TechToolbox.Agent/Retrieval/PersistentLexicalGenerationIndexStore.cs)
- Terminal-handoff lock: [PersistentSourceIndexTerminalHandoffEvidenceStore.cs:158](../../src/TechToolbox.Agent/Retrieval/PersistentSourceIndexTerminalHandoffEvidenceStore.cs)
- Generation-lifetime lock: [GenerationLifetimeCoordination.cs](../../src/TechToolbox.Agent/Retrieval/GenerationLifetimeCoordination.cs)

**Violated invariant:** A quiescent snapshot of the complete legacy population.

**Concrete scenario:** A dense or lexical writer starts a generation publication while the import snapshots manifests and ledger. E4 has not acquired that generation's lock. It can stage and publish during or after the import. The generated population differs from the population digest used for cutover.

**Consequence:** Copy-import is not a stable snapshot. Re-fingerprinting the legacy population detects only changes completed before the fingerprint; it does not hold all writer surfaces after it is taken.

**Recommended correction:** Define a complete legacy close-world inventory. Acquire or invalidate every writer surface in the existing G/S/M/leaf lock order. This must include all dense and lexical generation locks, terminal-handoff receipt locks, generation-lifetime locks, and any roots not covered by M. Any writer version that cannot be locked must be covered by process/handle quarantine or excluded through a different enforceable mechanism.

**Required validation:** Separate-process interleaving tests for dense write, lexical write, terminal-handoff write, ledger write, manifest write, recovery write, and a copy/import in progress; no native exception to this requirement.

### Finding D2 — ACL sealing and existing handles

**Classification:** CONFIRMED ARCHITECTURAL DEFECT
**Severity:** High

**Exact architectural assumption:** Sealing is applied after locks and re-fingerprinting makes the legacy population stable.

**Relevant invariant:** Once E6 is complete and E7 begins, no legacy writer can mutate the frozen evidence root or invalidate the imported population.

**Concrete race:** A lockless legacy process opened a file or directory handle before sealing. DACL changes block future opens but do not revoke the existing handle. The process writes through that handle after the re-fingerprint. The governed copy remains unchanged, but the legacy evidence and stable-snapshot assumptions are violated.

**Consequence:** A cutover can activate a population that is no longer the current population. Rollback is not guaranteed to restore the state observed at cutover. The proposal's DETECTED/NOT COVERED labels are accurate, but cutover must be blocked by a stronger mechanism.

**Recommended correction:** Add a two-stage drain that proves zero live legacy handle holders, not merely zero lock holders. Restart Manager is detection, not exclusion. Native process termination or an elevated/separate service can supply an enforceable barrier. In the same-user Tier U model, a new handle cannot open a sealed object, but an already-open handle still requires native process or handle evidence. Until qualified, cutover is BLOCKED.

**Required validation:** Native test for existing handles across directory/file DACL changes, rename/delete/create behavior, and the ability to perform in-place writes with existing handles.

### Finding D3 — the anchor is not independently authoritative

**Classification:** CONFIRMED ARCHITECTURAL DEFECT / UNPROVEN ANTI-ROLLBACK GUARANTEE
**Severity:** High

**Exact architectural assumption:** An anchor outside the governed data plus HMAC integrity protects epoch/revision/DomainId state.

**Relevant code:** The current trust/key implementation is [CanonicalPublicationTrustAuthority.cs:33](../../src/TechToolbox.Agent/Retrieval/CanonicalPublicationTrustAuthority.cs). Its DPAPI key is available to the current user, and the code only authenticates records. The proposal itself acknowledges a whole-profile restore and same-user key holder.

**Violated invariant:** A lower-epoch or older revision cannot be replayed after a successful cutover or rollback.

**Concrete race:**

1. Cutover succeeds at epoch 2 and revision 100.
2. The profile or both in-profile copies of head/anchor are restored to epoch 1/revision 80.
3. Both files are internally authentic and valid.
4. An HMAC verifier accepts the restored state because it has no independent monotonic observation.
5. The process may also accept a stale DomainId if the tombstone set is restored with it.

**Consequence:** Whole-profile rollback is not prevented. If the Tier U threat model excludes hostile same-user processes but includes ordinary backups/VM restore, the architecture still cannot satisfy anti-rollback without an external authority.

**Recommended correction:** Make the anchor one of:

- A separate-principal service-owned append-only object.
- A TPM/secure-counter/hardware-backed monotonic anchor.
- An external or OS protected persistent store whose authorization and restore set are independent.
- A transactionally authoritative registry that the same-user process cannot replace.

At minimum, state "anti-rollback not provided" unless the implementation can name and prove an outside restore set.

**Required validation:** Two-sided restore, stale anchor replay, stale head replay, DomainId tombstone replay, and separate-profile restore tests.

### Finding D4 — split cutover linearization

**Classification:** CONFIRMED ARCHITECTURAL DEFECT
**Severity:** Medium/High

**Exact architectural assumption:** Head Clean(n) is the cutover decision and the anchor receipt is recoverable evidence.

**Violation:** There is no single transaction or state gate that proves `(head == GovernanceCutoverClean)` and `(anchor contains the same digest)` before writer admission begins.

**Concrete race:**

1. Head Clean is visible.
2. Anchor receipt is absent.
3. A process opens the governed root and finds a valid head.
4. Admission is allowed by C1/C8.
5. The process publishes.
6. Crash recovery later writes the anchor for the old head or for a later state incorrectly.

**Consequence:** Readers/writers may observe active cutover before rollback protection is durable.

**Recommended correction:** Introduce a cutover state with four explicit durable states: `Provisioned`, `CutoverPendingAnchor`, `CutoverCommitted`, and `Aborted/Retired`. No governed reader/writer enters `CutoverCommitted` unless both the head and external anchor bind the same receipt. If the host cannot atomically coordinate the two stores, the cutover authority must prefer a fail-closed pre-commit state and recover only through an explicit replay receipt.

**Required validation:** Fault injection after head publication, after anchor append, during replay, and during state CAS; verify zero new admissions in `CutoverPendingAnchor`.

### Finding D5 — population digest definition is incomplete

**Classification:** DESIGN AMBIGUITY / IMPLEMENTATION BLOCKER
**Severity:** High

**Exact architectural assumption:** "A Merkle-style digest over the sorted set of all governed records" identifies the complete population.

**Missing definitions:**

- Canonical encoding of every record kind.
- Inclusion of dense and lexical physical payload bytes, generation metadata, staged artifacts, orphan files, and terminal-handoff receipts.
- Ordering and duplicate rules.
- Hash of file names, file IDs, incarnation IDs, and source/attempt mappings.
- Handling of unreadable, staged, incomplete, or orphaned records.
- Incremental update rules versus full recomputation.
- Whether permissions, ACLs, timestamps, and reparse points participate.
- Which population version is used for GC reference obligations.

**Violation:** A population digest can be self-consistent while omitting physical content or stale evidence.

**Consequence:** A cutover or publication can pass head verification while a dense/lexical generation, handoff evidence, or retention obligation is corrupt or missing.

**Recommended correction:** Publish an explicit population-manifest schema with ordered record classes, canonical record digests, source/generation identity digests, dense/lexical content digests, and orphan/stage policy. Require full recomputation for cutover and periodic independent verification. Incremental digests may be used only for an addendum whose canonical merge has a fixed specification.

**Required validation:** Mutation tests for each record kind and a fixture that includes staged, orphaned, unreadable, and missing generation files.

## 5. Migration and crash-state assessment

### 5.1 Stable snapshot

The proposed E4/E5 sequence is not a proven stable snapshot:

- It acquires `store.lock` and `ledger.lock`.
- It does not acquire every dense/lexical per-generation lock.
- It does not acquire terminal-handoff or generation-lifetime lock sets.
- It freezes no complete population.
- It applies ACL sealing after copy but may leave existing handles.

The migration must be redesigned as one of the following:

1. **Process-quiescent Tier U:** Drain/stop all legacy processes and prove no handles remain, then seal, enumerate, copy, re-fingerprint, and cutover.
2. **Tier S:** Move storage ownership under a separate service principal and broker every write.
3. **Transactional migration:** A database and file publication backend that is able to take a stable cross-store cut; legacy filesystem files must still be safely frozen or exclusively owned.

Copy-import is not atomic, and the proposal does not make it atomic. The architecture correctly says so, but still needs the stable-cut mechanism before cutover.

### 5.2 Partial import

The proposed import journal and new-DomainId abandonment are reasonable for partial import. Recovery must ensure that an abandoned DomainId is also:

- Recorded in the external tombstone set.
- Not referenced by any descriptor or head.
- Never eligible for reuse after tombstone restoration.

A local deletion of partial files is not sufficient; the abandoned identity should be durable evidence.

### 5.3 Cutover and activation

Cutover is only safe after:

1. Complete lock/handle drain.
2. Final population fingerprint.
3. Complete governed copy verification.
4. ACL seal verification.
5. Final population re-fingerprint.
6. Anchor and tombstone state ready.
7. Head CAS with `CutoverPendingAnchor` semantics.
8. Anchor receipt.
9. `CutoverCommitted` CAS.

The proposal's E6 re-fingerprint is necessary but not sufficient unless no writer or open handle can mutate the source after it.

### 5.4 Rollback

The tombstone-first rollback proposal is directionally correct, but two problems remain:

- If the anchor/tombstone set is not external, a restore can rewind it.
- Unsealing the legacy root is itself a re-entry path. It must be a separate authorized operation with new-DomainId re-enrollment and reconciliation.

Rollback must also reconcile records written to the governed domain after cutover. The proposed "preserve as evidence and reconcile explicitly" is safe, but it requires an exact reconciliation set and receipt. Implicit merge or replay would add an authority fork.

### 5.5 Recovery without destructive replay

The state machine and idempotent `TransitionId` are needed. Recovery should not delete or overwrite a governed population by default. An import that is not verified should remain abandoned with a tombstone. A cutover with a missing anchor should remain non-committed; it must not be promoted from an isolated head.

## 6. Root, epoch, and anchor trust analysis

### 6.1 Storage identity

Volume serial plus file ID is likely useful for local NTFS but is not, by itself, an anti-swap guarantee:

- The proposal does not specify the volume-stable handle opening sequence.
- Reparse ancestor checks and later opens have a TOCTOU gap.
- Directory replacement can occur between identity verification and writer acquisition.
- A root file ID may be reused after deletion or restoration under some circumstances.

The implementation needs an opened-root handle and a post-open identity revalidation. `TT_LocalDataRoot` and trust/operation roots must share one descriptor.

**Disposition: UNPROVEN GUARANTEE pending native and handle qualification.**

### 6.2 Ownership epoch

The epoch prevents stale protocol-aware writers only when the epoch is read and enforced at the same linearization point as the head CAS.

The proposal's "process holding lower epoch must refuse" is not sufficient if it accepts a head from a stale copy and has no external current epoch. It needs one authoritative source of truth, not a comparison across independently replaceable files.

### 6.3 HMAC and DPAPI

The HMAC protects against parties that do not hold the key. It does not protect against the same user, and the current implementation uses a current-user DPAPI key ([TerminalHandoffTrustAnchor.cs:113](../../src/TechToolbox.Agent/Retrieval/TerminalHandoffTrustAnchor.cs)). The proposal correctly recognizes this.

Therefore HMAC validation is integrity evidence, not admission authority. Admission authority comes from the sealed root, separate-principal broker, and external epoch/anchor.

## 7. Reader and writer compatibility

### 7.1 Legacy readers

Allowing read access to the frozen legacy root is operationally compatible, but the proposal must mark every legacy-reader view as stale and prevent it from feeding GC.

The legacy reader must not silently switch between roots across a single operation. It must either retain one frozen root descriptor or refuse after cutover if GC or lifecycle authority is required.

### 7.2 New readers

New readers need a defined `Clean` head and verified root/epoch/anchor. They must not use `Publishing` state. They must verify the population digest before accepting a stable GC cut.

The existing freshness architecture is explicit about M/G/S and Publishing/Clean. Reuse of that protocol is accepted, but it must include the complete population and stable cut.

### 7.3 Writer admission

Writer admission is not implementable until the code knows:

- Which binary/version is admitted.
- Which writer surfaces are required to participate.
- Whether a legacy process is already past an old lock.
- Which state constitutes a stable cut.
- Whether all G/S/M/leaf locks are held in one order.

I7 writer-coverage inventory is required before I10. The proposed state machine alone is not evidence of writer exclusion.

## 8. Architectural minimality assessment

### Minimal necessary for a non-malicious, same-user legacy environment

The proposal's first safe increment needs at least:

1. A relocated governed namespace.
2. A verified complete legacy snapshot/drain.
3. A legacy-root OS ACL seal with handle qualification.
4. A governed domain descriptor and population digest.
5. A stable head CAS with `Publishing/Clean`.
6. A durable cutover state machine.
7. A tombstone/anchor mechanism that is outside the replaceable profile.
8. New-reader/new-writer admission and a complete writer inventory.

### Reducible or deferrable

- **Immutable generation namespaces:** useful for corruption resistance and write-once generation identity, but not essential if physical file digests and a verified generation record provide the same barrier.
- **Epoch framework integration:** defer; reuse the receipt/CAS patterns only. It is parallel authority today.
- **SQLite:** separate storage-backend concern and can be deferred behind the same logical contract.
- **Participant leases:** essential for protocol-aware quiescence, but can be an explicit subset of G/S/M locks rather than a separate lease file system.
- **Second trust authority:** necessary only if Tier S is selected or an external anchor is introduced.
- **Broker:** unnecessary for a non-hostile same-user threat if the OS ACL and complete process drain are proven, but remains necessary for a hostile same-user or separate-principal guarantee.

The proposal is not unnecessarily complex for the safe target. It is incomplete in key enforcement surfaces.

## 9. SQLite compatibility assessment

**Disposition: DEFERRED, WITH ONE ARCHITECTURAL CONDITION.**

Logical ownership maps adequately to SQLite:

- The domain/epoch/head can be rows in a transaction.
- Conditional publication can use `BEGIN IMMEDIATE` and a revision predicate.
- `journal_mode=DELETE`, `synchronous=FULL`, and a 5-second busy timeout are compatible starting points, consistent with existing H1 SQLite usage ([H1Schema1SqliteExclusionStore.cs:447](../../src/TechToolbox.Agent/Retrieval/H1/H1Schema1SqliteExclusionStore.cs)).
- Participant leases can remain filesystem locks.

But SQLite does not establish root ownership:

- It is not consulted by legacy writers.
- It cannot exclude direct file writes.
- A directory rename and database transaction are not atomic.
- A SQLite head alone cannot verify dense/lexical file population integrity.
- A DB-backed publication must still use a separate stable-cut protocol and Publishing/Clean semantics.
- Native SQLite loading or native library failure must be fail-closed.

The SQLite mapping is sufficient only as a future storage backend behind the ownership contract, not as an enrollment or migration mechanism.

## 10. Consolidated defect ledger

| ID | Finding | Classification | Disposition |
|---|---|---|---|
| D1 | Legacy E4/E5 drain covers only manifest/ledger and omits dense, lexical, handoff, and full lifetime lock surfaces | **CONFIRMED ARCHITECTURAL DEFECT** | Must repair before implementation eligibility |
| D2 | ACL seal does not revoke existing handles and the re-fingerprint is not a writer barrier | **CONFIRMED ARCHITECTURAL DEFECT** | Cutover blocked until handle quarantine/qualification exists |
| D3 | Anchor/head/key remain in same-profile/same-user replaceable authority; whole-profile restore lacks monotonic authority | **CONFIRMED ARCHITECTURAL DEFECT / UNPROVEN GUARANTEE** | External authority or explicit accepted limitation required |
| D4 | Head Clean and anchor receipt are separate cutover decisions; no fail-closed pending-anchor state | **CONFIRMED ARCHITECTURAL DEFECT** | Add cutover CAS/state |
| D5 | Population digest omits exact canonicalization and physical payload/orphan/stage rules | **DESIGN AMBIGUITY / IMPLEMENTATION BLOCKER** | Repair schema and verification algorithm |
| D6 | No complete process/handle drain primitive is specified for legacy writers | **CONFIRMED ARCHITECTURAL DEFECT** | Requires native qualification or Tier S |
| D7 | HMAC/DPAPI authenticates same-user integrity, not admitted writer authority | **UNPROVEN GUARANTEE** | Explicitly rely on OS/service/ACL authority, not signatures |
| D8 | Root identity reparse/TOCTOU verification is not implementation-ready | **UNPROVEN GUARANTEE** | Open handle and revalidate identity |
| D9 | Retired/abandoned DomainId set can be restored or lost if it remains only in replaceable profile data | **UNPROVEN GUARANTEE** | Bind to external anchor/tombstone authority |
| D10 | SQLite mapping does not solve direct legacy file writes or file/DB atomicity | **DEFERRED QUALIFICATION** | SQLite is not an implementation for ownership now |
| D11 | Existing Epoch store is a parallel authority, not a production constraint | **ACCEPTED LIMITATION** | Defer integration; do not claim reuse as enforcement |
| A1 | Tier U same-user non-malicious legacy writer can be contained by relocation plus seal | **UNPROVEN GUARANTEE pending native qualification** | Native DACL/open-handle evidence required |
| A2 | Hostile same-user writers, administrators, and elevated processes | **OUT OF SCOPE for Tier U** | Tier S or explicit Tier U limitation |
| A3 | Whole-profile restore | **OUT OF SCOPE for Tier U unless external anchor is added** | Not safe for anti-rollback claim |

## 11. Implementation-readiness disposition

### Implementable now, after repair definitions

The proposal's I1, I2, I3, I5, I7, and I8 can proceed only as isolated-fixture work. The repaired foundation should add:

1. A single root resolver.
2. A complete legacy writer inventory and lock surface registry.
3. Exact population-record canonicalization and physical-generation hashing.
4. Domain/head/anchor/tombstone codecs.
5. A cutover state machine with `CutoverPendingAnchor`.
6. A read-only copy-import verifier.
7. Writer-coverage tests.
8. Storage capability probes that return Inconclusive/Unsupported as refusal.
9. An abstract ACL/handle quarantine interface with no production implementation.

The recommended implementation sequence is:

```text
root authority
  -> population schema
  -> writer inventory
  -> stable-cut and import verifier
  -> cutover/rollback state machine
  -> fixture-only fault interleaving
  -> independent repair certification
```

I4 should not model ACL as an immediately successful fake operation until D1, D2, D4, D5, and D8 are specified.

### Requires separate authorization

- Native DACL/open-handle qualification.
- Restart Manager holder detection.
- Process handle quarantine or process termination.
- External anchor or separate-principal service provisioning.
- Real legacy-root ACL mutation.
- Real enrollment.
- Any production cutover.

### Blocked

- Positive GC reservation.
- GC purge or quarantine.
- Native effects.
- Production coordinated mode activation.
- P2/Stage 2.

### Deferred

- SQLite migration.
- Epoch framework integration.
- Tier S broker, if it is not required by the approved threat model.
- Immutable namespace layout beyond its retention value.

## 12. Required corrections and prerequisites

Before any real-enrollment campaign:

1. Replace E4's manifest/ledger-only drain with a complete close-world writer-drain contract.
2. Define process/handle quarantine or require an enforceable separate service principal.
3. Define and qualify ACL behavior, existing handles, and cross-process access.
4. Move the anchor outside the restorable same-user profile or explicitly remove anti-rollback from the Tier U guarantee.
5. Make cutover require a committed anchor/head pair and add `CutoverPendingAnchor`.
6. Define exact population canonicalization and include every physical record.
7. Bind every authorization, head, GC plan, and approval to DomainId, epoch, revision, population digest, and root identity.
8. Define rollback as retirement plus reconciliation, never reuse.
9. Define a stable-cut/copy verification protocol that holds every writer surface or proves no live handles.
10. Require an independent native and crash-state certification before cutover authorization.

## 13. Recommended next engineering campaign

**Campaign: Governed Root Repair Foundation**

Scope:

- Repair D1/D2/D4/D5/D8/D9 in the architecture.
- Implement I1/I2/I3/I5/I7 in isolated fixture roots.
- Implement I4's state machine only with injectable file, anchor, and handle-quarantine abstractions.
- Add exhaustive interleaving tests for manifest, ledger, dense, lexical, terminal-handoff, and generation-lifetime writers.
- Do not apply ACLs, change production storage, enroll a real root, or enable GC.

Exit evidence:

- A complete writer inventory.
- A stable-cut proof for every legacy record class.
- A population schema and independent digest recomputation.
- Idempotent cutover/rollback fixtures, including crash after head, anchor, seal, and import steps.
- A native qualification gate that remains separately authorized.
- A repaired architecture and engineering closeout.

The architecture author should receive one consolidated repair handoff: complete the close-world drain, externalize/qualify anti-rollback, and add an atomic cutover state before real migration is considered.

## 14. Consolidated certification disposition

**REPAIR_REQUIRED**

The proposal is a credible basis for a future governed namespace, but it is not yet an enforceable ownership architecture:

- Namespace isolation and sealing are useful containment mechanisms.
- Existing lock surfaces prove that a new lock-only protocol is insufficient.
- The complete legacy population is not drained or stable in the proposed E4/E5 sequence.
- Existing handles and same-user DACL reset capability are not converted into a complete exclusion proof.
- The anti-rollback anchor and cutover head are not one external, monotonic authority.
- The population digest and cutover state are not implementation-ready.

The recommended next action is to repair the architecture and implement/test the isolated foundation. Do not authorize native sealing, real migration, cutover, SQLite migration, positive reservation, P2, or Stage 2 from this certification.
