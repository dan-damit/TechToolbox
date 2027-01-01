# IA-0002-D05-P2 Governed Storage Ownership Revision: Independent Delta Recertification

**Date:** 2026-12-31
**Reviewer:** Luna High, independent principal architecture certifier
**Final disposition:** **REPAIR_REQUIRED**

The revision resolves the original close-world and open-handle defects by moving legacy acquisition to an offline custody boundary. It also replaces a same-profile anchor with a catalog. These are important improvements, but the revision is not an operationally practical or fully specified deployment for TechToolbox as currently packaged.

The revision is:

- **Technically enforceable in principle** for a managed, separately installed, single-owner deployment if every custody, service, catalog, and native prerequisite is realized.
- **Not suitable for current PSGallery deployment** without separate administrator and machine-wide authorization.
- **Not yet certified** because catalog continuity, catalog restoration, service trust, custody withdrawal, physical object identity, and canonical population compatibility remain unimplemented and unqualified.

P2, Stage 2, positive GC reservations, native effects, service installation, migration, ACL changes, and cutover remain inactive and unauthorized. This is a design certification only.

## 1. Exact reviewed state

Reviewed:

- [Astra revised architecture](./IA-0002-D05-P2-governed-storage-ownership-architecture-repair-closeout-20261231.md)
- [Luna original defect certification](./IA-0002-D05-P2-governed-storage-ownership-and-legacy-writer-transition-independent-certification-20261231.md)
- [Original governed-storage proposal](./IA-0002-D05-P2-governed-storage-ownership-and-legacy-writer-transition-architecture-20261231.md)
- The freshness architecture and certification/evidence chain under `AI/Architecture`
- Relevant in-process PowerShell and C# deployment surfaces

Repository state:

| Item | Observed |
|---|---|
| Item | Observed |
|---|---|
| Parent HEAD | `6f54a01b4a9fce1d08771f8c84a59ee2b0ed5bbc` |
| Agent HEAD / parent gitlink | `d473d19d914057e70f5ca0e3b8ef09434306becb` |
| Parent worktree | Existing unrelated edits and untracked D05/P2 evidence |
| Agent worktree | 47 pre-existing status entries |
| Protected native tests | Preserved and not executed |
| Production/storage | Not modified or provisioned |
| Tests/build/native experiments | None performed |

Evidence SHA-256 at review:

```text
36FBF71ED361A9752DF5D02D457CC8D45728C57B18E17F3BBB97EA0EB5369CEC  governed-storage repair closeout
9733C5A0012904FCCE157C2595A8E60A11E9AFA3A452FEFC0493E9A0289B21C1  original Luna certification
8685D3624E186963A366A122F1B91AF125258D37B34BDB3FEF1C70C781D8FB44  original proposal
0229C6C634B1D752D508AE393BAC1FF55EB69C252542E597AAFA563A98C6BD2D  follow-up task prompt
```

No historical document was modified.

## 2. Revised ownership authority

### 2.1 Legacy custody

The revised offline acquisition boundary is the strongest and most important correction. It removes live legacy handles from the cutover problem instead of trying to revoke their capabilities after a partial drain.

However, "offline custody" is an operational prerequisite, not an implementation fact:

- Powering off an OS and copying a source while its disk is read-only does not by itself prove that every suspended or remote writer has ceased.
- Shared drives, remote backup agents, another machine, VM snapshots, and a suspended VM with writable backing remain potential authority.
- The old OS must not be resumed against a writable backing copy.
- Multi-volume import requires a simultaneous custody assertion. Checking a later census does not establish a stable multi-volume cut.

Disposition:

- **D1:** Architecturally resolved **by design only**.
- **D2:** Architecturally resolved **by design only**.
- **D6:** Architecturally resolved **by design only**.

The actual custody guarantee is blocked until shutdown, storage withdrawal, and source continuity are qualified.

### 2.2 Governed storage

Private service-owned storage is an enforceable boundary only if a separate service principal owns a namespace and denies direct write access to ordinary users and legacy binaries.

The proposal is not explicit about:

- Windows account provisioning.
- ACL inheritance and owner rights.
- Service control/upgrade permissions.
- IPC authentication and authorization.
- Storage root ACL at the user/service/administrator boundaries.
- Separate read and write principals.
- Revocation of stale IPC clients.
- Per-user namespace isolation.
- Whether the catalog is machine-wide or per-user.
- Who may repair or replace the service.

The service architecture can enforce mutual exclusion for its admitted callers, but only where the service itself cannot be bypassed by direct storage access. A user with a write-enabled account or administrator can bypass it, so the claimed ordinary-user boundary is narrower than a security boundary.

### 2.3 Ownership catalog

The live catalog is a stronger authority than a local head or DPAPI signature, but the revision does not define an available catalog implementation.

No implementation in the current repository supplies:

- Cross-process route authority.
- Monotonic route state.
- Tombstone persistence.
- External restore protection.
- Catalog quorum or continuity evidence.
- A catalog transaction model.
- Catalog service identity.
- Catalog recovery/replay behavior.
- Catalog backup promotion rules.

The existing Epoch/CAS code is useful precedent, but it is not an external catalog ([EpochActiveSelectorAuthority.cs:914](../../src/TechToolbox.Agent/SemanticIndexing/EpochActiveSelectorAuthority.cs)). Current-user DPAPI is explicitly not independent authorization ([CanonicalPublicationTrustAuthority.cs:33](../../src/TechToolbox.Agent/Retrieval/CanonicalPublicationTrustAuthority.cs)).

Disposition:

- **D3:** `UNPROVEN GUARANTEE`; external catalog placement and restore isolation are a design requirement, not runtime evidence.
- **D4:** `DESIGN AMBIGUITY`; single catalog activation is stronger than local head plus receipt, but the proposed catalog transaction is not specified.
- **D9:** `UNPROVEN GUARANTEE`; tombstones exist conceptually but have no independent continuity authority.

### 2.4 Head and epoch

The revision defines exact catalog/head equality and a catalog epoch. This prevents a stale in-process process from selecting an old head **if** the process reads the live catalog and owns no local fallback.

Ordinary process rollback is detected. Coordinated administrator compromise or rollback of both catalog and local state is out of scope. Whole-profile restore is acceptable only for governed data, not a restore that includes catalog continuity evidence.

The DPAPI key remains historical provenance. It does not create an admitted writer or independent anti-rollback boundary.

## 3. Disposition of all 14 findings

| ID | Finding | Disposition | Certification result |
|---|---|---|---|
| D1 | Manifest/ledger drain omitted dense, lexical, handoff, and lifetime surfaces | **CONFIRMED ARCHITECTURAL DEFECT, RESOLVED BY DESIGN** | Offline custody replaces the incomplete lock census. Not runtime-proven. |
| D2 | ACL cannot revoke existing handles | **CONFIRMED ARCHITECTURAL DEFECT, RESOLVED BY DESIGN** | Live ACL migration is replaced by shutdown and source withdrawal. User-visible downtime is accepted. |
| D3 | In-profile anchor is not independent | **CONFIRMED ARCHITECTURAL DEFECT, NOT CLOSED** | Independent live catalog is added. Its restore boundary and implementation remain unspecified. |
| D4 | Head and anchor are separate cutover decisions | **CONFIRMED ARCHITECTURAL DEFECT, PARTIALLY CLOSED** | Catalog CAS is one decision, but catalog transaction, prerequisite durability, and unknown-CAS recovery must be defined completely. |
| D5 | Population digest omits exact canonical and physical rules | **DESIGN AMBIGUITY, PARTIALLY CLOSED** | Framing and raw/logical/import manifests are substantial, but parser registry, exact key sets, record ordering, and absence semantics are not implementation code. |
| D6 | No complete legacy process/handle drain | **CONFIRMED ARCHITECTURAL DEFECT, RESOLVED BY DESIGN** | Offline execution withdrawal is a stronger boundary, not a lock/drain implementation. |
| D7 | DPAPI/HMAC is authentication, not admission | **UNPROVEN GUARANTEE, PARTIALLY CLOSED** | Admission is relocated to service/catalog; historical key use is not admitted authority. |
| D8 | Root identity/reparse check is not implementation-ready | **UNPROVEN GUARANTEE, NOT CLOSED** | Pinned handle requirements exist but are not tied to native qualification. |
| D9 | Retired/abandoned IDs can be restored or lost | **UNPROVEN GUARANTEE, NOT CLOSED** | Catalog tombstones are the right direction, but catalog continuity and backup promotion remain unresolved. |
| D10 | SQLite and files are not one atomic commit | **DEFERRED QUALIFICATION** | Explicitly deferred. No false atomicity claim remains in the revision. |
| D11 | Existing Epoch store is parallel, not production authority | **ACCEPTED LIMITATION** | Reuse patterns only. Epoch integration is deferred. |
| A1 | Same-user legacy writers sealed with Tier U | **UNPROVEN GUARANTEE, REPLACED** | Do not use DACL/Tier U as the target guarantee. Offline custody replaces live legacy writers. |
| A2 | Hostile same-user/admin/elevated writers | **OUT OF SCOPE** | Ordinary-user/process isolation is distinct from administrator/security compromise. |
| A3 | Whole-profile restore | **UNPROVEN GUARANTEE, PARTIALLY CLOSED** | Live catalog protects ordinary profile/data restore. Coordinated restore of catalog continuity and data remains out of scope. |

The original `D1/D2/D6` findings are closed as architectural defects in the **proposal**, because the lock-based live migration is removed. They are not runtime findings: actual custody still requires native/deployment proof.

## 4. Product and deployment feasibility

### 4.1 Current product model

TechToolbox is a local-first PowerShell 7.4 module. The manifest exports functions and loads `TechToolbox.psm1` ([TechToolbox.psd1:12](../../TechToolbox.psd1)); module code resolves a C# Agent assembly under the module or source tree ([Resolve-TTAgentRuntimeAssemblyPath.ps1:13](../../Private/AI/Resolve-TTAgentRuntimeAssemblyPath.ps1)) and loads it in the PowerShell process ([Invoke-TechAgent.ps1:739](../../Public/AI/Invoke-TechAgent.ps1)).

This means:

- Concurrent module hosts have different or embedded assembly versions.
- Runtime code runs under the interactive user's identity.
- Storage is commonly resolved under `%LOCALAPPDATA%` plus `Artifacts\semantic-indexing`.
- `TT_LocalDataRoot` can alter the data root.
- Module updates can change code while the old module remains loaded in other hosts.
- SQLite native dependencies are loaded by module code ([Import-TTAgentSqliteNativeDependency.ps1](../../Private/AI/Import-TTAgentSqliteNativeDependency.ps1)).
- PSGallery normally installs a module in a user-writable or system module location.
- A service or catalog is not currently part of the package/runtime contract.

The revised architecture requires an invasive transition from an in-process Agent to a machine or deployment-managed owner.

### 4.2 Restricted service feasibility

| Concern | Result |
|---|---|
| Administrator installation | **Likely required** for machine-wide service and ACL provisioning |
| Service update | Module update cannot safely replace a running service binary; staged side-by-side versioning is required |
| Service identity | A dedicated account or managed service identity plus credential lifecycle is required |
| PSGallery compatibility | Possible as an optional enterprise add-on, not a silent package prerequisite |
| Portable/non-admin mode | Not compatible with the current guarantee |
| PowerShell IPC | Named pipes or a local-only HTTP loopback endpoint must authenticate the calling user/session and bind service protocol versions |
| LocalDataRoot | One catalog/domain route must map to a bounded data root; the caller cannot choose it per request |
| Multi-user | A shared service needs user/domain routing and strict cross-user isolation or per-user service instances |
| Offline operation | Machine/service/catalog availability is a new required dependency |
| Service recovery | Process crash can be recovered by OS; catalog loss, restore, or route ambiguity must be fail-closed |
| Security maintenance | IPC endpoint, ACL, update, credential and recovery tooling become security-sensitive |
| Packaging | PSGallery package must not silently install or update OS components |
| Existing consumers | PowerShell, MCP, indexing/recovery and direct C# calls must route through the same ownership service |

### 4.3 Product classification

**Restricted service:** **OPTIONAL for the current product, REQUIRED only for the hostile same-user/enforced-write guarantee, REPLACEABLE if Dan accepts a narrower threat model or a separate host/administrator deployment.**

For ordinary non-malicious same-user legacy Agents, the offline migration/copy could reduce migration risk without a service. It could use a fresh per-user root plus a per-user catalog and one in-process writer. That would not satisfy the independent catalog or hostile same-user threat. It would remain a data migration, not a same-user security boundary.

The revised "one service plus catalog" is therefore **too much for an implicit PSGallery default**, and **adequately strong only for an enterprise/managed mode**.

If a service is required, the resulting deployment has to be machine-wide or deployment-scoped, with administrator setup and an explicit opt-in. It cannot be supported under portable/non-admin operation without weakening the catalog/ACL boundary.

## 5. Alternative architecture comparison

| Alternative | Exclusion | Migration | Product fit | Certificate |
|---|---|---|---|---|
| Marker/lock plus refusal | No | N/A | Good | Current state; no positive authority |
| Versioned user-owned root | Removes legacy path | Copy/import | Good | Excludes non-malicious legacy code at namespace level; not hostile same-user or backup rollback |
| Explicit migration epoch plus no external catalog | Detectable stale state | Offline copy | Good | Not independent anti-rollback |
| Single-process ownership | Enforces cooperating writers | Offline copy | Fair | User can usually start another process |
| Brokered user/service process | Enforceable through IPC plus storage ACL | Copy/import | Moderate | Requires service and security provisioning |
| Restricted separate service | Strong | Copy/import | Poor for default package | Appropriate only with managed deployment |
| SQLite local catalog | Atomic local transition | Copy/import | Good | Multi-file and legacy direct writes remain separate; anti-rollback weak |
| SQLite plus restricted service | Strong local CAS | Copy/import | Poor/enterprise | Complex but storage-neutral and plausible |
| Hardware-backed external catalog | Strongest | Copy/import | Poor | Product/deployment-dependent, no existing code |

The smallest enforceable architecture depends on owner decisions:

- **Tier U / non-hostile same-user:** retained refusal plus offline copy/import and one current per-user catalog is the largest architecture the product can likely support without a service. It must disclose that same-user reset, direct file edits, and coordinated restore are out of scope.
- **Tier H / hostile same-user:** a service/principal boundary is needed. A catalog may be in the service or backed by an external administration plane.
- **Portable/non-admin:** no service or independent anti-rollback guarantee is possible for a hostile same-user threat.

The revised architecture chooses the strongest Tier H model and does not offer a graceful Tier U fallback. This is a design gap for product feasibility.

## 6. Migration and crash-state analysis

### 6.1 Stable cut

Offline custody is a sound conceptual cut, but the revised text requires an enforceable custody proof before catalog `Frozen`.

The exact cut has to bind:

- Route and source installation.
- Each physical source role and object identity.
- Source data digest.
- Source volume withdrawal.
- Import map and destination digest.
- Catalog transition ID.
- Quiescent service state.

A process census or copy readback alone does not prove write withdrawal.

### 6.2 Import

Import integrity is strengthened by raw and logical manifests, but implementation ambiguities remain:

- Exact parser registry and output for legacy records.
- Exact key encoding for ledger, handoff, policy and operation data.
- Stage/orphan treatment.
- Empty optional roles.
- Duplicate keys.
- Historical incompatible evidence.
- Raw custody of ACL/reparse metadata.
- Independent source/destination projection comparison.
- Which evidence is authoritative for activation.
- Whether unresolved evidence is preserved but blocks activation.

The proposed all-unknown-block rule is conservative and operationally acceptable. It may make migration impractical for valid historical evidence that lacks a complete parser. The parser must support the exact legacy schema or mark that installation unsupported.

### 6.3 Catalog cutover

The catalog's `Preparing -> Frozen -> Verified -> Active` model is more coherent than the original local head/anchor split. The catalog CAS is the proposed cutover. There is still no file/system transaction spanning catalog and immutable storage. This is not a defect if the system uses a pre-prepare/destination-ready rule and classifies missing data after CAS as `RecoveryRequired`.

The following remains insufficient:

- Exact catalog transaction API.
- Unknown commit lookup.
- Pre-CAS storage durability.
- Catalog failure before/after CAS.
- Catalog restore/backup promotion.
- Catalog key and operator credential lifecycle.
- CAS record binding to an immutable destination object, not merely a head digest.

### 6.4 Recovery

Process crash is distinguishable from power loss only with native durability evidence. The revised state machine is reasonable for process crash, but no implementation can currently provide:

- No-fail publication.
- Atomic catalog and receipt evidence.
- Exact identity of a directory or file after process loss.
- Directory-entry durability.
- Power-loss reordering.
- Catalog consistency after host reset.

Until native qualification exists, all post-CAS missing/backing ambiguity must remain `RecoveryRequired`.

### 6.5 Rollback

The revision is robust only against ordinary restore of governed data. It is not robust against restoration of the catalog or coordinated profile+catalog restore. It explicitly excludes coordinated catalog restore, which is honest but narrows anti-rollback.

The revision also permits "retire and abandon" but requires a separate authorization to unseal/resume legacy access. If legacy storage is truly withdrawn, the old system cannot resume without an external re-enrollment event.

## 7. Canonical population verification

The revised encoding is a substantial repair to D5, but it is not yet implementation-ready:

1. Text normalization/NFC is a policy but the legacy parser must prove exact normalized values.
2. The record table names a few key types but omits exact ledger, terminal-handoff, policy, operation and approval schemas.
3. `fact` digest is described as a digest of exact supported bytes, but not the canonical encoding of a legacy JSON record.
4. Reference provenance is defined conceptually, not as an exact typed relation list.
5. Empty/root/optional absence is not enough to prove that an authorized cleaner did not omit a required tree.
6. `entry` SHA-256 over every file is expensive but appropriate for migration.
7. ACL, timestamps and native object identity are outside the logical digest by design and must live in custody evidence.
8. Physical and logical digest comparison must use two independent implementations or at least independent fixture vectors.

The conservative unknown-record block is good. The digest itself is not an access mechanism or anti-rollback mechanism.

## 8. SQLite compatibility

SQLite is appropriately deferred.

It can provide:

- One revision/epoch catalog row.
- Conditional `UPDATE ... WHERE revision=n`.
- Atomic local intent/change records.
- Read snapshots.
- Idempotent replay state.

It cannot:

- Fence legacy files.
- Make external file and DB commit atomic.
- Prove a stable cut.
- Revoke in-process/direct file writers.
- Replace catalog continuity.
- Replace service storage ACL.

SQLite may eventually be the catalog or a storage backend, but it must be behind the independent ownership authority and immutable preparation protocol. A file-backed payload still needs object/directory durable publication.

## 9. Concurrency and adversarial failure matrix

| Scenario | Prevention/detection | State/mutation | Residual |
|---|---|---|---|
| Legacy process retains handles | Source OS/offline storage withdrawal | Mutation ends at custody; no `Frozen` until withdrawal | Backing snapshot/remote/suspended writer not detected absent custody proof |
| Legacy writer restarts | Old storage is not writable/custody proof | No governed mutation | Resumption against writable old backing is outside supported recovery |
| Concurrent dense/lexical writes | Offline custody boundary and service later | No concurrent legacy mutation | Multi-volume ordering unproven |
| Manifest/attempt/ledger/handoff changes | Complete raw + logical census | Changes present at capture only | Historical unsupported evidence blocks activation |
| Active reader | Offline old index unavailable | No active old read | Explicit downtime required |
| Interrupted import | `Preparing/Verified` state | Destination only | Candidate abandon/retry |
| Crash before catalog CAS | No active route | No local authority | Exact replay re-resolves catalog |
| Crash after catalog CAS | Catalog row committed | Missing data -> `RecoveryRequired` | Not positive fallback |
| Catalog corruption | Live catalog validation; backup promotion forbidden | No mutation | Must fail closed |
| Catalog rollback | Out of scope or catalog continuity event; stale local state mismatch | No mutation | Coordinated catalog+data restore excluded |
| Profile restore | Live catalog mismatch or same tuple exact match | No stale activation | Catalog itself restored outside scope |
| Root/reparse swap | Handle/object/parent pinning | Refused | Native proof required |
| Duplicate enrollment | Catalog transition ID/candidate DomainId | One catalog winner | Same operation IDs and duplicate data must still be tested |
| Conflicting epoch claims | Live catalog exact CAS | Loser/refusal | Stale process cannot fall back |
| Service crash | Single instance lock/process restart; catalog lookup | No ambiguity replay | State may remain unavailable |
| Service upgrade | Side-by-side service protocol/ACL/credential model | No live transfer | Upgrade is a deployment authority decision |
| SQLite migration | Deferred | No migration authority | Future qualification |

Detection from direct state is not exclusion. The revision's exclusion comes from service custody, restricted storage ACL, and offline source withdrawal. It does not come from scanning or the catalog.

## 10. Consolidated defects and ambiguities

| ID | Finding | Classification |
|---|---|---|
| R1 | "Offline custody" is not an implementation or native operating-system guarantee | **UNPROVEN GUARANTEE** |
| R2 | Catalog implementation, credential, quorum, restore, and continuity rules are missing | **DESIGN AMBIGUITY** |
| R3 | Catalog and immutable payload storage are not one atomic transaction | **DESIGN AMBIGUITY / DEFERRED QUALIFICATION** |
| R4 | No exact parser/schema registry for canonical logical population | **DESIGN AMBIGUITY** |
| R5 | Handle-based identity and reparse rules are not native-qualified | **DEFERRED QUALIFICATION** |
| R6 | Restricted service is not compatible with the current default package model | **CONFIRMED ARCHITECTURAL DEFECT** |
| R7 | Revision lacks a defined multi-user routing and profile isolation model | **DESIGN AMBIGUITY** |
| R8 | Service upgrade and stale-client revocation are unspecified | **DESIGN AMBIGUITY** |
| R9 | Catalog and service backup/restore authority are under-specified | **CONFIRMED ARCHITECTURAL DEFECT** |
| R10 | The revision has no explicit Tier U fallback for portable/non-admin users | **DESIGN AMBIGUITY** |
| R11 | Copy-time whole-profile/system-volume withdrawal may be operationally impossible | **UNPROVEN GUARANTEE** |
| R12 | Canonical population code may be expensive and incompatible with unknown legacy evidence | **ACCEPTED LIMITATION** |

R6 and R9 prevent a product-level PASS in the current deployment model. R1, R2, R3, R4, R5, R7, R8 and R11 require repair or explicit owner decisions before implementation.

## 11. Owner decisions requiring authorization

1. **Threat model:** Does hostile same-user in-process/privilege use remain in scope?
2. **Service:** Is a Windows service acceptable, and is owner approval to create a machine/deployment service recorded?
3. **Administrator installation:** Is elevation acceptable for service, catalog, ACL, and restore tooling?
4. **Portable/non-admin:** Must the module continue to work with no service or administrator?
5. **Legacy readers:** May the old index remain readable or must it become unavailable during transition?
6. **Downtime:** Is shutdown and complete source withdrawal acceptable?
7. **Catalog authority:** May an external catalog/database live outside the user profile and module package?
8. **Catalog restore:** Is coordinated catalog restore out of scope, or must a hardware/administrative continuity mechanism be added?
9. **Multi-user:** Is data one deployment-wide domain or separate per-user domains?
10. **Migration scope:** Is byte-exact legacy import mandatory? Which unsupported evidence must block activation?
11. **Direct access:** May old or new storage be directly mounted/read outside the module?
12. **Tier U fallback:** If a service is rejected, is read-only advisory/containment accepted instead of positive GC authority?

No owner decision in this list was made by this certification.

## 12. Implementation readiness

The revised architecture is not ready for direct production implementation, but the following can proceed as isolated non-destructive engineering:

- Catalog/route/head/tombstone state codecs.
- Inert catalog CAS and exact replay fixtures.
- Descriptor/root/custody-adapter interfaces.
- Canonical raw/logical/import manifest golden vectors.
- Parser registry and strict legacy schema inventory.
- Read-only migration planner and independent destination verifier.
- Fixture-only offline custody and import state machine.
- Process crash fault injection.
- Service protocol and storage adapter interfaces, but no installer/service process.
- Writer and reader coverage inventory.

Missing before implementation:

- Catalog implementation and trust boundary.
- Exact service account and ACL model.
- IPC authentication and update protocol.
- Complete legacy parser/schema registry.
- Native handle/identity qualification contract.
- Multi-volume custody proof.
- Power-loss durability contract.
- Exact restore boundary.
- Multi-user routing.

## 13. Recommended next engineering campaign

**Campaign: Governed-storage contract foundation, fixture-only**

First deliver:

1. A threat-model and product-mode decision matrix.
2. An inert ownership catalog interface with exact CAS semantics.
3. The canonical population parser registry and golden vectors.
4. Offline custody and import state-machine fixtures.
5. Root/identity/custody adapter contracts.
6. Exact replay/crash/retirement tests.
7. A complete writer/reader route inventory.
8. A service-on/off product feasibility document.

Do not implement or install:

- A Windows service.
- Machine/account/ACL provisioning.
- A catalog in a real user profile.
- Native custody or migration.
- A real Storage/TT_LocalDataRoot cutover.
- SQLite migration.
- Positive GC effects.

The largest coherent safe increment is a documentation-and-fixture campaign. It should precede any service or catalog implementation.

## 14. Final disposition

**REPAIR_REQUIRED**

The revision substantially repairs Luna's original defect ledger:

- D1/D2/D6 are converted from live lock/drain problems to a defensible offline-custody model.
- D4 receives a coherent catalog cutover direction.
- D5 receives a much more complete population/custody schema.
- D7/D11 are narrowed to honest service/catalog and pattern reuse boundaries.

The revision still cannot be certified for implementation or deployment:

- The independent catalog is not a concrete, restorable, continuously available authority.
- The restricted service is incompatible with a default non-admin PSGallery package unless a separate managed mode is authorized.
- Multi-user routing, update, IPC, identity, and ACL details are missing.
- Canonical parser/schema coverage is not complete.
- Native custody and handle/root/power-loss guarantees are unproven.
- Catalog plus local payload state is not one transaction, and recovery is required if prerequisites disappear.

The revision is a credible **managed-deployment architecture**, not a drop-in local-first architecture.

Next action: owner decision on threat model and service deployment, followed by an inert catalog/population/custody fixture campaign. Then a separate Luna delta review should certify only static contracts. Native and real deployment certification remain distinct gates.
