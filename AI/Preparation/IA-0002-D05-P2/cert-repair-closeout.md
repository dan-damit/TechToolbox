# IA-0002-D05-P2 certification repair closeout

Campaign `IA-0002-D05-P2-CERT-REPAIR` is preparation only. This is an implementation handoff, not independent certification or execution approval. See [repair authorization](./cert-repair-authorization.md) and the [independent certification](./independent-certification-report-20261231T181714Z.md).

| Finding | Disposition | Result and next action |
|---|---|---|
| CERT-01: historical task identity | **BLOCKED** | Reconciled the identities additively. The original task bytes were not recovered. Retain the limitation unless an original archive can be verified against the recorded SHA-256. |
| CERT-02: offline assurance | **PASS** | Corrected the evidence interpretation below. Enforced isolation remains **NOT EVALUATED**; a stricter claim requires separately authorized isolation and evidence. |
| CERT-03: candidate profile enforcement | **PASS** | Bound the profile to the new authorized root and all 11 authored sources; verified with an isolated compile and rejection probes. Request independent delta certification of this binding and its evidence. |

## Protected baseline

Parent HEAD `7e5d974ab918a0973779e08277ca6dcebe863bc1`; Agent HEAD and parent gitlink `b2630a09d56cd38c932ddd7c927c127a330c0280`. Parent index `26224D154E59BA7A1437C5A09FDE8EACC1FB967D527303A36EEECB32AB745AF6`; Agent index `4BD85F9624A60CF90B3A57F82B902F872CD58ECA784A275D1EA14787F48E6B76`. Before repair and after validation these matched the [protected baseline](./protected-baseline-manifest-20261231T173709Z.json), as did the five protected native-gate files, project, build props, SDK selection, P1 deposit and custody/review records, and owner-modified ignore file. Both staged diffs were empty. The historical candidate and historical records were read-only. No production source, owner modifications, task file, or Git state was changed.

## CERT-01: task reconciliation

| Observation | SHA-256 | Date and evidence |
|---|---|---|
| Historical candidate-evaluation task | `DDAE1D12197A903FECEA0DD8AC59AF5EBA4FAC8330D35AD898A268999099FE5A` | Historical authorization, baseline, and evidence index. The index says 385 lines; the authorization says 273. |
| Task observed by independent certification | `9D4833DFAF853795FEFDDF8DEA9F8BD33C736ED3E0930DD87C8275C3DA458563` | 491 lines; last write `2026-12-31T18:17:04Z`, after the retained historical compile and restore artifacts (last writes `17:51:37Z` and `18:00:39Z`). |
| This repair task | `9155E29CD2ACB6E1F2602A09C5243B8974C30E68150897D6EEDCE49929CDFDAF` | 448 lines read by `Get-Content`; last write `2026-12-31T18:33:46.1400796Z`; submitted directly to authorize this repair. |

The earlier campaign bound its authorization to the bytes at a mutable path but did not retain a matching copy in its evidence. A SHA-256 scan of files under `AI\Tasks`, inspection of the historical evidence, and `git log --all --format=%H -- AI/Tasks/CurrentTask.txt` followed by `git ls-tree`/`git cat-file blob` (77 distinct task blobs hashed raw and with CRLF) did not recover the bytes. The last tracked change was the October 24 removal (`feea1fbb08a8d246ed4820517c8d600cdfe385aa`). The observations establish that different tasks occupied the path. The current direct submission establishes legitimate use of that path for this repair, and the previous timestamps are consistent with later replacement, but do not establish who made the intervening change, exactly when, or whether the earlier task was authorized as recorded.

The task is a governing input in the historical index, not a candidate materialization, package, project, or compiler input. Its replacement does not change the measured dependency graph or Csc inputs. All other 24 historical index entries hash-match using their proper candidate paths and the two preserved predecessor copies identified below. Historical authorization-content verification remains unavailable. This repair binds its own task, report, and candidate without substituting them into the historical record.

## CERT-02: offline assurance

| Claim | What the evidence supports |
|---|---|
| A. Configured offline behavior | The [NuGet config](./D05P2Offline.NuGet.Config) clears inherited package, fallback and audit source lists. The commands restrict sources and packages to the candidate-local feed/cache, disable audit, workload resolution/notifications and framework/targeting/runtime pack downloads, and use locked restore. |
| B. Observed local dependency resolution | The historical logs and fresh restore reported only the candidate-local feed and installed local SDK/framework paths. The locked graph and selected assets were compared directly; they match. |
| C. Absence of recorded network activity | No remote feed or package download is recorded in the reviewed restore evidence. These logs are not traffic or process-level network telemetry. No network probe was performed. |
| D. Enforced prevention | **Not established**. Neither source restrictions, observed resolution, nor lack of recorded activity proves OS/process-level denial. No isolation control was added. |

This supersedes, for current interpretation only, `networkAccess: false` in the [historical evidence index](./candidate-evaluation-evidence-index-20261231T173709Z.json) and the absolute wording in the [historical closeout](./candidate-evaluation-closeout-20261231T173709Z.md). The historical artifacts were not rewritten.

## CERT-03: implementation and bindings

The previous profile compared the root only to a caller-derived structure and logged source hashes without pinning ten of the eleven authored files. The [repaired profile](./CandidateProfile.targets) pins the literal approved validation root, exact project/import path, and candidate-local Debug intermediate location. Windows path normalization and case-insensitive equality accept equivalent spellings without using a root prefix as authorization. The guard checks for reparse points along the bound source/project/profile and intermediate paths and on the pre-Csc files. It is not a sandbox for arbitrary untrusted MSBuild files, concurrent filesystem changes, or an invocation that bypasses the profile. The reviewed import set and external hash bindings are part of the validation boundary.

The authoritative authored-source manifest is the profile's `D05P2AuthoredCompile` table: the ten independently measured authored files plus the separately certified P1 overlay. Exact inventory, duplicate, presence, and hash checks operate on the approved paths; an unapproved `.cs` in the isolated test tree is also rejected. The package-owned Test SDK `Main` has its own approved hash. The existing pre-Csc inventory guard still requires exactly 15 sources; it rechecks approved input hashes and measures the generated assembly info, global usings, and target-framework attributes after generation. These three SDK outputs are not treated as pre-existing authored files. The 14 package compile references are checked against the measured locked package selection, the 167 framework assemblies against the installed 10.0.16 reference pack, and ten analyzer paths/hashes against the prior Csc baseline; analyzers remained disabled. These measurements do not impose authored-source provenance rules on SDK or package binaries.

| Binding | Prior SHA-256 | Repair SHA-256 |
|---|---|---|
| Candidate profile | `7AA61A0BB98BF29E7F287A0AFF1337148986516EC6D8D86A3536AD9DB7C86095` | `1BA9794E7E00C023520DC828119DABE64B82276D33CFA20BE0B7AA4F36954360` |
| Explicit-case driver | `A164A1A1D4948FBF2DE62A7BBB4BC70479659E7B74DD0A0AF91E177D462C5E3A` | `F9DB242C06D427F439A65CE4748EA1BFA3832A3E0986AB06D7D9485EF804CB12` |
| Candidate materialization manifest | `955C2B3F4063EF29F8502FB794DBEBC7FB26B85876EA4FB54885E19409E95FC5` | `7C8290F659B21CEB682EDB94AF9F8B3F643F57384E9E89114D68051D98BB162C` |
| Repair root authorization | Not applicable | `18EBC772F1E3B52D308812A23FF404CAA98C8A02F0028228775CAACBBDB7BA75` |

The prior profile bytes remain under `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\Preparation\D05P2`. The prior driver bytes are archived at `evidence\ExplicitCaseDriver.before.cs` under the new candidate. Both match their historical hashes. The current [driver](./ExplicitCaseDriver.cs) differs only in the profile hash literal; the binding was verified statically, not by running the driver. The new manifest binds 35 mappings: the prior 34 evaluated inputs with the repaired profile substituted, plus the unchanged locked graph copied as a pinned input. The reviewed restore-only profile and NuGet config were carried forward without changes. Their route is used only for the fresh candidate's locked restore; it is not the compiler-input guard.

## Validation and regression

Evidence root: `C:\Users\dan\IA-0002-D05-P2-CertRepair\evidence`. The archived `d05-validate.ps1` records the copy, preflight, restore, verification, compile and negative-probe commands. `commands.log` records each exact MSBuild invocation, exit code and transcript hash; all 24 transcript hashes were rechecked. The first negative harness invocation stopped before any mutation because a helper was scoped incorrectly; after correction all probes and restoration checks completed.

1. **Static and safety gate:** Target-free preprocessing/evaluation exited 0. The profile was parsed/imported under SDK 10.0.405, the 11 authored manifest hashes independently matched the certified source mappings, and 11 evaluated sources/three direct package references/no project references were observed. Resolved imports were under the candidate or installed SDK only; the restored package imports matched the historical audited bytes. Test SDK's hook only adds `Main`; runner/TestHost props supply copy items. CodeCoverage's nested MSBuild task received no projects and did not write the source-root map. No package `Exec` or custom task hook was introduced.
2. **Positive:** Locked restore and initial guard exited 0. A no-restore `Compile` exited 0 with zero warnings/errors and actual Csc task 61, `SkipAnalyzers=True`, and no VSTest execution, discovery, or output execution. A canonical-equivalent root spelling using mixed case, alternate separators, and `..` also passed. All 15 source, 181 reference, and 10 analyzer hashes matched the historical baseline after normalizing the candidate location.
3. **Negative:** Each guard-only probe exited 1 with its intended diagnostic before any Csc task could run. Outcomes are below. Backups and `finally` restoration preserved all changed hashes and removed temporary items. The final restored guard exited 0; the regression script separately rechecked the recovered candidate mappings and absence of residual reparse points.
4. **Regression:** The 13-package `net10.0` target graph and selected assets match. Newtonsoft.Json `13.0.1` remains selected and System.Reflection.Metadata remains absent from the default-pruned NuGet graph. The lock SHA-256 remained `6E9A90B287F48CB7779F21CC84894616E05960C79324C9D79BB4CE071BC7E41B`. All seven runner/TestHost archive and extracted identities matched; the same five x64 copy items retained link and copy metadata. The generated editorconfig changed only by the candidate path; the installed SDK analyzer config and the three SDK-generated C# source hashes matched. The reference assembly SHA-256 matched; the main assembly and PDB did **not**. Exact new outputs are in `regression.json`.

| Negative probe transcript stem | Expected rejection observed |
|---|---|
| `modified-authored`, `incorrect-approved-hash`, `modified-p1-overlay` | Approved SHA-256 mismatch; the latter specifically identified P1. |
| `missing-authored` | Required source path missing. |
| `unexpected-authored`, `substituted-authored-path`, `missing-manifest-entry`, `duplicate-source` | Authored manifest or evaluated compiler inventory mismatch. The path substitution used byte-identical content. |
| `incorrect-candidate-root`, `sibling-root-prefix` | Root authorization failure, including an attempted global-property override in the sibling case. |
| `unexpected-copied-asset`, `modified-package-copy`, `missing-package-copy` | Copy inventory mismatch, copied-file hash mismatch, and missing package file respectively. |
| `candidate-reparse-ancestor` | Rejected a junction to otherwise unchanged candidate files. |

| Evidence under new candidate root | SHA-256 |
|---|---|
| `evidence\commands.log` | `3524D9B797714D4B69FA52A6A05880D3B7E8279C83DD5749EEF2D3A7591E9A53` |
| `evidence\restoration.log` | `B8D7243C907E12E8F74A2A7F8A0006F63A345F2D0E635D9628145798D8B25435` |
| `evidence\restore-imports.xml` | `67777E1DF7624B31B603244D4EDC422A05FFDAAA3E46C0F430FD1A63E35D04F1` |
| `evidence\expanded-project.xml` | `5EF2789C593C94F6CC887554BA1D3530F15A068D727434478DF4230930314B3F` |
| `evidence\locked-restore.log` | `E2DF48EEE65A7219019E99EFA1BC1A92D903952B58D5D8DDB4C5F2FCBE1F114B` |
| `evidence\csc-diagnostic.log` | `67CD73A18549AD994C3EF930CEAB3E0F94D09AE07E6A9EC38087501D336D742E` |
| `evidence\regression.json` | `F883D8A00DA68DACB42F919350E7F6402E7E64A25EC7514BA0D9DADE2260B91F` |
| `evidence\d05-validate.ps1` | `39FF694BF2349F2E9361D3689F9E830DA389622790FDB8B0EF7080FEAAC8FE15` |
| `evidence\d05-regression.ps1` | `DC6B8522A464C10225CFB64D8A3DDA094CE8C3BB0149CC45A8E3D6FD519CC81C` |

## Independent handoff

Recompute the repair authorization, profile/driver/candidate binding, input mappings, and evidence hashes. Check the original task limitation remains explicit; confirm the local-source evidence is not treated as an isolation attestation. Review the repaired guard against the recorded rejection and normalization cases and reconcile the controlled Csc inventory with the historical one. This handoff needs no new execution. Publisher authenticity, signer trust, historical custody, and the deferred no-pruning `NU1102` branch remain blocked. Tests, discovery, native probes, Stage 2, candidate assembly execution, production integration, and P2 activation were not evaluated and remain unauthorized.
