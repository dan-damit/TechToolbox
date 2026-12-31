# Independent consolidated delta certification

**Campaign:** `IA-0002-D05-P2-CERT-REPAIR`  
**Review completed:** 2026-12-31T18:59:56Z  
**Overall disposition:** **FAIL** because CERT-03 remains open.  
**P2 status:** Inactive and unauthorized.

## Scope and method

This is the independent, read-only review authorized by the current certification task. It covers the repair authorization and closeout, the previous independent report, the historical campaign records, both candidate profiles, the driver, the 35-entry repair manifest, the restore and compiler evidence, all 14 existing negative-probe outcomes, the regression record, and repository preservation. Hashes and recorded command transcript identities were recomputed from the existing files.

No implementation, candidate, historical evidence, or authorization was changed. No restore, build, compilation, test, discovery, MSBuild target, network operation, or negative probe was run. The only files created by this review are this report and the separate, consolidated defect ledger. No Git staging, commit, reset, clean, or stash was performed.

The repair closeout's CERT-01 and CERT-02 conclusions are upheld with limitations. Its CERT-03 PASS is not upheld: the repaired compile profile is bound to the approved root, but the restore-only profile actually used for restore is not. The repair closeout and historical artifacts remain unchanged.

## Consolidated dispositions

| Finding | Certification | Closure state | Independent conclusion |
|---|---|---|---|
| CERT-01: historical task identity | **PASS_WITH_LIMITATIONS** | **ACCEPTED LIMITATION** | The original task bytes remain unavailable. The discrepancy does not change the measured candidate inputs, but the earlier campaign's exact authorization content cannot be certified. |
| CERT-02: offline assurance | **PASS_WITH_LIMITATIONS** | **CLOSED** | Evidence supports candidate-local source/cache configuration and observed local resolution, not OS-level network isolation. The repair documentation states that distinction accurately. |
| CERT-03: source and candidate-root enforcement | **FAIL** | **OPEN** | The compile profile is materially repaired and its recorded checks pass, but the active restore profile derives its root from caller input and does not enforce the authorization-bound root or reparse-point checks. |

The full measured repair candidate's recorded default-pruned graph and controlled Csc invocation are supported. That technical result does not cure the restore-profile authorization gap or authorize P2.

## CERT-01 - historical task identity

**Original defect.** Historical campaign records identify a task at a mutable `CurrentTask.txt` path as SHA-256 `DDAE1D12197A903FECEA0DD8AC59AF5EBA4FAC8330D35AD898A268999099FE5A`. The authorization and evidence index disagree about its line count (273 versus 385). Those original bytes were not recovered.

**Repair and reconciliation.** The repair recorded the historical identity without rewriting the old authorization or index, and retained its own repair-task identity. The repair task is present at `C:\repos\TechToolbox\AI\Tasks\CurrentTask.txt` with SHA-256 `9155E29CD2ACB6E1F2602A09C5243B8974C30E68150897D6EEDCE49929CDFDAF` (448 lines). The current AppData task is a later, separate certification prompt, SHA-256 `078CEE...859D` (471 lines); it is not the repair task or the unavailable historical task. An earlier reviewed task snapshot was also distinct. These identities must not be substituted for one another.

**Independent evidence and validation.** The historical task hash is present in the campaign records, but the bytes matching it are unavailable in the reviewed material. The repair authorization's hash matches its recorded value (`18EBC772F1E3B52D308812A23FF404CAA98C8A02F0028228775CAACBBDB7BA75`), and the repair candidate manifest binds candidate files, not the missing historical task. The recorded Csc and restore inputs therefore can be checked independently of the unavailable task content. No evidence reviewed demonstrates that the historical authorization was altered during the campaign; missing bytes mean its exact contents cannot be confirmed.

**Remaining limitation and disposition.** The exact original governing text, its line count, and its authorization scope remain uncertifiable. This is an accepted historical-evidence limitation, not proof of tampering. It does not contradict the measured repair candidate graph or compiler inputs. **PASS_WITH_LIMITATIONS; ACCEPTED LIMITATION.**

## CERT-02 - offline assurance

**Original defect.** Earlier evidence used wording stronger than its local-source restore configuration could prove, conflating configured local-only behavior with enforced network denial.

**Repair.** The repair closeout now distinguishes configured source restrictions, observed local resolution, absence of recorded network activity, and enforced isolation. It expressly states that process/OS network denial was not established.

**Independent evidence and validation.** The offline NuGet configuration clears inherited package, fallback, and audit sources. Recorded restore commands use the repair candidate's local feed and package cache, disable audit and fallback paths, and use locked restore. The restore logs name the local source and record the 13-package graph. The authorization itself says this is not enforced network isolation. The command transcript index has 24 entries; all 24 recorded transcript SHA-256 values match their corresponding current log files. No network probe was run.

**Remaining limitation and disposition.** These records establish local-source configuration and observed resolution only. They are not network telemetry and do not establish that unrelated processes or the restore process were technically unable to access a network. The repair documentation no longer claims that they do. Network isolation was not required by the governing authorization. **PASS_WITH_LIMITATIONS; CLOSED.**

## CERT-03 - source integrity and root authorization

### Compile/source profile repair

**Original defect.** The earlier compile profile computed authored-source hashes without comparing all of them to approved identities, and used a caller-derived root rather than pinning the campaign's exact absolute root.

**Repair and independent validation.** The repaired [CandidateProfile.targets](./CandidateProfile.targets) binds the compile project, profile, Test SDK main source, and intermediate directory to `C:\Users\dan\IA-0002-D05-P2-CertRepair`. It enumerates the 11 authored sources with approved SHA-256 values, separately binds the package-derived main, checks source inventory and duplicate/missing/unexpected inputs, and rejects reparse points on checked paths. The 11 authored-source identities match the repair manifest and actual candidate bytes. The candidate manifest has 35 mappings, each independently reported by the prior read-only review as source/candidate hash-consistent.

The repaired [ExplicitCaseDriver.cs](./ExplicitCaseDriver.cs) binds the repaired profile hash. Current identities are:

| Artifact | Current SHA-256 |
|---|---|
| Compile profile | `1BA9794E7E00C023520DC828119DABE64B82276D33CFA20BE0B7AA4F36954360` |
| Explicit-case driver | `F9DB242C06D427F439A65CE4748EA1BFA3832A3E0986AB06D7D9485EF804CB12` |
| Restore-only profile | `64698E7A9FE825EAB685A65250375AF1C6744E39E5418BFAC82C67832A566B60` |
| Candidate-input manifest | `7C8290F659B21CEB682EDB94AF9F8B3F643F57384E9E89114D68051D98BB162C` |

The profile and driver hash changes match the authorized repair and closeout records. This validates the compile-side correction; it does not establish equivalent enforcement by the separate restore-only profile.

### Remaining restore-profile defect

The active [D05P2RestoreProfile.targets](./D05P2RestoreProfile.targets) computes `_D05P2RestoreRoot` by normalizing caller-controlled `D05P2CandidateRoot`. Its in-scope conditions reject the repository root, Git markers, a drive root, and mismatched project/profile/property paths, and constrain feed/cache paths beneath that derived root. They do **not** compare the derived root with the repair authorization's literal `C:\Users\dan\IA-0002-D05-P2-CertRepair`. The profile also has no reparse-point check.

Consequently, a different non-repository root containing the expected project and profile can satisfy the root, project, profile, feed, and cache comparisons when the caller supplies matching paths. That is a demonstrated static authorization gap. It is not evidence that a redirected restore occurred: the recorded restore used the approved root, and no alternate-root probe was run. The 14 recorded negative probes exercise the repaired compile profile; none establishes that the restore-only profile rejects a different candidate root.

**Validation assessment.** The recorded positive command and locked restore used the approved root. The compile log contains an actual successful Csc task, with 15 sources and 181 references; analyzers were skipped. All ten analyzer file hashes match the regression record, and each analyzer identity appears in the recorded Csc task. No test, discovery, VSTest task, or compiled-assembly execution is recorded. These successes establish what happened at the approved root, not that the restore profile would reject another root.

The 14 existing negative probes all recorded exit code 1 and their expected guard diagnostics. All 24 command transcript hashes match. The restoration log has 13 rows because the two root-only probes did not mutate files, while the source-path substitution probe restored two absent paths; the logged restored hashes/absences match the final state. No probe was rerun. The restore-profile root defect is outside those probes.

**Remaining limitation and disposition.** The compile profile's reparse checks are point-in-time checks, not OS-level isolation against concurrent filesystem changes or invocation paths that bypass the profile. More importantly, the restore-stage root is not authorization-bound and its path has no reparse check. Until the restore profile is corrected and appropriately validated, end-to-end candidate-root authorization cannot be certified. **FAIL; OPEN.**

## Regression, evidence, and preservation

The repair evidence supports the following measured regression results:

- The historical and repaired lock files and 13-package default-pruned graph match; Newtonsoft.Json `13.0.1` remains selected and System.Reflection.Metadata remains absent from that graph.
- Compiler inventory comparison after candidate-root normalization records 15 sources, 181 references, and 10 analyzer inputs. Analyzer identities and SHA-256 values were checked against the actual recorded Csc task and regression values.
- Seven TestHost/Runner package-copy assets were hash-checked against archive entries, caches, and profile values; five are selected and two x86 alternatives are unselected.
- The Csc task completed successfully in the existing evidence with analyzers skipped. This certification did not compile or execute anything.
- The reference assembly hashes match between historical and repair candidates, while the main assembly and PDB hashes differ. The generated editorconfig difference is limited to the candidate `ProjectDir`; this does not fully explain the main DLL/PDB differences. Retain a reproducibility limitation and make no byte-identical-output claim.

Key repair evidence identities:

| Evidence | SHA-256 |
|---|---|
| Repair authorization | `18EBC772F1E3B52D308812A23FF404CAA98C8A02F0028228775CAACBBDB7BA75` |
| Candidate-input manifest | `7C8290F659B21CEB682EDB94AF9F8B3F643F57384E9E89114D68051D98BB162C` |
| Commands log | `3524D9B797714D4B69FA52A6A05880D3B7E8279C83DD5749EEF2D3A7591E9A53` |
| Restoration log | `B8D7243C907E12E8F74A2A7F8A0006F63A345F2D0E635D9628145798D8B25435` |
| Locked-restore log | `E2DF48EEE65A7219019E99EFA1BC1A92D903952B58D5D8DDB4C5F2FCBE1F114B` |
| Csc diagnostic | `67CD73A18549AD994C3EF930CEAB3E0F94D09AE07E6A9EC38087501D336D742E` |
| Regression record | `F883D8A00DA68DACB42F919350E7F6402E7E64A25EC7514BA0D9DADE2260B91F` |

Repository preservation checks found parent HEAD `7e5d974ab918a0973779e08277ca6dcebe863bc1`, Agent HEAD/gitlink `b2630a09d56cd38c932ddd7c927c127a330c0280`, and clean indexes. The existing `.gitignore` modification, Agent worktree state, and untracked preparation directory were treated as pre-existing owner state and not disturbed. No staging or commit occurred. Historical authorization and evidence records were not rewritten.

## Deferred and out-of-scope matters

The no-pruning `NU1102` branch remains deferred and was not reopened. Publisher authenticity, signer trust, and historical custody are not established by file hashes and remain separate governance matters. Tests, discovery, native feasibility, Stage 2, output execution, production integration, and P2 activation were not evaluated and remain unauthorized. P2 remains inactive.

## Final certification

**Certified with limitations:** the recorded repair candidate's default-pruned dependency graph, local-source restore behavior, compile-side source/profile checks, and successful controlled Csc evidence at the approved root.

**Not certified:** end-to-end root authorization during restore, because the restore-only profile accepts caller-selected non-repository roots; byte-identical build reproducibility; exact contents of the unavailable historical task; network isolation; publisher/signer/custody claims; and any test, execution, production, or P2 readiness.

**Required next action:** correct the restore-only profile to enforce the literal repair-authorized root and reject relevant reparse paths. Update the profile/candidate/hash bindings as needed, then obtain separately authorized validation and a fresh independent certification. Do not activate P2.
