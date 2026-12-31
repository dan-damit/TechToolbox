# Independent candidate-evaluation certification

**Campaign:** `IA-0002-D05-P2-CANDIDATE-EVALUATION-20261231T173709Z`  
**Review:** read-only independent certification  
**Overall disposition:** **PASS_WITH_LIMITATIONS** for the narrowly measured default-pruned `net10.0` candidate graph and controlled compilation. This is not execution readiness or P2 authorization.

## Scope and basis

This review examined the campaign authorization, closeout, evidence index, correction ledger, protected baseline, handoff, preparation profiles and driver, candidate manifest, restore/assets/lock evidence, package-copy evidence, negative-test logs, compiler inventory and diagnostic log, and current Git state. Hashes and dependency relationships were recomputed from the files. No restore, build, test, discovery, native probe, candidate mutation, network operation, Git mutation, or P2 execution was performed by this reviewer. This report is additive; historical campaign records were not changed.

Primary records: [authorization](./candidate-evaluation-authorization-20261231T173709Z.md), [closeout](./candidate-evaluation-closeout-20261231T173709Z.md), [evidence index](./candidate-evaluation-evidence-index-20261231T173709Z.json), [correction ledger](./engineering-correction-ledger-20261231T173709Z.json), [protected baseline](./protected-baseline-manifest-20261231T173709Z.json), and [independent handoff](./independent-certification-handoff-20261231T173709Z.md).

## Consolidated disposition

| Area | Disposition | Independent conclusion |
|---|---|---|
| Authorization and protected baseline | **PASS_WITH_LIMITATIONS** | Git identities, indexes, protected files, and owner changes reconcile. The historical task bytes named by the campaign are no longer present at `CurrentTask.txt`, so their exact contents cannot now be independently re-verified. |
| Candidate materialization | **PASS** | All 34 source-to-candidate mappings match their recorded SHA-256 values; no unexpected manifest content or reparse points were found. |
| Offline restore | **PASS_WITH_LIMITATIONS** | The recorded restore selected the candidate-local feed/cache, disabled audit/fallback sources and download paths, and repeated locked restore preserved assets and lock hashes. This proves source configuration, not technical network isolation. |
| Default-pruned dependency graph | **PASS** | The 13-package `net10.0` graph, dependency edges, selected versions, lock entries, and targeting-pack pruning evidence reconcile. |
| No-pruning branch | **BLOCKED** | The recorded alternate restore failed with `NU1102`; no retention graph is established. This does not invalidate the default-pruned graph. |
| MSBuild imports and target behavior | **PASS_WITH_LIMITATIONS** | The 105-import report has 13 candidate imports, 92 installed-SDK imports, and no external imports. Relevant package hooks were inspected; the CodeCoverage nested MSBuild task received no projects. The profile is not itself a complete pin of the campaign root and every authored source hash (finding CERT-03). |
| Runner/TestHost copy policy | **PASS** | All seven approved archive entries match extracted files and profile hashes; five x64 assets are selected, with the expected copy metadata. All four negative probes failed with their expected diagnostics and recorded restoration. |
| Compiler inputs and controlled compile | **PASS** | The diagnostic records an actual successful Csc task for 15 sources, 181 references, and 10 analyzer inputs. All inventory file hashes match current files; analyzer execution was skipped. No test or discovery target ran. |
| Negative validation | **PASS_WITH_LIMITATIONS** | Final probe logs, restoration hashes, and cleanup reconcile. The initial harness-recovery event is supported by the correction ledger and final identities, but its original failed-run transcript is not separately retained. |
| Engineering corrections | **PASS_WITH_LIMITATIONS** | Final profile/driver binding and final measured results reconcile. Earlier profile/driver bytes are unavailable for line-by-line before/after review. |
| Evidence integrity | **PASS_WITH_LIMITATIONS** | 24 of 25 indexed entries exist and match their recorded hashes. The sole mismatch is the current, later-updated task file; nested restore, negative-probe, and other evidence hashes checked here match. |
| Publisher authenticity, signer trust, historical custody | **BLOCKED** | Hashes establish byte identity only. These trust claims remain not established. |
| Tests, discovery, native probes, output execution, production integration, P2 activation | **NOT EVALUATED** | These operations were outside the campaign and remain unauthorized. |

## Phase findings

### A. Authorization, baseline, and repository preservation

The recorded parent HEAD `7e5d974ab918a0973779e08277ca6dcebe863bc1`, Agent HEAD and gitlink `b2630a09d56cd38c932ddd7c927c127a330c0280`, parent index SHA-256 `26224D154E59BA7A1437C5A09FDE8EACC1FB967D527303A36EEECB32AB745AF6`, and Agent index SHA-256 `4BD85F9624A60CF90B3A57F82B902F872CD58ECA784A275D1EA14787F48E6B76` match the current repository. The five native-test gate hashes, P1 deposit, P1 custody record, independent-review record, and owner-modified `.gitignore` also match the protected baseline. No parent or submodule staged diff was present, and the observed HEADs are unchanged. The `.gitignore`, Agent worktree changes, and ignored preparation records were left untouched; the campaign records were checked explicitly by path rather than relying on normal untracked-file status.

**Task identity discrepancy:** the campaign authorization and evidence index record `CurrentTask.txt` as SHA-256 `DDAE1D12197A903FECEA0DD8AC59AF5EBA4FAC8330D35AD898A268999099FE5A` and 385 lines (the authorization separately says 273 lines). The file currently at that path is 491 lines with SHA-256 `9D4833DFAF853795FEFDDF8DEA9F8BD33C736ED3E0930DD87C8275C3DA458563`, last written `2026-12-31T18:17:04Z`. The candidate restore/compile evidence is timestamped earlier, around 18:00Z. This timing is consistent with the mutable task path having been replaced after the candidate campaign, not evidence by itself of in-campaign tampering. The former bytes are not available in the campaign directory, however, so the claimed historical task identity and exact original authorization cannot be recomputed. The current direct user request authorizes this read-only certification; it does not retroactively prove the earlier task contents.

### B. Candidate materialization

The candidate root is `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate`; its manifest records 34 mappings and SHA-256 `955C2B3F4063EF29F8502FB794DBEBC7FB26B85876EA4FB54885E19409E95FC5`. For every mapping, the recorded source file and candidate file both exist and independently hash to the manifest value. The manifest's `unexpectedContent` list is empty. The inspected candidate tree had no reparse points. The effective import list contains no path outside the candidate or installed .NET SDK.

The manifest's claim that the candidate root was absent at campaign baseline is a historical assertion and cannot be reconstructed from the current tree alone. The actual materialized candidate inputs, including the corrected profile and local package archives, are independently hash-consistent.

### C. Offline restore and D. dependency graph

The [offline NuGet configuration](./D05P2Offline.NuGet.Config) clears configured package sources, fallback folders, and audit sources. The recorded final command separately supplies only the candidate-local feed and package cache, uses locked restore, disables NuGet audit, fallback folders, targeting-pack downloads, transitive framework-reference downloads, and the workload resolver. The corrected final restore and repeat both exited 0; the recorded `project.assets.json` and `packages.lock.json` hashes remained unchanged. The final restore log names only the candidate-local configuration and feed. No package-download item was resolved.

These artifacts establish a local-source restore configuration and no remote feed in the restore logs. They do **not** establish that operating-system network access was technically impossible or that no unrelated process-level network call could occur. The evidence index's `networkAccess: false` and absolute “no network access” wording are stronger than the evidence supports (CERT-02).

For SDK `10.0.405`, target `net10.0`, with pruning enabled, the `project.assets.json`, lock file, and closure ledger reconcile to these 13 packages:

| Identity | Relationship | Resolved dependency edges |
|---|---|---|
| `Microsoft.NET.Test.Sdk/17.11.1` | Direct | `Microsoft.CodeCoverage/17.11.1`; `Microsoft.TestPlatform.TestHost/17.11.1` |
| `xunit/2.9.2` | Direct | `xunit.analyzers/1.16.0`; `xunit.assert/2.9.2`; `xunit.core/[2.9.2]` |
| `xunit.runner.visualstudio/2.8.2` | Direct | None |
| `Microsoft.CodeCoverage/17.11.1` | Transitive | None |
| `Microsoft.TestPlatform.ObjectModel/17.11.1` | Transitive | None |
| `Microsoft.TestPlatform.TestHost/17.11.1` | Transitive | `Microsoft.TestPlatform.ObjectModel/17.11.1`; `Newtonsoft.Json/13.0.1` |
| `Newtonsoft.Json/13.0.1` | Transitive | None |
| `xunit.abstractions/2.0.3` | Transitive | None |
| `xunit.analyzers/1.16.0` | Transitive | None |
| `xunit.assert/2.9.2` | Transitive | None |
| `xunit.core/2.9.2` | Transitive | `xunit.extensibility.core/[2.9.2]`; `xunit.extensibility.execution/[2.9.2]` |
| `xunit.extensibility.core/2.9.2` | Transitive | `xunit.abstractions/2.0.3` |
| `xunit.extensibility.execution/2.9.2` | Transitive | `xunit.extensibility.core/[2.9.2]` |

The 13 target identities, versions, and dependency edges match between assets and lock data and the closure ledger. Newtonsoft.Json `13.0.1` is selected; `13.0.3` is present in the feed but unselected. `System.Reflection.Metadata` is absent from the default-pruned assets and lock file. The installed `Microsoft.NETCore.App.Ref/10.0.16` package-override file records `System.Reflection.Metadata|10.0.16` (and `System.Collections.Immutable|10.0.16`); the declared framework reference is `Microsoft.NETCore.App`, with framework references supplied from the installed targeting pack rather than counted as NuGet packages. The 16-archive feed includes the 14 historically inventoried archives plus the two separately added pruning-control archives; archive byte hashes do not establish publisher identity.

The no-pruning restore log accurately records exit 1 and `NU1102` for `System.Reflection.Metadata >= 1.6.0`, with nearest version `1.6.0` reported by the local feed. Although the archive is present, the failed restore establishes no alternate graph. The branch remains **BLOCKED** and has no bearing on the successful default-pruned graph. No repair or rerun of that branch is recommended in this certification.

### E. MSBuild/import safety and profile guard

The effective report identifies SDK `10.0.405`, `net10.0`, 105 imports (13 candidate, 92 installed SDK, zero external), three direct package references, one framework reference, and the candidate-local restore/project paths. It records `projectReferences` as JSON `null`, not an explicit empty array; that no-reference interpretation is corroborated by the profile's `ProjectReference` removal, the compiler inventory's zero project references, and the compile log's skipped `ResolveProjectReferences` target.

The imported Test SDK target's `GenerateProgramFile` only adds the approved generated source. TestHost and xUnit Runner props declare the expected items and copy metadata. CodeCoverage imports a `MsCoverageReferencedPathMaps` target before `CoreCompile`; the actual compile log shows the built-in `MSBuild` task ran with no `Projects` parameter/items, and the conditional `WriteLinesToFile` task was not run. Its trace-data copy target is after publish-file computation and did not run. No imported package `Exec` or custom `UsingTask` hook was found in the reviewed package targets. Thus the dynamic import path observed in this compile did not invoke a nested project build or package script.

The [corrected candidate profile](./CandidateProfile.targets) enforces the measured Runner/TestHost copy policy and the exact compile-path inventory. It computes pre-Csc hashes for all 11 authored sources, the Test SDK main, and three generated sources; the pre-Csc log's 15 recorded hashes reconcile with the candidate manifest for all 12 mapped source inputs. The three generated sources are recorded separately. However, the profile's error conditions pin only the P1 overlay and Test SDK main hashes; it does not compare the other ten authored-source hashes to the approved manifest. The profile also canonicalizes the caller-supplied `D05P2CandidateRoot` and rejects repository roots, but does not pin that property to this campaign's absolute candidate path. The actual invocation used the approved root and the independently verified inputs, so these gaps do not invalidate this observed compile or dependency graph. They do limit the profile as a standalone fail-closed boundary for mutated authored inputs or a relocated candidate (CERT-03).

The [driver](./ExplicitCaseDriver.cs) binds the final profile hash `7AA61A0BB98BF29E7F287A0AFF1337148986516EC6D8D86A3536AD9DB7C86095`; the candidate manifest carries the same profile bytes. Driver discovery/run code was inspected but not executed.

### F. Package-copy behavior and H. negative checks

The [package-copy report](</C:/Users/dan/IA-0002-D05-NF-A-P2-Candidate/evidence/package-copy-asset-report.json>) identifies seven approved assets. For all seven, I recomputed the `.nupkg` SHA-256, archive-entry SHA-256, extracted-cache SHA-256, and comparison to the profile's expected SHA-256; all match. The selected configuration is AnyCPU on Windows and resolves to x64: three xUnit Runner `None` items and two TestHost `Content` items. Both x86 TestHost alternatives are present and hash-valid but unselected. Selected items have `CopyToOutputDirectory=PreserveNewest`, empty publish-copy metadata, and expected filename links. The profile rejects missing, altered, or unapproved copied items.

All four recorded probes exited 1 with the intended diagnostic: altered package asset (SHA mismatch), missing package asset (`MSB3954`), altered P1 overlay (hash mismatch), and unexpected copied content (inventory mismatch). The negative-result file's four referenced log hashes match. The package asset and P1 overlay now match their approved hashes, and the temporary unexpected-copy import is reported removed. The first harness restoration error is described in the correction ledger; the current archive/cache/profile equality and later probe evidence support complete final restoration, but the initial failed-run transcript is not independently available.

### G. Compiler inputs and execution boundary

The forced compile diagnostic contains an actual `Csc` task (task ID 60; task block lines 34585–38124), identifies the SDK compiler-task assembly, and records `SkipAnalyzers=True`. Its `Sources` list contains 15 unique paths: 11 authored files, the Test SDK-generated `Program.cs`, and three SDK-generated sources. The logged path inventory reconciles with `compiler-inputs.json`; all 15 pre-Csc hashes are recorded in the diagnostic and all mapped source hashes match the candidate manifest. The 181 references in the compiler inventory were individually hash-checked and each recorded path appears in the Csc task block. Ten analyzer paths and two AnalyzerConfigFiles are recorded; the SDK analyzer paths use equivalent `targets\\..\\analyzers` spellings in the diagnostic. Analyzer execution was skipped, and no response files or AdditionalFiles were passed.

The compiler task assembly SHA-256 is `38A55ADDB56BB5CD509B389F0BD0DD78D40DF8A6A3E1CF83EE30C786699EBA5B`. Output assembly, reference assembly, and PDB hashes match the recorded output inventory. The command requested `Compile` only and succeeded with zero warnings/errors. The diagnostic contains no VSTest target/task, test discovery, test execution, or produced-assembly execution. The recorded compiler outputs are measurements, not evidence that the test suite passed.

### I. Corrections and J. evidence integrity

The correction ledger's final states are supported where retained evidence permits: the first malformed restore log contains `MSB1008`, the corrected locked restore and repeat succeed with stable assets/lock hashes, the direct `CoreCompile` attempt fails on missing generated inputs while the standard `Compile` target reaches Csc, and the no-pruning failure remains explicitly blocked. The final profile/driver/restore-profile/config hashes match their indexed values and candidate copies. No production source or protected native-gate file was changed by this review.

Original pre-correction bytes for `CandidateProfile.targets` and `ExplicitCaseDriver.cs` are not present; only baseline hashes and the correction ledger remain. The exact byte diff and some early correction root causes therefore cannot be independently reconstructed. This limitation is not evidence that a correction was unauthorized or that the final bytes are wrong.

All 25 indexed paths exist. Twenty-four current SHA-256 values match; the only mismatch is the later-updated `CurrentTask.txt` described above. The nested final/repeat/no-pruning restore logs, all four negative logs, effective evaluation, framework-resolution and resolved-reference records also match their recorded nested hashes. Campaign IDs and the recorded candidate/restore/compile sequence are consistent. A present-day hash index does not prove that an artifact was never overwritten earlier; historical custody remains outside the evidence established here.

Archive hashes and local Nuspec/lock consistency establish byte identity and dependency metadata consistency within these files. They do not establish registry provenance, publisher authenticity, signer-chain/revocation trust, or custody. Those claims remain **NOT ESTABLISHED** and **BLOCKED**.

## Confirmed findings and actionable defect ledger

### CERT-01 — Historical authorization task bytes unavailable

- **Severity:** High (governance/evidence reproducibility)
- **Affected artifact:** `CurrentTask.txt` identity recorded in the [authorization](./candidate-evaluation-authorization-20261231T173709Z.md), [evidence index](./candidate-evaluation-evidence-index-20261231T173709Z.json), and [protected baseline](./protected-baseline-manifest-20261231T173709Z.json).
- **Demonstrated evidence:** Recorded SHA-256 `DDAE1D...FE5A` / 385 lines; current file SHA-256 `9D4833...8563` / 491 lines, last written after the campaign restore/compile evidence. The current bytes are not the indexed bytes.
- **Root cause:** The campaign references a mutable task path and did not retain the exact task bytes alongside its records. The post-campaign timestamp suggests later replacement; who replaced it and the exact former bytes cannot be established here.
- **Required correction:** Preserve the original task bytes if recoverable and append an additive reconciliation record. If they are not recoverable, explicitly mark historical task-content verification unavailable; do not rewrite historical hashes or infer the missing text.
- **Suggested validation:** Recompute the archived original against the recorded SHA-256 and reconcile its scope with the campaign authorization. If no matching bytes exist, retain this finding as unresolved.
- **Certification impact:** Historical authorization identity is not fully certified. This does not contradict the independently measured candidate graph, but prevents a complete governance certification of the earlier campaign.

### CERT-02 — Network-isolation claim exceeds evidence

- **Severity:** Medium (evidence accuracy)
- **Affected artifact:** `networkAccess: false` in the evidence index and absolute no-network wording in the closeout.
- **Demonstrated evidence:** Local-only `--source`, cleared configured sources/fallback/audit sources, and logs naming the local feed support configured offline restore. No network-denial control, traffic record, or equivalent evidence establishes that network access was technically impossible.
- **Root cause:** Local package-source restriction was treated as proof of machine/process-level network isolation.
- **Required correction:** Narrow the claim to “restore configured to use only the candidate-local feed; no remote feed is recorded in the restore evidence; technical network isolation is not established.”
- **Suggested validation:** Make that correction only in a new additive certification/reconciliation record. Do not rerun restore or perform network tests under this authorization.
- **Certification impact:** Restore graph is supported for the recorded local-source configuration; compliance with a strict no-network boundary cannot be independently certified.

### CERT-03 — Candidate profile is not fully bound to campaign inputs

- **Severity:** Medium (preparation guard)
- **Affected artifact:** [CandidateProfile.targets](./CandidateProfile.targets).
- **Demonstrated evidence:** The profile enumerates 11 authored sources and computes their pre-Csc hashes, but its hash-failure conditions compare the P1 overlay and generated Test SDK main only. The other ten authored-source hashes are not checked against the candidate input manifest. The profile's root checks compare paths to the supplied `D05P2CandidateRoot` but do not pin it to the authorized absolute candidate root. Current manifest and pre-Csc hashes do match, and the measured invocation used the approved root.
- **Root cause:** The profile uses a caller-supplied root as its identity and computes a source snapshot without validating every authored source against the approved manifest.
- **Required correction:** Bind the profile to the approved candidate root and validate all authored source hashes against a campaign-bound manifest (or explicit approved hashes) before Csc. Keep the existing package-copy checks and propagate any changed profile hash into the driver and candidate evidence.
- **Suggested validation:** Only after separate authorization, use isolated negative cases for a changed non-P1 authored source and a re-rooted candidate; require rejection before Csc. Do not run these probes in this certification.
- **Certification impact:** No impact to the current measured graph/compile because all present and pre-Csc input hashes reconcile. The profile cannot be certified as a standalone fail-closed guard against those input changes or relocation.

### Non-defect observations

1. `projectReferences: null` in the effective-evaluation JSON is a serialization ambiguity, not evidence of one project reference; profile removal, zero compiler project references, and the compile log corroborate no project-reference build.
2. The task line-count mismatch recorded by the old authorization is not, by itself, proof of altered task bytes. The material issue is the separate current-versus-recorded SHA mismatch and missing historical bytes.
3. The no-pruning `NU1102` branch is accurately **BLOCKED**, not a defect in the default-pruned result.

## Final certification and next action

**Certified scope:** The isolated candidate at `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate`, evaluated with .NET SDK `10.0.405`, `net10.0`, the recorded installed `Microsoft.NETCore.App.Ref/10.0.16` pack, the candidate-local feed/cache, locked restore, and default package pruning. Within that scope, the 13-package dependency graph and recorded controlled Csc compilation are independently supported.

**Not certified:** No-pruning retention; technical impossibility of network access; publisher/registry authenticity, signer trust, historical custody, or exact historical task contents; tests, test discovery, native feasibility, output execution, production integration, or P2 readiness. P2 remains inactive and unauthorized.

**Exact next recommended action / Sol High repair handoff:** First prepare one bounded, additive reconciliation for CERT-01 and CERT-02 without replacing historical records. Separately, propose the CERT-03 profile correction and hash propagation; obtain owner authorization before any candidate mutation or validation probe. Do not rerun the blocked no-pruning branch, restore/build, tests/discovery, native probes, output execution, or P2 as part of this handoff. After authorized preparation changes and validation, obtain a fresh independent review; publisher/signer/custody blockers require their own authorized evidence path.
