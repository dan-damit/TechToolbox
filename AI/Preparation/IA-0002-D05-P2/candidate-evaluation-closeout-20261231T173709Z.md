# IA-0002-D05-P2 candidate-evaluation closeout

**Campaign:** `IA-0002-D05-P2-CANDIDATE-EVALUATION-20261231T173709Z`  
**Disposition:** **PARTIAL READINESS — MEASURED TECHNICAL CLOSURE; CERTIFICATION AND TRUST BLOCKERS RECORDED.**  
**P2:** remains unauthorized and inactive.

## Scope and result

This campaign moved the preparation candidate from a static dependency prediction to measured, isolated evidence for the default-pruned `net10.0` dependency graph, effective MSBuild imports, package-copy behavior, and actual Csc inputs. Dynamic work stayed inside `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate`, using installed SDK/reference packs and the candidate-local package feed/cache. No network access, package acquisition, machine-wide configuration change, test execution/discovery, native probe, produced-assembly execution, production integration, or P2 activation occurred.

The candidate was absent at baseline and materialized from 34 approved mappings. The input manifest is `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\candidate-input-manifest.json`, SHA-256 `955C2B3F4063EF29F8502FB794DBEBC7FB26B85876EA4FB54885E19409E95FC5`; all 34 mappings match. The protected baseline is [protected-baseline-manifest-20261231T173709Z.json](./protected-baseline-manifest-20261231T173709Z.json), SHA-256 `9268D34BC9EEA74E6087F9BBF72EBE8F4FDEA330676FEDCD5C53B681409DD092`.

## Final disposition by area

| Area | State | Evidence-backed finding |
|---|---|---|
| Authorization and protected-state preservation | **PASS** | Task bytes match the recorded SHA-256. Parent and Agent HEADs, gitlink, indexes, and all five protected native-gate files match baseline. No staging or commit occurred. |
| Candidate materialization | **PASS** | 34 of 34 approved source-to-candidate mappings match their hashes. |
| Effective MSBuild graph | **PASS** | Evaluation reported SDK 10.0.405, `net10.0`, 105 imported projects (13 candidate, 92 installed SDK, zero external), three direct package references, zero project references, and one declared framework reference (`Microsoft.NETCore.App`). |
| Default-pruned offline dependency closure | **PASS** | Locked offline restore selected 13 packages (3 direct, 10 transitive), including Newtonsoft.Json 13.0.1. `System.Reflection.Metadata` is absent from assets and lock with default pruning enabled. The measured result matches the prior 13-package prediction. |
| No-pruning retention graph | **BLOCKED** | Isolated restore exited 1 with `NU1102` for `System.Reflection.Metadata >= 1.6.0`; the feed reported nearest version 1.6.0. No retention graph is claimed. |
| Runner/TestHost asset selection | **PASS** | Seven approved assets were validated against archive entries, extracted cache, and profile hashes. Five x64 assets are effective: three Runner `None` items and two TestHost `Content` items. The two x86 variants are not selected. Output copy is `PreserveNewest`; publish copy is empty. |
| Profile fail-closed behavior | **PASS** | Four negative probes exited 1 as expected; restored package/P1 bytes matched approved hashes, and the temporary unexpected-copy import was removed. |
| Compiler-input inventory and compile | **PASS** | Actual Csc task log corroborates all 15 unique source paths, 181 reference paths, and 10 analyzer paths. Two AnalyzerConfigFiles are hashed. Csc ran with `SkipAnalyzers=True`; no response files or AdditionalFiles were passed. Compile succeeded with zero warnings/errors. The output was not executed. |
| Archive byte identity | **PASS** | All 14 historical archives matched recorded SHA-256 identities (14/14). Candidate feed contains 16 archives, including two additional unselected packages. |
| Publisher authenticity, signer trust, historical custody | **BLOCKED** | Local hashes establish byte identity only; these trust and custody claims were not established. |
| Independent certification | **NOT EVALUATED** | Handoff prepared; independent review has not occurred and is not self-certified. |
| Tests, test discovery, native probes, output execution, production integration, P2 activation | **NOT EVALUATED** | Outside this authorization and not run. |

**Technical dependency closure:** established for this isolated candidate under the measured default .NET 10 pruning behavior and locked offline restore. It is not established for the blocked no-pruning branch or for a different environment/configuration.

**Preparation consistency:** PASS within the recorded evidence boundary. Profile/driver binding, candidate input hashes, restore/lock hashes, effective items, package-copy hashes, compiler inventory, and negative-probe restoration are mutually consistent. This is an engineering conclusion, not independent certification.

## Environment and measured evidence

- OS: Windows (`Windows_NT`); architecture selected by the candidate: x64.
- .NET SDK: 10.0.405; MSBuild: 18.9.25+13555f31c; installed .NET runtime/reference pack: 10.0.16.
- Target framework: `net10.0`; local package feed: `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\packages-feed`; local package cache: `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\.nuget\packages`.
- NuGet audit and fallback folders were disabled; restore sources were restricted to the local candidate feed. No package download item was resolved.
- The 13-package restore graph and selected assets are recorded in `evidence\offline-dependency-closure-ledger.json`, SHA-256 `C5C2B24A9B4C88F91461B93BD1354DCFAFB52A12C44AAB6F41FC224D26D1D11D`. `project.assets.json` SHA-256: `B7E027FF00B485EA8F98C486431C23F33D03E0EC6A5F90FABA23CB824C38DD2D`; `packages.lock.json` SHA-256: `6E9A90B287F48CB7779F21CC84894616E05960C79324C9D79BB4CE071BC7E41B`.
- Effective evaluation: `evidence\final-effective-msbuild-report.json`, SHA-256 `B4E57B584A3A0E023D1EBA0B363509689505E54271A94FE05E5090DE87A55574`; preprocessed project: `evidence\preprocessed-candidate-project.xml`, SHA-256 `0E3A3E4303BC46F619C0B21BB46BDEEAE5557FD358B19CCA76453120F677FA36`.
- Copy policy: `evidence\package-copy-asset-report.json`, SHA-256 `A9B77C225615A9C872E737C16D6053ADA16B75EC77CAAA86F4259B025BC2A21B`.
- Compiler inventory: `evidence\compiler-inputs.json`, SHA-256 `9DB85C3D755EC48C992159AE4EF2BE138412E87BECEE22F61DD34A7D157594B5`. The Csc task assembly hash is `38A55ADDB56BB5CD509B389F0BD0DD78D40DF8A6A3E1CF83EE30C786699EBA5B`. Output assembly hash is `52A556FE19ED45A11C0FE533D59B058BB806457D8E9A47D242584C75DAA4D8CE`; reference assembly hash is `DDE7AFAA9E92572885B4327F9FEB3AE3E516BC51710E3F5E735FD5E04578BBE1`; PDB hash is `17AC33AB435A3281F0083A47AB644AC8E13C3274F64AA485183BF873A0491079`.
- Negative checks: `evidence\negative-test-results.json`, SHA-256 `4EF3EE5FCE4155ABDD9F4EB12EE168F0823A946F5F14E31653D94133022B2F89`.

## Commands and exit codes

### Final locked offline restore — exit 0

The effective restore used the exact candidate-local project, config, feed, package cache, restore-only profile, locked mode, pruning, and download/audit restrictions:

```powershell
dotnet restore "C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj" --configfile "C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\Preparation\D05P2\D05P2Offline.NuGet.Config" --source "C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\packages-feed" --packages "C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\.nuget\packages" --locked-mode "-p:CustomAfterMicrosoftCommonTargets=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\Preparation\D05P2\D05P2RestoreProfile.targets" "-p:D05P2CandidateRoot=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\" -p:TargetFramework=net10.0 -p:RestoreEnablePackagePruning=true -p:RestorePackagesWithLockFile=true -p:RestoreFallbackFolders= -p:NuGetAudit=false -p:EnableTargetingPackDownload=false -p:DisableTransitiveFrameworkReferenceDownloads=true -p:MSBuildEnableWorkloadResolver=false
```

The final log is `evidence\final-locked-offline-restore-corrected.log`, SHA-256 `810E1242FEB0F9427796F5948F59B8E80D48974BD49EE53ACB6B257E323F8848`. A final repeated locked restore also exited 0 and preserved both assets and lock hashes (`evidence\restore-repeat-locked.log`, SHA-256 `63D97F7264550DF1D9D3859A5260C71C7DB0599F1598E499BEB7A2B3556DC110`).

The separate no-pruning restore used the same offline source/configuration with pruning disabled and isolated assets under `evidence\no-prune-obj`; it exited 1 with `NU1102`. Its diagnostic is `evidence\restore-no-pruning-final.log`, SHA-256 `996CC85159565FF84DE7564B63E7E6BCBD99F5EDAF5CD27AE4E5599AD3131793`.

### Controlled compile and Csc inventory — exit 0

The actual invocation used the standard `Compile` target, the full candidate profile, candidate-local paths, analyzer execution disabled, no project-reference build, and a fresh intermediate directory. The diagnostic log records the expanded MSBuild command and all Csc task parameters:

```powershell
dotnet msbuild "C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\src\TechToolbox.Agent\Tests\TechToolbox.Agent.Tests.csproj" -maxcpucount --verbosity:m -tlp:default=auto --property:CustomAfterMicrosoftCommonTargets=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\Preparation\D05P2\CandidateProfile.targets --property:D05P2CandidateRoot=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\ --property:TargetFramework=net10.0 --property:IntermediateOutputPath=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\compiler-output\obj\Debug\net10.0\ --property:RestoreSources=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\packages-feed --property:RestorePackagesPath=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\.nuget\packages --property:RestoreFallbackFolders= --property:NuGetAudit=false --property:EnableTargetingPackDownload=false --property:EnableRuntimePackDownload=false --property:DisableTransitiveFrameworkReferenceDownloads=true --property:MSBuildEnableWorkloadResolver=false --property:BuildProjectReferences=false --property:RunAnalyzers=false --property:RunAnalyzersDuringBuild=false --property:UseSharedCompilation=false --target:Compile --verbosity:diagnostic --nologo "-flp:logfile=C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate\evidence\forced-compile-diagnostic.log;verbosity=diagnostic;encoding=UTF-8" -getProperty:NETCoreSdkVersion,TargetFramework,IntermediateOutputPath,LangVersion,DefineConstants,Nullable,ImplicitUsings,Deterministic,RunAnalyzers,RunAnalyzersDuringBuild,UseSharedCompilation,BuildProjectReferences,EnableTargetingPackDownload,DisableTransitiveFrameworkReferenceDownloads -getItem:Compile,ReferencePath,Analyzer,ProjectReference,PackageReference,Content,None,FrameworkReference -tlp:DISABLENODEDISPLAY
```

The build succeeded with zero warnings and zero errors. The exact Csc task block is lines 34585–38124 of `evidence\forced-compile-diagnostic.log`. Csc received the ten analyzer items but `SkipAnalyzers=True`; no analyzer or generator execution is claimed. The command requested only `Compile`; no VSTest target/task, test discovery, test, native probe, or output execution occurred.

### Adversarial checks

The four `D05P2VerifyProfile` probes each exited 1 with the expected rejection: modified package asset, missing package asset, altered P1 overlay, and unexpected copy item. `evidence\negative-test-results.json` records the logs, expected-failure matches, and exact restoration hashes.

## Corrections and repository preservation

The complete bounded correction history, root causes, hashes, and validation dispositions are in [engineering-correction-ledger-20261231T173709Z.json](./engineering-correction-ledger-20261231T173709Z.json). It covers the profile/root condition and driver rebind, clean offline restore setup, correct `Compile` target, forced Csc execution, negative-probe harness recovery, PowerShell argument quoting, archive-comparison script correction, the blocked no-pruning branch, and the task line-count annotation.

At closeout:

- Parent HEAD: `7e5d974ab918a0973779e08277ca6dcebe863bc1`.
- Agent HEAD and parent gitlink: `b2630a09d56cd38c932ddd7c927c127a330c0280`.
- Parent index SHA-256: `26224D154E59BA7A1437C5A09FDE8EACC1FB967D527303A36EEECB32AB745AF6`.
- Agent index SHA-256: `4BD85F9624A60CF90B3A57F82B902F872CD58ECA784A275D1EA14787F48E6B76`.
- All five native-gate files match their baseline hashes. P1 deposit, custody manifest, and independent review hashes also match baseline.
- Pre-existing owner `.gitignore` modification and unrelated Agent worktree changes remain untouched. Campaign additions remain unstaged. No commit was created.

The authorization records `CurrentTask.txt` as 273 lines; the actual file contains 385. Both recorded and observed task SHA-256 are `DDAE1D12197A903FECEA0DD8AC59AF5EBA4FAC8330D35AD898A268999099FE5A`. The task bytes were preserved; only its line-count annotation is inconsistent.

## Certification and remaining blockers

The evidence establishes candidate-specific technical behavior under the recorded offline environment. It does **not** establish package publisher authenticity, signer-chain/revocation trust, historical custody, or independent certification. Archive hash agreement is byte identity, not publisher trust. Default pruning is measured; no-pruning retention remains blocked by NU1102.

The [independent certification handoff](./independent-certification-handoff-20261231T173709Z.md) requests an adversarial review of the actual preparation changes, graph, asset selection, compiler-input completeness, evidence integrity, authorization compliance, trust distinctions, and repository preservation. That review is pending. See [candidate-evaluation-evidence-index-20261231T173709Z.json](./candidate-evaluation-evidence-index-20261231T173709Z.json) for the artifact/hash map.

**Exact next action:** obtain independent certification of this evidence and decide provenance/trust blockers. Any P2 execution or activation requires separate owner authorization; this closeout does not grant it.
