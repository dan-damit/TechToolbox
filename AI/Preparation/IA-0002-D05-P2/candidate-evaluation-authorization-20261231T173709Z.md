# IA-0002-D05-P2 candidate-evaluation campaign authorization

Campaign ID: `IA-0002-D05-P2-CANDIDATE-EVALUATION-20261231T173709Z`

Owner authority: Dan's direct request to execute `AI\Tasks\CurrentTask.txt` authorizes the bounded candidate-evaluation campaign described in that file. The on-disk task is 273 lines with SHA-256 `DDAE1D12197A903FECEA0DD8AC59AF5EBA4FAC8330D35AD898A268999099FE5A`. This is a new authorization; historical records are preserved and are not reused to authorize evaluation.

## Scope

Authorized operations are read-only inspection of existing preparation and repository inputs; creation of a fresh isolated candidate at `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate` (absent at baseline); copying only hashed, approved source, project, profile, SDK and local package inputs; offline restore using only a candidate-local package feed; non-target-running MSBuild evaluation; and, only after the documented safety gate, a no-restore candidate build to capture compiler inputs. Reports and evidence are additive under this preparation directory and the candidate root.

P2 activation/execution, test discovery or execution, native probes, production integration, network access, package acquisition, machine-wide configuration changes, installation, protected native-test edits, Git staging/commit/reset/clean/stash, and mutation of historical evidence remain unauthorized.

## Protected baseline

At campaign start:

| Input | Identity |
|---|---|
| Parent HEAD / gitlink | `7e5d974ab918a0973779e08277ca6dcebe863bc1` / `b2630a09d56cd38c932ddd7c927c127a330c0280` |
| Agent HEAD | `b2630a09d56cd38c932ddd7c927c127a330c0280` |
| Parent / Agent index SHA-256 | `26224D154E59BA7A1437C5A09FDE8EACC1FB967D527303A36EEECB32AB745AF6` / `4BD85F9624A60CF90B3A57F82B902F872CD58ECA784A275D1EA14787F48E6B76` |
| Owner-modified `.gitignore` SHA-256 | `A368FA65B3ED2B9A44A089497A232DC40D8590C45C1957610DE9D187867CD012` |
| Test project SHA-256 | `70C057C150C0F4B9A815D8A11D9239A1B3BFDF012F603B225F6F80EA5868B2FB` |
| `global.json` SHA-256 | `019E984CABD603EF531B7AF572BEAFF70DE351403D9C427008BD763A83960697` |
| Agent `Directory.Build.props` SHA-256 | `98364A399F110B41F8C40CDB8750B915CEE0102695285448A07F1E44166CFA9A` |
| Corrected `CandidateProfile.targets` SHA-256 | `07AB8C0C54FEE000895C95B5A2BD48D8CAACDA1655C573585B88A7AB7BF7CCBA` |
| Bound `ExplicitCaseDriver.cs` SHA-256 | `9A089F76AC0396694E098FF449F9A2C8A070751BC163AF763F6C9CB99D8B7743` |
| P1 deposit SHA-256 | `5709972DA3510784D6CBA3C3504CDBE46DB1DD11BE6A3DC9A8FE9BFBADF337E3` |
| P1 custody / independent review SHA-256 | `19E6E969E34DC3EC56359DEABE148D902232EEBC1BF7D794F36DAFF1283503B2` / `7ABD51387227FE16FF51668645BA9F181F17524804F8EDBF10E8699B74D14EB3` |

The five protected native-test files retain their recorded baseline hashes. Existing `.gitignore` changes and unrelated Agent worktree changes are preserved; the current ignore rules hide preparation `.md` and `.json` outputs from normal untracked-file status, so campaign artifacts will be verified by explicit path and SHA-256. The on-disk task now matches this direct campaign request; the older task hash recorded in historical closeout evidence is not rewritten.

## Evaluation safety gate and allowlist

The candidate test project and its imports were inspected before evaluation. The project has three direct package references plus `coverlet.collector` and three project references; the corrected profile removes `coverlet.collector`, all project references, fixture copies and unrelated compile inputs. The candidate SDK package imports contain no `Exec`, `UsingTask`, download, or script hooks. Test SDK `GenerateProgramFile` only adds its package-owned source item. CodeCoverage's `MsCoverageReferencedPathMaps` uses the built-in `MSBuild` task but has no `AnnotatedProjects` after project references are removed; its publish-copy target is not in the allowlist. TestHost and xUnit Runner props only declare the expected copy items. The xUnit analyzer binary is an executable compiler input; it will be inventoried and hashed but disabled for the controlled compile because publisher trust is not established.

Allowed dynamic operations:

1. `dotnet restore` for the candidate test project only, with a candidate-local package cache, `NuGetAudit=false`, no fallback folders, and `--source` restricted to the local candidate feed containing only the verified retained archives plus separately identified `System.Reflection.Metadata/1.6.0`.
2. `dotnet msbuild` evaluation using `-getProperty` / `-getItem`; no arbitrary targets are requested.
3. A candidate-local `dotnet build --no-restore` only after restore/evaluation confirm all inputs and outputs remain under the candidate root, package hooks match this inventory, and analyzers/generators are disabled. No test, discovery, VSTest, native or produced-assembly execution.

No operation may access a remote package feed, execute candidate tests, or mutate source repositories or global package caches. SDK reference packs must resolve from installed local paths. Any unreviewed task, script, network source, project reference, external output, or unexpected compiler executable input blocks the corresponding dynamic operation.

## Clean-restore profile

The corrected `CandidateProfile.targets` has an `InitialTargets` guard that verifies imported Runner/TestHost assets. A fresh project has no generated NuGet imports until the first restore, so those package-owned items cannot yet exist. To avoid bypassing the profile or using stale project assets, the campaign adds `D05P2RestoreProfile.targets`: it is an exact-root, exact-project, net10.0-scoped restore-only profile that removes the same project references and coverlet package and validates the three remaining direct package references immediately before `Restore`. It has no `InitialTargets` and no file, process, network, or custom-task operations. After restore, the full corrected candidate profile is used for all evaluation and build validation.

This additive restore-only profile does not change or replace the execution profile or driver binding. Its bytes and use are recorded separately in campaign evidence.

## Preservation and disposition

No historical evidence, owner changes, native-test gates, repository indexes, source files, project files, SDK files or existing package caches may be overwritten. Candidate outputs and logs stay under the new candidate root. P2 remains inactive regardless of technical results. Independent certification is a handoff, not a self-certification.
