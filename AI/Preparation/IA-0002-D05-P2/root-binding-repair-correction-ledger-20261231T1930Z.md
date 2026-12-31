# CERT-03 root-binding repair correction ledger

Campaign: `IA-0002-D05-P2-ROOT-BINDING-REPAIR`  
Task SHA-256: `1C63FA87CED86EC88B02110B14D129F3A03DE6796E80863150B4CAAA749011DB`  
Candidate: `C:\Users\dan\IA-0002-D05-P2-RootBindingRepair`  
Status: Engineering correction and authorized guard validation complete; independent certification pending.

## Root cause

The restore-only profile derived its root from caller-controlled `D05P2CandidateRoot`. It checked other restore-scope properties relative to that derived root but did not bind the root to the authorized candidate identity. The compile profile had a separate root boundary, so the restore and compile phases could accept different roots. The restore profile also lacked the compile profile's aligned reparse-point checks.

## Corrections

1. Added `D05P2RootAuthorization.props`, binding one candidate-root path and the current task SHA-256. Both profiles pin the authorization file SHA-256 and task SHA-256.
2. Added `D05P2RootBinding.targets`, imported by both profiles. It normalizes the requested Windows path, requires a fully qualified path, rejects `.` and `..` segments, compares the complete normalized identity rather than a prefix, checks authorization-property/item/task consistency, and checks declared ancestors and profile paths for reparse points and root escape.
3. Updated both profiles to treat authorization and internal guard properties as local properties, derive their roots from the authorization, and depend on the same authorization target before their guard checks. Restore feed, cache, configuration, locked-mode and package-graph constraints remain candidate-local.
4. Updated `ExplicitCaseDriver.cs` to pin the compile profile, restore profile, shared target and authorization hashes; it also verifies the authorized root and task identity against its candidate-root argument.
5. Added `validate-root-binding.ps1` and a fresh candidate manifest. The validator runs only `D05P2VerifyProfile` and `D05P2ValidateRestoreScope`, records per-case exit codes, diagnostics, log hashes and external-output observations, and restores authorization and reparse probes in `finally` blocks.

Targeted validation exposed two MSBuild evaluation details that were corrected before the final run: item-list transforms were not available where the initial shared-target properties were evaluated, so the pinned authorization now exposes scalar properties and validates their item counterparts in the target; and `RestoreSources` is normalized as a path rather than a directory to avoid a trailing-separator mismatch.

## Before/after identities

| Artifact | Before SHA-256 | After SHA-256 |
|---|---|---|
| `CandidateProfile.targets` | `1BA9794E7E00C023520DC828119DABE64B82276D33CFA20BE0B7AA4F36954360` | `2132CAC075CC059D95E402EC9E8F1C9BB51A07F630657EFBB01FDDBFEF768694` |
| `D05P2RestoreProfile.targets` | `64698E7A9FE825EAB685A65250375AF1C6744E39E5418BFAC82C67832A566B60` | `F7AE3F2D2FEB1F2030C9D1909251022BBACA0F32E960237194F0AD53F8020C16` |
| `ExplicitCaseDriver.cs` | `F9DB242C06D427F439A65CE4748EA1BFA3832A3E0986AB06D7D9485EF804CB12` | `07B92F79DE28600181D5E61964D342DC57187E57D2944BA2BD5FABC424EACE4B` |
| `D05P2RootBinding.targets` | Absent | `8C503ADC864942B4E698C0020D34C2950BA8D25CA1851D733E47DDD9C2FA8070` |
| `D05P2RootAuthorization.props` | Absent | `2310C673766F64C35A1ABA83B6949F3E4547E7B36B1CFCEC02C33889A7E92D68` |
| `validate-root-binding.ps1` | Absent | `B623268FFBD2EE87CCE88A8722EAA7B0823D1541C828C9A801039AB88A20B0AC` |

The prior candidate-input manifest SHA-256 was `7C8290F659B21CEB682EDB94AF9F8B3F643F57384E9E89114D68051D98BB162C`; the fresh candidate manifest SHA-256 is `DE675E98AEC2BEE04E99EF365B2604F0975A77C6B1ED05ED850E2F5493F0BBBC`. The evidence index records these identities and all final evidence hashes.

## Validation and regression assessment

The final guard-only campaign passed 19 cases: four positive and 15 expected rejections. Every actual exit code matched its expected code, every expected diagnostic was observed, no `Restore` or `Csc` task ran, and no unauthorized external output was observed. The cases cover authorized compile and restore roots, normalized case/separators/trailing slash, wrong and sibling-prefix roots, traversal, unauthorized absolute roots, internal and authorization-property substitutions, unauthorized output/feed/cache paths, missing and altered authorization, and a junction redirect.

The compile-profile guard passed with its existing authored-source inventory, source-hash and package-copy protections active. The locked dependency graph remains the same 13-package default-pruned graph; `System.Reflection.Metadata` is absent. Candidate lock/assets hashes match the read-only baseline. The authorization mutation and 18-file source-tree reparse probe were restored and hash-checked; no authorization backup or candidate reparse point remains.

Full restore, compile, Csc, tests, discovery, native experiments, network access and package acquisition were not performed. This is targeted guard evidence, not an independent review of implementation or certification.

## Preservation and disposition

The previous candidate, historical evidence and certification records were preserved. No protected native-test sources, production integration, Git staging or commits were performed. The unrelated parent `.gitignore` and Agent submodule worktree state were left untouched.

CERT-03 is ready for independent review, not independently certified. P2 remains inactive and unauthorized.
