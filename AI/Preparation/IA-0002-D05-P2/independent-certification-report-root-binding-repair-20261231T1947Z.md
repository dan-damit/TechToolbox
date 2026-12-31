# Independent CERT-03 root-binding repair certification

**Campaign:** `IA-0002-D05-P2-ROOT-BINDING-REPAIR`
**Review completed:** 2026-12-31T19:47Z
**Final disposition:** **PASS_WITH_LIMITATIONS**
**P2 status:** Inactive and unauthorized

## Method and scope

This was an additive, read-only review. I recomputed artifact hashes, verified the fresh candidate manifest, inspected the implementation and validation harness, cross-checked the 19 case records against their logs, checked the lock/assets identities, inspected repository and submodule state, and searched for residual reparse points. I did not run restore, build, compilation, Csc, tests, discovery, native code, network operations, package acquisition, Git mutations, or P2 operations.

No implementation or candidate file was changed. The only campaign artifact created by this review is this report.

## 1. Authorization assessment

`D05P2RootAuthorization.props` authorizes exactly `C:\Users\dan\IA-0002-D05-P2-RootBindingRepair\` and task SHA-256 `1C63FA87CED86EC88B02110B14D129F3A03DE6796E80863150B4CAAA749011DB`. The property and item identities agree, and the item is bound to the same task SHA-256.

The authorization file, both profiles, the shared target, the driver, and the validation script match the recorded hashes:

| Artifact | Independent SHA-256 |
|---|---|
| `D05P2RootAuthorization.props` | `2310C673766F64C35A1ABA83B6949F3E4547E7B36B1CFCEC02C33889A7E92D68` |
| `CandidateProfile.targets` | `2132CAC075CC059D95E402EC9E8F1C9BB51A07F630657EFBB01FDDBFEF768694` |
| `D05P2RestoreProfile.targets` | `F7AE3F2D2FEB1F2030C9D1909251022BBACA0F32E960237194F0AD53F8020C16` |
| `D05P2RootBinding.targets` | `8C503ADC864942B4E698C0020D34C2950BA8D25CA1851D733E47DDD9C2FA8070` |
| `ExplicitCaseDriver.cs` | `07B92F79DE28600181D5E61964D342DC57187E57D2944BA2BD5FABC424EACE4B` |
| `validate-root-binding.ps1` | `B623268FFBD2EE87CCE88A8722EAA7B0823D1541C828C9A801039AB88A20B0AC` |

The live `C:\Users\dan\AppData\Local\TechToolbox\CurrentTask.txt` currently hashes to `EB230FDED9558C65837EB1FE617DCDD1603F49F03B6C6DECE84F729385160FBC`, not `1C63FA87CED86EC88B02110B14D129F3A03DE6796E80863150B4CAAA749011DB`. The evidence index's repair-task identity and 167-line count were not rewritten or substituted for this later live file. I therefore treated the live file as mutable campaign state and did not infer a false historical custody or task identity conclusion. The pinned repair-task hash remains independently consistent with the authorization and repair evidence.

**Assessment: PASS_WITH_LIMITATIONS.** The repair authorization is internally exact and hash-pinned. The separate live task file cannot be certified as the exact historical repair-task bytes.

## 2. Shared root-binding assessment

Both profiles import `D05P2RootBinding.targets` before defining their roots. Each profile:

- Pins the authorization file SHA-256 and task SHA-256.
- Derives `_D05P2AuthorizedRoot` from the authorization property.
- Sets `_D05P2RestoreRoot` or `_D05P2Root` from `_D05P2AuthorizedRoot`.
- Marks authorization and internal guard properties as local.
- Depends on `D05P2VerifyRootAuthorization` before profile validation.
- Requires `D05P2CandidateRoot` to match the authorization exactly after Windows normalization.

The shared target checks for exactly one authorization file item and exactly one authorized-root item, verifies file and task binding, rejects missing or altered authorization, validates absolute normalized root identity, rejects `..` and `./` forms, rejects reparse authorization ancestors, validates declared bound paths, and prevents root-prefix escape.

The independent review found no caller-property or alternate-profile bypass demonstrated within this guard model. Property substitutions, missing/altered authorization, and sibling roots fail. The profile import path is intrinsic to `MSBuildThisFileDirectory`, and compile/restore project/profile comparisons reject alternate project or profile selection.

**Assessment: PASS_WITH_LIMITATIONS.** This certifies the guard implementation and target ordering for the reviewed invocation model, not OS-level isolation against concurrent filesystem changes or processes that bypass the profile.

## 3. Windows path-security assessment

The implementation normalizes the requested directory, uses full qualification, uppercases for case-insensitive comparison, rejects parent-segment and dot-segment forms, and compares the complete normalized root for both positive and negative cases. The bound-path containment check compares against the authorized root plus trailing separator, avoiding ordinary sibling-prefix acceptance.

The implementation checks reparse attributes on authorization paths and declared ancestors/bound paths. Lexical containment is therefore supplemented by point-in-time filesystem reparse checks. It does not establish a race-resistant OS-level containment guarantee.

**Assessment: PASS_WITH_LIMITATIONS.** The candidate has no residual reparse point, and the 19-case harness includes normalized separator/case/trailing-slash cases and a junction redirect. No filesystem ancestor race, mount-point, volume-link, or concurrent mutation experiment was performed.

## 4. Driver and hash-binding assessment

The fresh candidate manifest has 37 source mappings. All 37 source and candidate hashes matched independently; there were no missing mappings or hash mismatches.

The manifest binds:

- The compile and restore profiles.
- The shared root-binding target.
- The authorization props file.
- The candidate project and SDK/build inputs.
- 11 authored/package-derived compile inputs.
- Package archives and lock evidence.

`ExplicitCaseDriver.cs` pins the four repaired active identities and the task SHA-256. It also verifies one authorized root item and requires it to match the inspected candidate root. No stale active binding to the prior compile/restore hashes remains in the current implementation.

**Assessment: PASS.**

## 5. Nineteen-case validation assessment

All 19 recorded logs were re-read and their recorded SHA-256 values matched current bytes. No log contained a `Restore` or `Csc` task invocation. No unauthorized external sentinel appeared.

| Cases | Intended result | Independent result |
|---|---|---|
| 4 positive cases: compile/restore authorized root and normalized root | Exit 0, no guard rejection | Exit 0 in all 4; intended guards satisfied scope |
| 15 negative cases: incorrect/sibling/traversal/absolute/substitution/feed/package/missing/altered/reparse cases | Exit 1 with expected diagnostic | Exit 1 in all 15; each expected diagnostic was present |

The negative cases cover:

- Compile incorrect root.
- Restore sibling-prefix root.
- Compile relative traversal.
- Restore unauthorized absolute root.
- Compile root-property substitution.
- Restore root-property substitution.
- Compile authorization-property substitution.
- Restore authorization-property substitution.
- Compile unauthorized NuGet output.
- Compile unauthorized intermediate output.
- Restore unauthorized feed.
- Restore unauthorized package output.
- Missing authorization.
- Altered authorization.
- Compile source redirected through a junction.

The positive authorized/substitution-overridden positive cases confirm that caller command-line attempts to alter the authorization properties do not replace the authorization file identity. The negative substitution cases demonstrate exit 1 before restore/Csc operations.

Authorization mutation restoration logged the original hash and attributes for both missing and altered cases. The junction probe moved and restored 18 source-tree files and left the candidate with zero reparse points. The fresh candidate manifest inputs were also independently hash-verified after the campaign.

**Assessment: PASS_WITH_LIMITATIONS.** Exit codes, diagnostics, operations, and restoration evidence are independently consistent. This is guard-only evidence; it does not demonstrate a real restore or compilation.

## 6. Regression assessment

The baseline and fresh candidate preserve identical lock and assets hashes:

- Lock: `6E9A90B287F48CB7779F21CC84894616E05960C79324C9D79BB4CE071BC7E41B`
- Assets: `FBAFFFE35A439CD39BA8423967DCD5B7BCEB5DF70034F13894B05CD504DD12E5`

The 13-package closure remains recorded, with Newtonsoft.Json `13.0.1` present and `System.Reflection.Metadata` absent.

The existing authored-source, package-copy, and package-derived Main protections remain present in `CandidateProfile.targets`; the manifest also binds all 37 inputs. Existing compiler evidence is not newly re-established. No full restore or build was run, so no fresh executable/PDB or full NuGet restore regression claim is made.

**Assessment: PASS_WITH_LIMITATIONS.**

## 7. Repository preservation assessment

Independent Git identity checks found:

- Parent HEAD: `7e5d974ab918a0973779e08277ca6dcebe863bc1`.
- Parent-index gitlink for `src/TechToolbox.Agent`: `b2630a09d56cd38c932ddd7c927c127a330c0280`.
- Submodule HEAD: `b2630a09d56cd38c932ddd7c927c127a330c0280`.

Existing owner state remains visible: parent `.gitignore` modification, submodule native-test modifications/untracked files, and untracked preparation directory. No protected campaign input was demonstrated to have changed by this certification. The baseline candidate and historical certification records were not modified. The fresh candidate had zero residual reparse points.

**Assessment: PASS.**

## 8. Remaining limitations

- This certifies guard behavior only; no restore, compile, Csc, test, discovery, native, network, or package-acquisition operation was performed.
- The exact historical repair-task bytes are bounded by the recorded hash, while the live mutable `CurrentTask.txt` is now different and must not be substituted for it.
- Reparse checks are point-in-time checks, not race-resistant filesystem isolation.
- The existing measured compiler evidence is retained as historical evidence, not newly reproduced.
- No publisher authenticity, signer trust, historical custody, network OS-isolation, production integration, or P2 readiness claim is made.
- No byte-identical output or reproducible-build claim is made.

## 9. Confirmed defects

None in the scope of this root-binding repair. The prior restore-profile root divergence is absent in the repaired implementation: both profiles now derive their operating roots from the hash-pinned authorization and share the same authorization target.

## 10. Final CERT-03 disposition

**PASS_WITH_LIMITATIONS**

CERT-03 root authorization and shared-profile repair are independently supported at the guard level. The result closes the specific restore/compile root-divergence defect for preparation purposes while retaining explicit guard-only and historical-task boundaries.

## 11. Exact next recommended action

Keep P2 inactive. No P2 execution, production integration, restore, build, test, or native validation is authorized by this certification. If owner-authorized activation evidence is later obtained, it should be separately scoped to perform and certify the full restore/build/test campaign, including fresh compiler evidence and OS/network boundaries. No implementation changes are recommended for CERT-03.
