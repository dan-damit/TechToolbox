# Consolidated certification repair ledger

**Campaign:** `IA-0002-D05-P2-CERT-REPAIR`  
**Status:** One confirmed defect remains open.  
**Scope:** This ledger supplements the independent consolidated delta certification. It does not authorize implementation changes, candidate mutation, restore/build, tests, network activity, or P2 execution.

## Confirmed defect: restore profile does not bind the authorized candidate root

- **Finding ID:** CERT-03-R1
- **Severity:** Medium - preparation authorization boundary
- **Status:** OPEN
- **Exact affected artifact:** [D05P2RestoreProfile.targets](./D05P2RestoreProfile.targets), SHA-256 `64698E7A9FE825EAB685A65250375AF1C6744E39E5418BFAC82C67832A566B60`; the same bytes are included in the repair candidate manifest.
- **Related authorization:** [cert-repair-authorization.md](./cert-repair-authorization.md), which specifies `C:\Users\dan\IA-0002-D05-P2-CertRepair` as the exact approved root.
- **Related corrected component:** [CandidateProfile.targets](./CandidateProfile.targets), SHA-256 `1BA9794E7E00C023520DC828119DABE64B82276D33CFA20BE0B7AA4F36954360`, which does bind the compile phase to that root. Its guard does not repair the earlier restore phase.

### Demonstrated failure

The restore profile normalizes caller-controlled `D05P2CandidateRoot` into `_D05P2RestoreRoot`, then derives the project, profile, feed, and package-cache paths from that same value. Its conditions reject the repository path, drive roots, Git markers, mismatched project/profile locations, and nonlocal restore properties, but never compare `_D05P2RestoreRoot` to the authorized absolute path. There is also no reparse-point validation in this profile.

Static inspection therefore shows that a different non-repository root containing the expected project and profile can satisfy the profile when the caller supplies corresponding local feed/cache paths. No such alternate-root restore was run, and no misdirection was observed in the recorded campaign: its restore command used the authorized root. The 14 recorded negative probes target compile-profile guards and do not close this restore-stage gap.

### Root cause

The repair bound the compile profile to the authorized root, but retained a restore profile whose root identity is derived entirely from caller input. The two phases do not share the same fail-closed root invariant, and the restore profile omits the compile profile's relevant reparse-point checks.

### Required correction

Update the restore-only profile so its authorization condition independently enforces the exact root from the repair authorization, rather than treating a caller-supplied root as its source of truth. Preserve benign Windows path normalization only if it still compares to that exact root. Add reparse-point rejection for the root and the project/profile/feed/cache paths that determine restore inputs. Keep local feed/cache, package graph, locked-restore, and no-download constraints intact. Propagate any changed profile identity through candidate materialization and its evidence. Do not modify historical evidence.

### Suggested validation

Only after explicit authorization for the correction and its validation:

1. Perform target-free/static evaluation of the corrected restore profile at the authorized root and confirm that the expected project, profile, local feed/cache, and package-reference graph remain in scope.
2. In an isolated disposable validation candidate, invoke the restore-scope guard with a different non-repository root and require the authorization diagnostic before any restore or download task runs.
3. Exercise a sibling-prefix root and a reparse-point/junction path; require rejection before restore.
4. Use the authorized root for a local-feed locked restore and verify the expected lock/assets identities and candidate-local write locations.
5. Record exact commands, guard diagnostics, exit codes, restored identities, and hashes. Do not infer network isolation from local-source configuration.

No such evaluation, restore, or probe is authorized or performed by this certification.

### Certification impact

The approved-root restore and subsequent Csc invocation are supported as recorded observations. The profile cannot be certified as a standalone fail-closed authorization boundary for restore, so CERT-03 and the overall independent certification remain **FAIL / OPEN** until the defect is corrected and independently validated. This finding does not establish that the recorded restore used an unauthorized location.

## Separate limitations and observations (not additional confirmed defects)

- **CERT-01 accepted limitation:** the historical task bytes matching the recorded SHA-256 were not recovered. The measured candidate inputs are independently hash-checked; no evidence reviewed demonstrates in-campaign alteration.
- **CERT-02 closed with limitations:** the local-only restore configuration is supported, but network denial was not technically enforced or measured. The repair closeout documents that boundary accurately.
- **Reproducibility:** reference assemblies match, but main assembly and PDB bytes differ. The editorconfig path difference alone does not fully explain those outputs; do not claim byte-identical reproducibility.
- **Isolation boundary:** even the corrected compile profile's reparse checks are point-in-time checks, not OS-level isolation against concurrent filesystem changes or bypass. No OS-level isolation is claimed or required by the reviewed authorization.
- **Deferred matters:** the no-pruning `NU1102` branch, publisher authenticity, signer trust, historical custody, tests, native probes, production integration, and P2 activation remain outside this certification.
