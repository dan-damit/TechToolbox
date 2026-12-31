# Independent certification handoff: CERT-03 root binding

Campaign: `IA-0002-D05-P2-ROOT-BINDING-REPAIR`  
Review requested after engineering closeout; no independent certification has yet occurred.

## Review objective

Independently determine whether the CERT-03 restore/compile candidate-root divergence is corrected and whether the new evidence supports that conclusion. Do not infer certification from the implementer's passing guard campaign. P2 remains inactive and unauthorized.

## Evidence to inspect

1. Historical finding and scope: [independent-certification-report-20261231T1859Z.md](./independent-certification-report-20261231T1859Z.md) and [certification-repair-ledger-20261231T1859Z.md](./certification-repair-ledger-20261231T1859Z.md).
2. Current implementation: [CandidateProfile.targets](./CandidateProfile.targets), [D05P2RestoreProfile.targets](./D05P2RestoreProfile.targets), [D05P2RootBinding.targets](./D05P2RootBinding.targets), [D05P2RootAuthorization.props](./D05P2RootAuthorization.props), and [ExplicitCaseDriver.cs](./ExplicitCaseDriver.cs).
3. Validation and candidate identity: [validate-root-binding.ps1](./validate-root-binding.ps1), the fresh candidate manifest at `C:\Users\dan\IA-0002-D05-P2-RootBindingRepair\candidate-input-manifest.json`, and the results, commands and restoration logs under `C:\Users\dan\IA-0002-D05-P2-RootBindingRepair\evidence\root-binding-validation`.
4. Change/evidence records: [root-binding-repair-evidence-index-20261231T1930Z.json](./root-binding-repair-evidence-index-20261231T1930Z.json), [root-binding-repair-correction-ledger-20261231T1930Z.md](./root-binding-repair-correction-ledger-20261231T1930Z.md), and [root-binding-repair-closeout-20261231T1930Z.md](./root-binding-repair-closeout-20261231T1930Z.md).

## Focused review questions

- Recompute the task and artifact hashes; confirm both profiles pin the same authorization-file hash and task SHA-256, and the authorization root property matches its item identity.
- Assess whether `TreatAsLocalProperty`, authorization import order and target dependencies actually prevent caller-controlled properties from changing the authorized root before any restore/compile-dependent operation.
- Independently inspect Windows path normalization, case, trailing separators, `.`/`..`, exact equality versus sibling prefixes, root containment and reparse-point/junction handling.
- Verify the 19 per-case exit codes, diagnostics, command/log hashes, no-restore/no-Csc observations, external-output observations, and restoration hashes. Confirm the two authorization mutations and junction probe left no residue.
- Confirm the source and package-copy checks remain present and that the lock/assets graph remains the 13-package default-pruned graph without `System.Reflection.Metadata`.
- Keep conclusions bounded to the guard-only evidence. No full restore/build, tests, discovery, native experiment, publisher/signer work, network-isolation claim, production integration or P2 activation is established here.

The repair was implemented in the same work session as its validation. This handoff is intentionally focused so the next reviewer can assess the authorization chain and the recorded probes without treating implementation self-checks as independent certification.
