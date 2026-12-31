# IA-0002-D05-P2 certification repair scope

Campaign ID: `IA-0002-D05-P2-CERT-REPAIR`. The direct request to execute the current task authorizes this preparation-only repair. This record identifies the workspace selected under that authority; it is not a P2 execution decision.

- Task SHA-256: `9155E29CD2ACB6E1F2602A09C5243B8974C30E68150897D6EEDCE49929CDFDAF`.
- Independent report SHA-256: `FF3A306F1263FE2666930C404E873D03F0C9B18FC33A1D43182CC5E95F6AE8D0`.
- Exact approved Windows validation root: `C:\Users\dan\IA-0002-D05-P2-CertRepair`, confirmed absent before materialization. The prior candidate is read-only.
- Approved configuration: .NET SDK `10.0.405`, `net10.0`, Debug, default pruning, the candidate-local copied feed, and locked restore. The profile's inline `D05P2AuthoredCompile` items are the approved-source manifest, transcribed from the independently certified materialization SHA-256 `955C2B3F4063EF29F8502FB794DBEBC7FB26B85876EA4FB54885E19409E95FC5`.

The allowed targets are local-source `Restore` using the audited restore-only profile, the repaired verification target, and `Compile` with no restore, project-reference builds, compiler-server reuse or analyzer execution. The target-free restore evaluation resolved only the expected SDK/local project, props and restore profile, three package references, no project references or downloads, and the candidate-local feed/cache. The candidate uses verified existing archives. Telemetry and workload notification are disabled for the process; this is not enforced network isolation. Post-restore imports must be assessed before verification or compilation.

Negative probes may temporarily mutate files only inside this validation root and must restore verified identities. Tests, discovery, native probes, candidate assembly execution, Git mutations, network access, package acquisition, production integration, and Stage 2/P2 activation are not authorized. The binding of final identities is recorded in the additive repair closeout.
