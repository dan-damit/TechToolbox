# IA-0002-D05-P2 preparation milestone closeout

**Milestone:** `IA-0002-D05-P2`
**Closeout:** `2026-12-31T19:53:21Z`
**Disposition:** **PREPARATION MILESTONE COMPLETE WITH CERTIFIED LIMITATIONS**
**P2:** **INACTIVE AND UNAUTHORIZED**

## Scope and authorization

This closeout reconciles the existing IA-0002-D05-P2 preparation implementation and certification records. It does not begin production integration or authorize P2. No restore, build, compilation, test, test discovery, native feasibility execution, network access, package acquisition, or output execution is newly claimed or authorized.

The live [CurrentTask.txt](file:///C:/Users/dan/AppData/Local/TechToolbox/CurrentTask.txt) is mutable operational state and is not staged or committed. Its live SHA-256 at closeout was `5C5B9115655D129FB195B3410616887706786F1890BBF640A46BF92D2AC9F439`; this value must not be substituted for a historical task identity.

## Certification summary

| Finding | Final disposition | Governing conclusion |
|---|---|---|
| CERT-01 | **PASS_WITH_LIMITATIONS** | Historical task identity could not be fully recovered. The live task file is mutable and the missing historical bytes remain an accepted limitation; candidate measurements remain independently supported. |
| CERT-02 | **PASS_WITH_LIMITATIONS** | Candidate-local source/cache configuration and observed local resolution are supported. The evidence does not establish OS-level network isolation or technically impossible network access. |
| CERT-03 | **PASS_WITH_LIMITATIONS** | The shared compile/restore root-binding repair is independently supported at the guard level. The 19-case harness is guard-only and does not certify restore, Csc, tests, discovery, native execution, or OS race resistance. |

The latest independent CERT-03 report is [independent-certification-report-root-binding-repair-20261231T1947Z.md](./independent-certification-report-root-binding-repair-20261231T1947Z.md). The earlier independent reports [181714Z](./independent-certification-report-20261231T181714Z.md) and [1859Z](./independent-certification-report-20261231T1859Z.md) establish the historical candidate measurements and the later repair defect that preceded the root-binding correction.

## Certified technical capabilities

- Default-pruned `net10.0` dependency closure: **13 packages**.
- Newtonsoft.Json `13.0.1` is present in the measured graph.
- System.Reflection.Metadata is absent from the default-pruned graph.
- The lock and assets identities reconcile, including lock SHA-256 `6E9A90B287F48CB7779F21CC84894616E05960C79324C9D79BB4CE071BC7E41B` and assets SHA-256 `FBAFFFE35A439CD39BA8423967DCD5B7BCEB5DF70034F13894B05CD504DD12E5`.
- Historical controlled Csc evidence recorded 15 sources, 181 references, and 10 analyzer inputs, with analyzers skipped and no test/discovery task.
- Package-copy evidence reconciles seven package archives with five selected x64 assets and two unselected x86 alternatives.
- Candidate materialization was hash-checked: the original candidate had 34 mappings and the repair candidates had 35 and 37 mappings as recorded in their manifests.
- Root-binding validation recorded 19 cases: 4 positive and 15 expected negative guard results, with no Restore/Csc task invocation.
- Package-copy and package/lock identities are preserved by the existing evidence.

The lock hash above is retained exactly from the authoritative root-binding evidence; do not replace it with an inferred or separately recomputed identity.

## Independent evidence identities

| Artifact | SHA-256 |
|---|---|
| Independent 181714Z report | `FF3A306F1263FE2666930C404E873D03F0C9B18FC33A1D43182CC5E95F6AE8D0` |
| Independent 1859Z repair report | `36AD8F9CB776B8E117A4C99357973267B4D1911E86BD1780604100A7567F1117` |
| Independent 1947Z root-binding report | `8EB188B06E5ED4A55548D3C951F648022167193E11A7914811597AAD7EE628F7` |
| Protected baseline manifest | `9268D34BC9EEA74E6087F9BBF72EBE8F4FDEA330676FEDCD5C53B681409DD092` |
| Root-binding evidence index | `6910C5E32914C637739EA7748AA22623E17BA0CD591A8AEE6057539E5B4E1352` |

## Accepted limitations

- CERT-01: the exact historical CurrentTask.txt bytes cannot be recovered; this is not evidence of tampering.
- CERT-02: candidate-local configuration and local resolution do not prove enforced or OS-level network isolation.
- CERT-03: guard behavior, point-in-time reparse checks, and normalized Windows path binding are certified only within the reviewed invocation model. No race-resistant containment or bypass-resistant sandbox is claimed.
- Historical controlled Csc evidence is retained; no new restore, build, compile, test, or native execution is claimed.
- No byte-identical build or reproducible-output claim is made.
- No publisher authenticity, signer trust, or historical custody claim is made.

## Deferred work

- Alternate no-pruning NU1102 branch.
- Publisher authenticity and signer trust.
- Historical custody.
- Production integration.
- Native feasibility execution.
- Test execution and discovery.
- Full restore/build/test campaign.
- P2 activation.

## Protected repository baseline

- Parent HEAD: `7e5d974ab918a0973779e08277ca6dcebe863bc1`.
- Agent HEAD and parent gitlink: `b2630a09d56cd38c932ddd7c927c127a330c0280`.
- Parent index: `26224D154E59BA7A1437C5A09FDE8EACC1FB967D527303A36EEECB32AB745AF6`.
- Agent index: `4BD85F9624A60CF90B3A57F82B902F872CD58ECA784A275D1EA14787F48E6B76`.
- The five protected native-test gate files remain unchanged.
- Existing parent `.gitignore` modification and Agent submodule worktree changes remain unrelated owner state.

## Candidate workspace identities

- Historical candidate: `C:\Users\dan\IA-0002-D05-NF-A-P2-Candidate`.
- Certification-repair candidate: `C:\Users\dan\IA-0002-D05-P2-CertRepair`.
- Root-binding repair candidate: `C:\Users\dan\IA-0002-D05-P2-RootBindingRepair`.

Candidate workspace contents and package caches are not repository milestone inputs and are not staged or committed.

## Remaining consequential-action gates

Production integration is not authorized. P2 activation is not authorized. Any future campaign that performs restore, build, test, discovery, native, network, package acquisition, signing, or provenance work requires a separate explicit authorization and fresh evidence.

## Production integration prerequisites

1. Owner-approved P2 activation authorization.
2. Fresh full restore/build evidence under the approved configuration.
3. Full test and discovery evidence.
4. Native feasibility evidence if required.
5. OS-level network boundaries if network isolation is a requirement.
6. Publisher/signer and custody evidence if trust is a requirement.
7. Final independent certification covering executed behavior, not guard-only validation.

## Final disposition

This preparation milestone is complete and evidenced. It establishes the authorized preparation implementation and reconciles the historical, repair, and independently certified dispositions without claiming production readiness or P2 activation.
