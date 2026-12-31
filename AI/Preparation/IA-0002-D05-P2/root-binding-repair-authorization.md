# CERT-03 root-binding repair authorization record

Campaign: `IA-0002-D05-P2-ROOT-BINDING-REPAIR`

This additive record implements the directly submitted follow-up task, SHA-256 `1C63FA87CED86EC88B02110B14D129F3A03DE6796E80863150B4CAAA749011DB` (167 lines, last write `2026-12-31T19:04:53.3003139Z`). It does not amend the historical campaign authorization, closeout, certification, or evidence.

## Authorized identity

- Fresh isolated validation root: `C:\Users\dan\IA-0002-D05-P2-RootBindingRepair`.
- The root did not exist when this record was prepared.
- The root identity is stored in `D05P2RootAuthorization.props`, together with the task SHA-256 and the filesystem ancestor list.
- Both MSBuild profiles pin that authorization file's SHA-256. Shared root-binding targets validate its identity and compare the normalized caller path to the pinned root item.
- The shared targets and validation script are root-agnostic; the approved path is data in the separately hash-pinned authorization file.

## Authorized work

This follow-up authorizes bounded preparation-only changes to the candidate and restore profiles, shared root-binding target, explicit-case driver's input binding, and directly related manifests and documentation. It also authorizes creation of the fresh candidate from the previously measured local inputs and targeted MSBuild guard-only validation.

Validation may invoke only `D05P2ValidateRestoreScope` and `D05P2VerifyProfile` (including their authorization dependencies) against the fresh candidate, without running `Restore`, `Compile`, Csc, tests, discovery, or native code. Negative checks may temporarily alter only the fresh candidate's authorization file or a fresh-candidate directory, using immutable backups and guaranteed restoration. Package archives and the package cache must be copied from the existing local candidate; network access and package acquisition are prohibited.

## Preservation and boundaries

The prior candidate `C:\Users\dan\IA-0002-D05-P2-CertRepair`, historical candidate, historical evidence, prior authorization, prior closeout, and prior certifications remain read-only. The five protected native-test gate files, production source, and Git state are outside the authorized change scope. CERT-01 and CERT-02, the no-pruning `NU1102` branch, publisher authenticity, signer trust, P2, and production integration are not reopened or authorized.

This record and its candidate-specific binding do not constitute independent certification or P2 activation. A fresh independent review is required after the validation evidence is complete.
