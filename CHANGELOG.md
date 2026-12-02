# Changelog

This changelog lists notable releases for developers using
`@charter-agreement-protocol/signer`. The package follows
[Semantic Versioning](docs/reference/compatibility.md#semantic-versioning).

## [Unreleased]

## [2.0.0] - 2026-12-02

### Added

- Sign revision-9 descriptors with a possession proof from every declared
  active key. The continuity signature covers the complete proof set.
- Emit ML-DSA-87 artifacts where the selected protocol revision admits them.

### Changed

- Require verifier 3.0.0. The custody callback receives a `SigningRequest`
  with the purpose, artifact kind, revision, key ID, algorithm, and exact
  transcript.
- Require a held chain view containing the accepted named revision for
  receipt signing. Governance at the issuer's occurrence time remains a
  verification fact.
- Update the shipped signer corpus for chain-based receipt signing.

## [1.1.0] - 2026-11-28

### Changed

- Require verifier 2.0.0 for revision-8 scope checks before custody. Document
  receipt inspection with the verifier and cover the round-trip in Node and
  the browser bundle.

- Document revision-8 committed descriptor rotation through the existing
  signing operation.

- Read CI runtime defaults and compatibility lanes only through the shared
  toolchain reader, with exact installed-version checks.

- Resumes approved npm releases on the same commit, refusing missing package
  names, retired versions and differing archive bytes. Preserves verified
  consumer files for the maintainers' GitHub release and reads npm integrity back.
- Qualifies commits only through landing CI, with exact runtime checks and a
  required site job. The maintainers' release process dispatches protected npm
  and Pages publication from the default branch after qualification.

### Added

- Sign revision-8 quorum acceptances and termination notices, and sign the
  departing party's assignment acceptance with `signPartyReplacement`.
- Validate a caller-declared public key identity before accessing the
  handle. The shared 137-row table checks the refusal, snapshot mismatch,
  and successful successor in Node and the browser bundle.

### Fixed

- Keep verifier error order when retaining signing contexts, reject invalid
  algorithm counts before reading entries, and copy signatures without
  invoking caller conversion methods.

## [1.0.0] - 2026-11-09

### Changed

- Stabilizes the public API under Semantic Versioning. Wire revisions 1
  through 3 and the certified corpus stay unchanged.
- Ships the unchanged 121-row signer corpus in `conformance/`, moved from
  the test fixtures, and its Elixir reference identity in `reference.json`.
- Pins and checks the published Elixir 1.0 conformance reference. The release
  gate verifies packed contents, reproducible bytes, installed README examples
  and generated declarations.
- Supports verifier `^0.7.0 || ^1.0.0`, with both lines qualified at release.
  The signer 0.3.x support window closed with the 1.0.0 release. Its
  verifier 0.7 compatibility did not extend verifier 0.7 security support.
- Refreshes documentation, security support, Node requirements and workshop
  version labels. Updates development tools and runs resource-cost checks in CI.
- Stages verified archives with provenance through the existing npm trusted
  publisher. Owner approval with 2FA is required to make them public.

## [0.3.0] - 2026-10-14

### Added

- `signDescriptor` accepts the verifier's `DescriptorPredecessor` as
  `opts.predecessor`, with retained signed `lineage`, for successor descriptors.
- All four functions accept verifier `limits` and `profile` options. Limits
  include the final compact and context artifacts and also apply to the custody
  guard and completion. Profiles check the new artifact and retained context.
- `signReceipt` accepts bare revision text as well as a chain view. With a
  bare revision, the custody guard checks the snapshot key and verifier facts
  list `signature` in `not_verified`.
- Export `SigningOptions` and `DescriptorOptions`. Real-key tests cover
  Ed25519 and ML-DSA-65 successors and pre-sign refusals, with zero signing calls
  asserted on rejection. The browser bundle test runs the complete workshop flow.
- Include `SECURITY.md`, `CODE_OF_CONDUCT.md`, and `CONTRIBUTING.md` in the
  npm package with this package's reporting and contribution practices.
- Run the shared signer table from `charter_agreement_signer` 0.5.0, copied byte for byte with
  a SHA-256 check. All 121 rows use real seed keys and compare result shapes,
  codes, snapshot counts, and custody counts. Twelve Ed25519 successes match
  exact compacts; five ML-DSA-65 successes pass public verification. The explicit
  list of unexpressible rows is empty, and the run count is asserted. Eight
  shared requests or contexts needing ML-DSA-65 refuse before browser custody.

### Changed

#### Breaking changes

- `signAcceptance` and `signTermination` take a raw chain view as their third
  argument. The verifier derives context from that chain. See [upgrading the
  chain view](docs/how-to/upgrading.md#pass-a-raw-chain-view).

- The holder's own descriptor key is checked before signing. A wrong kid,
  public key, or key algorithm returns
  `{ ok: false, error: "refused", code: "signing_key_mismatch" }`.
  `signing_key_invalid` maps to `invalid_key_handle`. For otherwise valid
  descriptor claims, an absent or null successor predecessor, a valid predecessor
  supplied to a genesis, broken signed lineage, or digest aliases that disagree
  with the reverified lineage return `invalid_input`/`descriptor_chain_invalid`.
  A non-object predecessor, both digest aliases absent, or missing, null, empty,
  or non-string lineage return `invalid_input`/`invalid_type`. Throwing reads also
  return `invalid_type`. History excluded by a profile or requiring unavailable
  crypto preserves the profile or substrate code.
- Context, claims/context mismatches, profile exclusions, and compact size
  limits reject before the signing callback. Missing or malformed context
  types return `invalid_input`/`invalid_type`; malformed sets preserve the
  verifier's code, including `compact_invalid`. `verification_failed` now
  means only that `finishSigning` rejected what preparation approved.
- Unavailable crypto returns the top-level
  `{ ok: false, error: "algorithm_unsupported_on_substrate" }` before signing,
  including an ML-DSA-65 request on the browser bundle.
- Rename `invalid_handle` to `invalid_key_handle` with the same result shape.
  See [upgrading error handling](docs/how-to/upgrading.md#update-options-and-error-handling).
- Options must be absent or a plain object containing only `algorithm`,
  `limits`, `profile`, and (for `signDescriptor`) `predecessor`. Unknown keys,
  non-plain objects, and unreadable getters return `invalid_input`/`invalid_type`.
  Malformed limits and profiles preserve `invalid_limits` and `invalid_profile`.
  Previously, a misspelled option key silently fell back to Ed25519.

#### Other changes

- Delegate preparation and completion to verifier 0.7.0's `prepareSigning`
  and `finishSigning`; remove the signer's context derivation,
  producer calls, assembly calls, and choice of post-sign verification function.
- Require `@charter-agreement-protocol/verifier` ^0.7.0. Its signing preparation
  corpus uses the public input shapes, and signing plans can only be made through
  `prepareSigning`. The signer already uses that path.
- Accept signature bytes from any JavaScript realm, including Buffer and plain
  `Uint8Array`. Ed25519 snapshot keys with noncanonical y coordinates, no curve
  point, x = 0 with the sign bit set, or small order return `invalid_key_handle`.
  Invalid descriptor claim keys can fail earlier with `signing_input_invalid`.
  The verifier checks option values before either key callback. Sparse profile
  algorithm lists return `invalid_input`/`invalid_profile`; nonfinite or
  explicitly undefined limit values return `invalid_input`/`invalid_limits`.
- Copy claims into plain JSON before the first `await`, without array
  constructor hooks. Read defined context and predecessor members once and
  retain artifact lists for the verifier. Lineage arrays have no JSON bounds.
  Claims entry guards use the verifier's maximum JSON bounds. Caller limits and final compact size are
  checked by `prepareSigning`; oversize claims return `signing_input_invalid`.
  Predecessor lineage has no signer item limit.
- Read defined option members once with ordinary property access, including
  inherited members and accepted class or Map properties. Keep invalid member
  values opaque for the verifier's checks. Return every verifier option error,
  including copy errors. Long algorithm lists retain an invalid length without
  walking their entries.
- Run all 121 shared rows in Node and the browser bundle with no skips.
  `ml-successor-ok` and `ml-successor-wrong` now use their table
  `expected_limited`: `algorithm_unsupported_on_substrate`, one snapshot, and
  zero custody calls because the browser cannot verify ML-DSA-65 predecessor
  history. Node retains successor success and
  `invalid_input`/`descriptor_chain_invalid`, respectively. Removing the duplicate
  `termination-excluded-context` row
  reduces the exact Ed25519 success count from 13 to 12 in each lane.
  Existing row outcomes and the signer API remain unchanged with this build.
- Resolve limits, then profile, then algorithm, before taking the key snapshot.
  Absent, `undefined`, and `null` algorithms select Ed25519. Explicit values are
  `Ed25519` and `ML-DSA-65`; others return `invalid_input`/`algorithm_unsupported`
  before either callback. The snapshot checks only a non-empty string kid and
  a string public key; the verifier checks key encoding and shape.
- Keep version 0.3.0 and the workshop badge. Builds remove stale library output;
  CI typechecks and builds the workshop on Linux with Node 24.8.0 and Node 24.
- SECURITY.md uses GitHub private vulnerability reporting. Evidence descriptions
  name the checks that run; this signer has no telemetry.
- See the [profile scope](docs/reference/api.md#profile-scope) for the shared ruling.

- CAP 0.5 required distinct party histories and explicit chain arrays.
- Verifier 0.6 changed claims validation and retained predecessor inputs.
  See [upgrading claims and predecessor inputs](docs/how-to/upgrading.md#update-claims-and-predecessor-inputs).

## [0.2.2] - 2026-10-06

### Changed

- Update the build compiler from TypeScript 5.9.3 to 7.0.2 (`^7.0.2`),
  removing the `~5.9.0` pin; update `@types/node` to 26.6.4 (`^26.6.4`).
- Reconcile README and workshop documentation with verifier 0.5.0 and signer
  0.2.2. Make the Node quickstart executable, document development and trusted
  publisher staging, and clarify the workshop's chain/receipt verification,
  artifact kinds, refusal ordering, and Node-only ML-DSA support.
- Observed on October 6, 2026: `npm ci`, `typecheck`, all 18 tests, `build`,
  `typecheck:web`, `build:site`, and `npm pack --dry-run` pass.
  `diff -ru` against the TypeScript 5.9.3 baseline reports no differences:
  all four emitted JavaScript and declaration files are byte-identical.
  `npm outdated --json` returns `{}`.

## [0.2.1] - 2026-09-24

### Changed

- Require `@charter-agreement-protocol/verifier` `^0.5.0` (resolved 0.5.0).
  Verifier 0.5.0 adds a capability probe, signature registry identity,
  descriptor timestamp floor, and 104-case corpus for consumers. Its
  producer surface and the signer API stay unchanged. Strict typechecking
  and all 18 tests pass against verifier 0.5.0.
- Corrected in 0.3.0: 0.2.2 did not add signer capability metadata,
  profile options, or telemetry.

## [0.2.0] - 2026-09-17

### Changed

- **The R1 through R3 honest-signer refusals now run pre-sign** (previously
  deferred to post-sign verification with mislabeled errors; the `refused`
  error was unreachable): `signAcceptance` / `signTermination` run the
  verifier package's refusal checks after framing, before the key signs.
  Breaking within 0.x: `signTermination`'s view requires `chain`,
  `signAcceptance` enforces the guards over the `chain` it previously
  ignored, and `signReceipt` requires its issuing view (the reference
  takes a context, never none).
- Post-sign verification failures return the bare `verification_failed`
  (the reference vocabulary); malformed claims are rejected pre-sign as
  `invalid_input` through the producer claims gate. No claim-shape defect
  burns a key operation.
- **All protocol logic is delegated to the verifier package's producer
  surface (`^0.4.0`)**: framing, the claims gate, the refusal guards, and
  assembly; this package keeps custody only (atomic snapshot, sign
  callback, wrong-key guard, post-sign verification, closed errors).

## [0.1.1] - 2026-09-14

### Changed

- Advance the package and lockfile versions to 0.1.1.

## [0.1.0] - 2026-09-14

### Added

- Add one signing function per artifact kind, the
  key-handle contract with the atomic `keyIdentity` snapshot, the
  wrong-key guard, and post-sign verification through
  `@charter-agreement-protocol/verifier`.

[Unreleased]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/baselabs_charter_agreement_protocol_signer-v2.0.0...main
[2.0.0]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v1.1.0...baselabs_charter_agreement_protocol_signer-v2.0.0
[1.1.0]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/baselabs/charter_agreement_signer_typescript/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/baselabs/charter_agreement_signer_typescript/tree/v0.1.0
