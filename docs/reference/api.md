# Signer API

This reference lists the package exports, signing inputs, and result shapes
for developers calling the TypeScript signer.

## Signing functions

Each function takes a record of claims, a key handle, and optional settings.
All return a `Promise<SignResult<T>>`. On success, `result` contains the
compact JWS under the field shown below.

| Function | Signed record | Success field |
|---|---|---|
| `signDescriptor(claims, handle, opts?)` | Genesis or successor Party Descriptor. Successors require `opts.predecessor`. | `descriptor` |
| `signReceipt(claims, handle, context, opts?)` | Receipt against a chain view or bare legacy revision text. | `receipt` |
| `signAcceptance(claims, handle, chain, opts?)` | Acceptance using the context the verifier derives from the chain. | `acceptance` |
| `signPartyReplacement(claims, handle, chain, opts?)` | Departing party's marked acceptance of a declared replacement. | `acceptance` |
| `signTermination(claims, handle, chain, opts?)` | Termination using the context the verifier derives from the chain. | `termination` |

## Type exports

| Type | Contract |
|---|---|
| `KeySnapshot` | One public key identity, `{ kid: string; publicKey: string }`. |
| `KeyHandle` | The two [key callbacks](#key-handles). |
| `ChainView` | The [four arrays](#chain-views) of artifact text. |
| `SigningOptions` | [Options](#options) shared across all signing functions. |
| `DescriptorOptions` | `SigningOptions` with optional `predecessor` facts for `signDescriptor`. |
| `SignError` | The [error variants](#errors). |
| `SignResult<T>` | `{ ok: true; result: T }` or `{ ok: false } & SignError`. |

## Key handles

| Callback | Return value |
|---|---|
| `keyIdentity(handle)` | A `KeySnapshot` or a promise for it. Return the key ID and raw base64url public key together from one atomic snapshot. |
| `sign(message, handle)` | A `Uint8Array` or a promise for it. Sign the exact message bytes with the held key. A Buffer or a `Uint8Array` from another realm also works. |

Each callback receives the original handle. The signer uses the snapshot's
`kid` in preparation. If you provide `opts.keyIdentity`, preparation
checks that identity before either callback runs. An explicit `null`
returns `invalid_input` with `invalid_type`.

With descriptor membership evidence, an unauthorized declared identity
returns `signing_key_mismatch`. After successful preparation, the signer
takes one snapshot and compares it with the declared identity. A mismatch
returns the same refusal before signing.

## Chain views

A `ChainView` contains four string arrays: `revisions`, `acceptances`,
`descriptors`, and `terminations`. Pass all four, including explicit empty
arrays. For acceptances and terminations, the verifier derives the claimed
revision and the holder's descriptor history from the verified chain.

For a receipt against bare legacy revision text, the verifier checks the
receipt claims against that revision. The revision supplies no signing key,
so the custody guard checks the snapshot key and receipt verification lists
`signature` in `not_verified`. For otherwise valid inputs, a bare
revision-8 charter produces `signing_refused`.

A chain-backed receipt checks the issuing party's descriptor keys in the
holder's view.

## Options

| Option | Value |
|---|---|
| `algorithm` | `Ed25519` or `ML-DSA-65`. Omit it or pass `undefined` or `null` for Ed25519. An unsupported value returns `invalid_input` with `algorithm_unsupported` before either key callback. |
| `limits` | The verifier's `Partial<Limits>`. |
| `profile` | The verifier's `Profile`, with `algorithms` and/or `revisions: { min, max }`. Omitting an axis admits the full supported range for it. |
| `keyIdentity` | A caller-declared `KeySnapshot` for preflight. Omit it to use the handle's snapshot during preparation. |
| `predecessor` | The verifier's `DescriptorPredecessor` with signed `lineage`, for `signDescriptor` only. See [descriptor rotation](../how-to/rotate-descriptor-keys.md). |

Pass an options object with known own keys, or omit it. An invalid root
shape, an unknown own key, or a throwing getter returns `invalid_input`
with `invalid_type`. Defined members use ordinary property reads at entry,
including inherited and nonenumerable members. Class instances and Map
objects work where the verifier accepts their properties. Map entries are
separate from object properties.

The verifier checks limits before profile, algorithm, and the key snapshot.
Invalid member values remain opaque for these checks. Malformed values
such as bigint, symbol, or boxed numbers retain the verifier's
`invalid_limits` or `invalid_profile`. Nonfinite or explicitly undefined
limit values return `invalid_limits`.

Sparse algorithm lists return `invalid_profile`. The signer returns that
code without reading entries if the list is longer than the algorithm
registry. Profiles limited to EdDSA, to ML-DSA-44 and ML-DSA-87, or to
revision 1 exclude every artifact the signer emits. Exclusions return
`algorithm_outside_profile` or `revision_outside_profile`.

### Algorithms and wire revisions

Legacy artifacts, including receipts, use Ed25519 at protocol revision 2
or ML-DSA-65 at revision 3. At protocol revision 8, party descriptors,
acceptances, including the marked acceptance from `signPartyReplacement`,
and termination notices can use either algorithm.

Select ML-DSA-65 with `{ algorithm: "ML-DSA-65" }`. The handle signs the
message using pure ML-DSA and an empty context per RFC 9964.

### Profile scope

For acceptance and termination, the caller's profile covers the claimed
revision, the signing party's descriptor history, and the new artifact.
The verifier checks the rest of the set under the full default profile.
For receipts, the profile covers the new artifact and the retained set.
For descriptors, it covers the new artifact and predecessor history.

### Input retention and limits

The signer copies claims into fresh plain JSON objects and arrays before
awaiting either key callback. Claims can contain strings, finite numbers,
booleans, and null. Repeated objects are copied separately. Non-JSON
claims, cycles, and throwing reads return `invalid_input` with `invalid_type`.

The copy uses an iterative traversal with the verifier's maximum JSON
bounds. Values beyond those bounds return `invalid_input` with
`signing_input_invalid`. The verifier applies caller limits during
preparation, including the final compact size with signature bytes.
Raised limits also apply to assembly and the custody guard.

The signer captures defined chain, predecessor, and option members at entry.
Retained artifact lists use fresh arrays. Context list copies stop at the
item limit and defer that error until the verifier checks context.
Predecessor lineage uses the verifier's absolute item ceiling. The verifier
checks artifact text under artifact byte limits and parsed claims under JSON
string limits.

## Errors

Every failure has `ok: false`. Only `invalid_input` and `refused` carry
`code`. The former preserves verifier input codes and signer input errors.
The latter has the two codes listed below.

| Error | Meaning |
|---|---|
| `invalid_input` with `code` | Claims, context, limits, profile, or options fail an input check. |
| `invalid_key_handle` | The snapshot callback fails, the snapshot is malformed, or the verifier returns `signing_key_invalid`. |
| `refused` with `signing_refused` | The claims contradict the holder's verified view (R1 through R3), or the key is outside the [descriptor scope](../topics/signer-scopes.md). |
| `refused` with `signing_key_mismatch` | The kid, public key bytes, or algorithm fails to match the holder's descriptor key, or the snapshot differs from the declared identity. |
| `algorithm_unsupported_on_substrate` | The runtime lacks crypto to verify the selected algorithm or a context artifact. |
| `signing_failed` | The callback fails, returns a malformed signature, or signs with the wrong key. |
| `verification_failed` | `finishSigning` rejects what preparation approves. |

A snapshot with a malformed Ed25519 key returns `invalid_key_handle`.
This includes noncanonical y coordinates, no curve point, x = 0 with the
sign bit set, and small-order keys. Invalid keys in descriptor claims can
fail earlier with `signing_input_invalid`.

### Predecessor errors

A malformed context type returns `invalid_input` with `invalid_type`.
For otherwise valid descriptor claims, predecessor checks can return these
failures before signing:

- `invalid_input` with `invalid_type` for a non-object predecessor, both
  digest aliases (`digest` and `descriptor_digest`) missing, missing or empty
  `lineage`, null `lineage`, non-string lineage entries, or throwing reads.
- `invalid_input` with `descriptor_chain_invalid` for a missing or null
  successor predecessor, a valid predecessor on genesis, a broken signed
  lineage, or digest aliases that disagree with the reverified lineage.
- `invalid_input` with `algorithm_outside_profile` or
  `revision_outside_profile` when the profile excludes the history, and
  `algorithm_unsupported_on_substrate` when it requires unavailable crypto.
