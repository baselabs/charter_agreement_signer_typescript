# Upgrade the signer

Use this guide when moving an existing integration to the current signer
and verifier contracts. Check the [compatibility table](../reference/compatibility.md)
before updating your dependencies and lockfile.

## Upgrading to 2.0

1. Deploy verifier 3.0-capable consumers before emitting revision-9
   descriptors. Install signer `^2.0.0` and update your lockfile. Update any
   direct verifier dependency to `^3.0.0` and follow the
   [verifier migration guide](https://github.com/baselabs/charter_agreement_protocol_typescript/blob/b9f52e38fe93cba06fb1c6bf3dbc667565d91167/docs/how-to/upgrading.md#upgrading-to-30).
2. Change each custody provider to `sign(request, handle)`. Sign
   `request.transcript` and return the raw signature bytes. Route provider
   policy by `request.purpose` and `request.alg`. An exhaustive purpose
   switch needs all six values in the [API reference](../reference/api.md#key-handles).
3. Pass all four retained artifact arrays to `signReceipt`, including the
   acceptances for the named revision. Handle `signing_refused` for a
   matching proposal or when the revision is absent and accepted revisions
   in the view recognize the claimed charter and both roles. If the revision
   is absent and the view holds no accepted revision, handle `invalid_input`
   with `receipt_claims_mismatch`. Use the verifier's `decodeReceipt` when
   reading claims without the chain.
4. For a revision-9 descriptor, pass claims without `possession_proofs` and
   set `opts.possessionHandles` to the handles keyed by active key ID. Keep
   passing the continuity handle as the second argument. Providers need to
   support the possession purpose as well as continuity where the same key
   serves both. Check explicit algorithm and revision profiles and use only
   issuance-eligible algorithms in the key declarations. Follow the
   [rotation guide](rotate-descriptor-keys.md) for commitments and recovery.

## Pass a raw chain view

Replace the old issuing view with the raw `ChainView` as the third
argument. Supply the four arrays in the [API reference](../reference/api.md#chain-views),
including empty arrays where needed.

```ts
// Before
await signAcceptance(claims, handle, { revisionText, descriptorCompacts, chain }, opts);
// Now
await signAcceptance(claims, handle, chain, opts);
await signPartyReplacement(replacementClaims, handle, chain, opts);
await signTermination(terminationClaims, handle, chain, opts);
```

## Update claims and predecessor inputs

Use distinct descriptor histories for the parties in legacy revisions.
Replace fixtures that reuse one history for both roles. Use canonical
revision JSON, canonical tagged base64url SHA-256 digests, and public key
encodings of the selected algorithm's byte length. Remove extra claims, including
`extensions` on termination claims.

Pass the verified `lineage` with predecessor facts when you call
`verifyDescriptor` directly or pass `predecessor` into `signDescriptor`.
Omit the predecessor for genesis. See [descriptor rotation](rotate-descriptor-keys.md)
for a successor example.

## Update options and error handling

Check [options](../reference/api.md#options) for their accepted keys. Review
[profile scope](../reference/api.md#profile-scope) when you restrict
the new artifact or its context. Build failures surface as
`invalid_input` with `signing_input_invalid`.

Replace comparisons against `invalid_handle` with `invalid_key_handle`.
Update exhaustive switches for `algorithm_unsupported_on_substrate` and the
`signing_key_mismatch` refusal code. See [API errors](../reference/api.md#errors)
for the current result shapes.
