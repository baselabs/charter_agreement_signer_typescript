# Upgrade the signer

Use this guide when moving an existing integration to the current signer
and verifier contracts. Check the [compatibility table](../reference/compatibility.md)
before updating your dependencies and lockfile.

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
