# Signing model

This page explains the split between signing, verification, and key custody
for developers integrating CAP with an existing key store.

Your application chooses when to sign. The caller holds the private key.
The signer uses the public identity and the signing callback on the
[handle](../reference/api.md#key-handles). Test handles stay in the test
suite. The package has no HTTP transport, telemetry events or hooks, or
signer capability report.

The signer copies claims and retains context and options before awaiting
custody. The verifier's `retainSigningContext` preserves `prepareSigning`'s
check order for framing, claims, keys, scope, and context. The signer invokes
custody with a purpose and the verifier's exact transcript. A descriptor
that requires possession proofs collects those signatures before preparing
its continuity transcript.

The signer verifies the returned signature against the snapshot public key.
The verifier's `finishSigning` then assembles and verifies the compact under
the retained context and settings. Errors use the [API error contract](../reference/api.md#errors)
and omit key material, transcript bytes, claim contents, and callback exceptions.

## The sibling verifier

The TypeScript verifier is the signer's sole runtime dependency. It ships a
corpus certified against the Elixir protocol reference, and this signer
checks its artifacts through that verifier. Both packages run without
Elixir. The [Elixir companion signer](https://hex.pm/packages/charter_agreement_signer)
implements the same custody role.
