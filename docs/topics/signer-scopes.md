# Signer scopes

This page explains signer scopes for integrators using party
descriptors to limit which keys can sign a CAP record.

A descriptor at revision 8 or 9 can declare `signing_scopes` by role,
active key thumbprint, and artifact kind. CAP checks the relevant descriptor
before custody signs the artifact transcript. A key outside the scope causes
acceptance, replacement acceptance, termination, and receipt signing to return
`{ ok: false, error: "refused", code: "signing_refused" }`.
Receipt context validation precedes the scope check. See
[Chain views](../reference/api.md#chain-views) for receipt context errors.

Descriptor succession checks the predecessor's scope for the `descriptor`
kind. A failed scope check returns `invalid_input` with
`descriptor_chain_invalid`. See the [API reference](../reference/api.md#errors)
for the other signing failures.
