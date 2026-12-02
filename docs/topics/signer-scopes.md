# Signer scopes

This page explains signer scopes for integrators using revision-8 party
descriptors to limit which keys can sign a CAP record.

A revision-8 descriptor can declare `signing_scopes` by role, active key
thumbprint, and artifact kind. CAP checks the relevant descriptor before
custody signs. A key outside the scope causes acceptance, replacement
acceptance, termination, and receipt signing to return
`{ ok: false, error: "refused", code: "signing_refused" }`.

Descriptor succession checks the predecessor's scope for the `descriptor`
kind. A failed scope check returns `invalid_input` with
`descriptor_chain_invalid`. See the [API reference](../reference/api.md#errors)
for the other signing failures.
