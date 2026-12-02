# Inspect a signed receipt

Use this guide when you sign a receipt against a chain view and need to
inspect or export the evidence returned by the CAP verifier.

Retain the chain view containing the accepted revision used when signing.
Pass it with the signed receipt
to `inspectReceipt`. Supply a tagged grant digest from your records if one
is available. Omit the reference or pass `null` when you hold none.

```ts
import { signReceipt } from "@charter-agreement-protocol/signer";
import { inspectReceipt } from "@charter-agreement-protocol/verifier";

const signed = await signReceipt(claims, handle, chain, options);
if (signed.ok) {
  const checked = inspectReceipt(signed.result.receipt, chain, grantReference, {
    limits: options.limits,
    profile: options.profile,
  });
  if (checked.ok) {
    const { provenance, grant, agreement } = checked.inspection;
    const exported = JSON.stringify(checked.inspection);
  }
}
```

Read `provenance.scope_status` and `provenance.signer_thumbprint` for the
signing key's scope evidence. `grant` compares the digests. `agreement`
compares the receipt claims with the revision governing at `occurred_at`.
The exported inspection contains the original signed segments and decoded
claims. Handle it as receipt evidence.
The decoded outcome is the issuer's signed claim. Use `decodeReceipt` from
the verifier for claims-only reading before the signed chain is available.
