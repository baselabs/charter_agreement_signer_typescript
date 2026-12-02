# Rotate descriptor keys

Use this guide when you hold a party's active signing key and need to sign a
successor descriptor that opens a revision-8 key commitment.

1. Compute the successor's complete active key commitment with the verifier's
   `descriptorNextKeyCommitment` and put it in `next_key_commitment` on the
   current descriptor. Use `protocol_revision: 8` for both descriptors.
2. To sign the successor, pass the current descriptor's verified
   `DescriptorPredecessor` facts, including signed `lineage`, in
   `opts.predecessor`. Use a handle for an active key in that predecessor.
3. After signing, encode the unsigned distribution document with
   `encodeDescriptorPublication`. Include the complete signed history in the
   document and check it with `verifyDescriptorPublication`.

For a successor to a genesis descriptor, get the predecessor facts with
`verifyDescriptor`:

```ts
import { signDescriptor } from "@charter-agreement-protocol/signer";
import { verifyDescriptor } from "@charter-agreement-protocol/verifier";

const previous = verifyDescriptor(genesisCompact);
if (!previous.ok) throw new Error(previous.code);
const next = await signDescriptor(successorClaims, handle, { predecessor: previous.facts });
```

The verifier checks the opening before the key signs. A failed opening returns
`invalid_input` with `descriptor_commitment_mismatch`. See
[predecessor errors](../reference/api.md#predecessor-errors) for failures in
the supplied history.
