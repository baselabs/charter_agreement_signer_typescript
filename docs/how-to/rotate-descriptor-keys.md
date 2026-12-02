# Rotate descriptor keys

Use this guide when you maintain a party's descriptor history and need to
sign a successor with a different set of active keys.

1. Compute the successor's complete active key commitment with the verifier's
   `descriptorNextKeyCommitment` and put it in `next_key_commitment` on the
   current descriptor when committing to a successor in advance. A
   revision-8 promise opens against the same active key set in revision 8
   or 9. A revision-9 parent requires a revision-9 successor.
2. To sign the successor, pass the current descriptor's verified
   `DescriptorPredecessor` facts, including signed `lineage`, in
   `opts.predecessor`. Use a handle for an active key in that predecessor.
3. For a revision-9 successor, supply `opts.possessionHandles` with each
   active key ID and its handle. The signer produces a fresh proof for
   every active key, including overlap keys. The predecessor's handle
   signs continuity over the assembled proofs.
4. After signing, encode the unsigned distribution document with
   `encodeDescriptorPublication`. Include the complete signed history in the
   document. Use publication revision 9 when the history ends at revision 9.
   Check it with `verifyDescriptorPublication` and your retained checkpoint.

For a successor to a genesis descriptor, get the predecessor facts with
`verifyDescriptor`:

```ts
import { signDescriptor } from "@charter-agreement-protocol/signer";
import { verifyDescriptor } from "@charter-agreement-protocol/verifier";

const previous = verifyDescriptor(genesisCompact);
if (!previous.ok) throw new Error(previous.code);
const next = await signDescriptor(successorClaims, continuityHandle, {
  predecessor: previous.facts,
  possessionHandles: { [activeKid]: activeHandle },
});
```

This successor declares one active key and omits `possession_proofs` from
its input claims. If a key serves both purposes, pass its handle in both
places. A provider that declines any requested proof yields a signing
failure and the signer returns no descriptor.

With an uncommitted predecessor and a usable continuity key in scope, omit
a lost key or retain it as `retired` if its algorithm is eligible for
issuance. A retired key carries no proof. If a predecessor promised that
key, omitting or retiring it at opening returns `invalid_input` with
`descriptor_commitment_mismatch`.

When the promised set cannot sign, form a new genesis and follow the
charter's party replacement rules. Losing the departing party's last
eligible key can prevent replacement through the charter.
