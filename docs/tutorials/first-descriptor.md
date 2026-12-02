# Sign your first descriptor

This tutorial walks Node developers through signing a CAP Party Descriptor
with a fresh Ed25519 key and reading the resulting compact JWS.

1. Use a Node version listed in [compatibility](../reference/compatibility.md)
   and install the signer with the [README command](../../README.md#install).
2. Save the [README example](../../README.md#sign-a-descriptor) as
   `sign-descriptor.mjs` and run it.

   ```console
   node sign-descriptor.mjs
   ```

3. Read the printed compact JWS. The example declares one active key in a
   genesis descriptor. The public bytes in that declaration match the bytes
   returned by `keyIdentity()`. The private key stays in a Node `KeyObject`
   inside the signing callback. Before returning, the signer verifies the
   signature against the snapshot and the verifier checks the final JWS.

To use an HSM, OS keychain, or remote key server, replace the handle's
callbacks with your custodian's snapshot and signing operations. The
[API reference](../reference/api.md#key-handles) specifies what each callback
receives and returns. See [descriptor rotation](../how-to/rotate-descriptor-keys.md)
when you need to replace a descriptor's active keys.
