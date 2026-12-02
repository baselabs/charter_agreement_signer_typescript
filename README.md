# @charter-agreement-protocol/signer

[![CI](https://github.com/baselabs/charter_agreement_signer_typescript/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/charter_agreement_signer_typescript/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/@charter-agreement-protocol/signer)](https://www.npmjs.com/package/@charter-agreement-protocol/signer)
[![Docs](https://img.shields.io/badge/docs-API_reference-blue)](docs/reference/api.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

The TypeScript signer helps Node applications sign Charter Agreement Protocol (CAP)
records using keys they already hold. It delegates protocol checks to the CAP
verifier and asks your key store to sign through a caller-supplied handle.

## Why use the CAP signer with the agents you already run

An agent that signs agreements for your company needs a signing key. Common setups put the key in
the agent's environment, or give the agent an API that signs whatever bytes it sends. This package
sits between your agent and your key store in Node and adds checks before and after each signature.

| | Signing without the library | With the CAP signer added |
|---|---|---|
| Where is the private key? | Often in the agent's environment, or behind an API that signs anything | In your HSM, cloud key service or other custody; the library calls a handle and never sees the key |
| What gets signed? | Whatever bytes the agent builds | CAP's exact bytes for one of five record types, built from checked fields |
| Something that would not check out | Found later, by the other party | Refused before the key is used: wrong key, contradictory fields, size limits, unsupported algorithm |
| A key used for the wrong job | Depends on the agent following its instructions | A party's published key history can limit each key to roles and record types; a key outside its limit is refused before the key store signs |
| Is the result good? | A separate check, if someone wrote one | Each signature is checked against the key, and the finished record is checked by the CAP verifier before the call returns |

**In everyday terms.** After a key change, the Node service that renews supplier agreements is
still pointed at the old key. Without the library, the key store signs and the supplier's systems
reject the acceptance days later. With the signer, the call is refused for a key mismatch before
the key store is touched. The signer caught the wrong key; whether the renewal should happen at all
stays with your code.

**Where the CAP signer adds little**

If you already sign through your own key-store code and run the CAP verifier on every result, the
signer mainly saves you writing and maintaining those checks.

**Where the CAP signer earns its place**

- An agent signs for your company and must never hold the private key.
- A record the other party will reject should fail on your side, before the key is used.
- Different keys sign different kinds of records, and that split should hold whatever the agent does.

**What the CAP signer does not do**

It does not decide whether your agent should be signing. Anyone your code lets call it can ask it
to sign; keep that choice in your own code. It does not evaluate the terms it signs.

**Related open protocols.** Each does one job and can be used without the others. [ABP](https://github.com/baselabs/agent_blueprint_protocol) describes an agent and its declared limits so a host can check them. [CAP](https://github.com/baselabs/charter_agreement_protocol) records what the parties agreed and which version is in force. [BAP](https://github.com/baselabs/bounded_authority_protocol) lets a service check a signed grant for each action an agent attempts. [RequestSeal](https://github.com/baselabs/request_seal) lets a receiver check which key signed each HTTP request or response and that the signed parts arrived unchanged.

## Install

```console
npm install @charter-agreement-protocol/signer
```

## Sign a descriptor

Save this example as `sign-descriptor.mjs` and run it with Node.

```js
import { signDescriptor } from "@charter-agreement-protocol/signer";
import { generateKeyPairSync, sign as nodeSign } from "node:crypto";

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const publicKeyBase64url = publicKey.export({ type: "spki", format: "der" }).subarray(-32).toString("base64url");

const handle = {
  keyIdentity() {
    return { kid: "my-key-001", publicKey: publicKeyBase64url };
  },
  sign({ transcript }) {
    return nodeSign(null, transcript, privateKey);
  },
};

const result = await signDescriptor(
  {
    protocol_revision: 2,
    descriptor_number: 1,
    verification_keys: [
      { key_id: "my-key-001", algorithm: "Ed25519", public_key: publicKeyBase64url, status: "active" },
    ],
    attestation_hints: [],
    extensions: { critical: {}, optional: {} },
    effective_from: new Date().toISOString(),
  },
  handle,
);

if (!result.ok) throw new Error(JSON.stringify(result));
console.log(result.result.descriptor); // Post-verified compact JWS
```

## Documentation

- Learn with the [first descriptor tutorial](docs/tutorials/first-descriptor.md)
- Read about the [signing model](docs/topics/signing-model.md) and [signer scopes](docs/topics/signer-scopes.md)
- Follow the guides to [rotate descriptor keys](docs/how-to/rotate-descriptor-keys.md), [inspect a signed receipt](docs/how-to/inspect-receipt.md), and [upgrade](docs/how-to/upgrading.md)
- Look up the [signer API](docs/reference/api.md)

### Release source attestation

See [release source attestation](CONTRIBUTING.md#release-source-attestation) for the predicate and verification commands.

## Compatibility

See [compatibility](docs/reference/compatibility.md) for supported Node and verifier versions.

## License

[Apache-2.0](LICENSE), maintained by BaseLabs Holdings LLC. See [NOTICE](NOTICE) and
[contribution terms](CONTRIBUTING.md#commits).
