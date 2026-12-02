# Compatibility

This page lists runtime and verifier requirements for developers choosing
a Node deployment or updating a signer dependency lock.

This table covers the current signer line.

| Dependency | Package requirement | Floor | Qualification and advisories |
|---|---|---|---|
| Node.js | `>=24.8.0` | 24.8.0 | CI exercises the floor and the primary Node 24 lane. See the [Node.js security releases](https://nodejs.org/en/blog/vulnerability) for runtime updates. |
| [CAP verifier](https://www.npmjs.com/package/@charter-agreement-protocol/verifier) | `^3.0.0` | 3.0.0 | The verifier provides possession signing requests and chain-only receipt preparation. The registry lock and `reference.json` pin the archive. See the [verifier advisories](https://github.com/baselabs/charter_agreement_protocol_typescript/security/advisories). |

The Node lanes support Ed25519, ML-DSA-65, and ML-DSA-87 issuance. The browser
workshop bundle supports Ed25519. A request or context that needs ML-DSA in
that bundle returns `algorithm_unsupported_on_substrate` before the signing
callback for that algorithm runs.

## Semantic Versioning

The signer's exports, TypeScript contracts, options, and documented
error shapes follow Semantic Versioning. Removal, renaming, or incompatible
valid-input behavior requires a major release. This includes incompatible
changes to closed TypeScript unions.

New exports and optional options or fields are minor additions. Compatible
bug and security fixes can tighten malformed-input handling. The CAP
`protocol_revision` field identifies the wire format independently of the
package version. See the [upgrade guide](../how-to/upgrading.md) when changing
a dependency.
