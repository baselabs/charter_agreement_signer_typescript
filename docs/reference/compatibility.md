# Compatibility

This page lists runtime and verifier requirements for developers choosing
a Node deployment or updating a signer dependency lock.

The 1.x signer line is supported. This table covers the current release.

| Dependency | Package requirement | Floor | Qualification and advisories |
|---|---|---|---|
| Node.js | `>=24.8.0` | 24.8.0 | CI exercises the floor and the primary Node 24 lane. See the [Node.js security releases](https://nodejs.org/en/blog/vulnerability) for runtime updates. |
| [CAP verifier](https://www.npmjs.com/package/@charter-agreement-protocol/verifier) | `^2.0.0` | 2.0.0 | The verifier provides revision-8 signing scope checks. The registry lock and `reference.json` pin the qualified archive. See the [verifier advisories](https://github.com/baselabs/charter_agreement_protocol_typescript/security/advisories). |

Node crypto supports Ed25519 and ML-DSA-65 in the qualified Node lanes. The
browser workshop bundle supports Ed25519. A request or context that needs
ML-DSA-65 in that bundle returns `algorithm_unsupported_on_substrate` before
the signing callback runs.

## Semantic Versioning

The signer's 1.x exports, TypeScript contracts, options, and documented
error shapes follow Semantic Versioning. Removal, renaming, or incompatible
valid-input behavior requires a major release. This includes incompatible
changes to closed TypeScript unions.

New exports and optional options or fields are minor additions. Compatible
bug and security fixes can tighten malformed-input handling. The CAP
`protocol_revision` field identifies the wire format independently of the
package version. See the [upgrade guide](../how-to/upgrading.md) when changing
a dependency.
