# Shared signer cases

This page explains the source and coverage of the shared signer corpus for
contributors comparing the TypeScript and Elixir results.

`signer_cases.json` matches the Elixir companion signer's canonical table.
[`reference.json`](../reference.json) pins the source commit and SHA-256.
TypeScript qualification compares the vendored bytes with the table at
that commit. Elixir qualification compares its table with the pinned
TypeScript signer source. The digest covers whitespace and JSON values.
These seeds are public test material.

Run `npm run test:cases` for all 137 Node rows. The runner executes
every row in the table. The run count is asserted,
so new omissions cannot pass silently.

The outcome mapping preserves nested error codes and maps top-level error
atoms to the TypeScript error member without a code. Every row checks the
full result shape, snapshot count, and custody count. The operations are
descriptor, acceptance, party replacement, termination, and receipt signing.
A replacement returns a marked acceptance.

The 15 Ed25519 successes compare the exact compact. The suite checks each
success through public verification, including eight ML-DSA-65 successes.
The runner also inspects the chain receipt with CAP and reconstructs the
exact compact from the three retained segments.

Node crypto imports the Ed25519 and ML-DSA-65 seeds into private keys and signs
the prepared bytes. The mixed-order Ed25519 row uses the seed's scalar and
real nonce keys with an even challenge, matching the Elixir custody handle.
Node crypto independently checks its signature. Key entries that advertise a
different public key keep that advertised snapshot and sign with the listed
seed, including the wrong-key guard row.

Profiles translate inclusive `revisions: [min, max]` into the TS
`{ min, max }` shape. A predecessor context is publicly verified into the
last descriptor's facts. TS chain contexts use the same four artifact
arrays after public verification. Elixir retains a verified struct.
Raw set contexts pass the four arrays directly.

Receipt rows use held chain contexts or literal malformed inputs. The
two same-kid candidate rows expect `signing_refused` before custody because
the revision named in their claims is absent from the held view.

The browser bundle test uses `expected_limited` where present and the normal
expectation otherwise. It runs all 137 rows, compares 15 exact Ed25519
successes, and checks 11 substrate errors with zero custody calls.
Both `ml-successor-ok` and `ml-successor-wrong` use their `expected_limited`
substrate errors with one snapshot and zero custody calls. It checks result
shapes and callback counts and verifies each success in the bundle.
The full table runs in each [qualified Node lane](../docs/reference/compatibility.md).
A mismatch prints both the Elixir expectation and the TypeScript result and
counts.

The [CAP companion-signer rule](https://github.com/baselabs/charter_agreement_protocol/blob/9cc6dfa4104b17d4017ae3b1a307e3ddf8460545/spec/core.md#441-pre-sign-check)
defines the order of callbacks. The declared-key successor rows check
refusal before either callback, refusal after a different snapshot, and
successful signing with the authorized identity. Both refusals use `signing_key_mismatch`.

An explicit null identity returns `invalid_input` / `invalid_type` with zero
identity and signing calls.
