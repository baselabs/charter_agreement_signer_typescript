# Contributing

This guide covers qualification, documentation, and publication for
contributors and release operators. Read the [signing model](docs/topics/signing-model.md)
before changing how the signer handles keys, errors, or protocol checks.

## Toolchain

Use npm with a Node version from the [compatibility page](docs/reference/compatibility.md).
`package-lock.json` pins the build tools and verifier version. CI gets the
exact versions for its Linux lanes from `.tool-versions` and refuses a
different installed version.

`npm run gate` and `npm run ci` require `python3` (Python 3.11 or newer)
with PyYAML installed.

## Before a pull request

Qualification starts with the edit checks in the [CI workflow](.github/workflows/ci.yml).
`npm run gate` runs those checks. `npm run ci` runs them first and then runs the main
signer tests with dependencies installed. The maintainers' landing tool runs
qualification on GitHub-hosted runners under `kci/**`. Builds and tests run there.

`build` emits JavaScript and declarations into `dist/`, and `prepack`
runs the library build. `build:site` writes the browser workshop to
`site-dist/`. The dedicated site job typechecks and builds the workshop.
The `qualified` check requires the edit gate, both source lanes, and the site job to pass.

## Windows

Developer platforms are macOS and Linux. Windows developers use WSL2
and clone inside its filesystem. CI runs on Linux.

## Commits

Stage explicit paths and keep local process state out of commits. Work on a
branch in small commits with plain messages. The maintainers' landing tool
qualifies each full commit before moving the default branch. Publish through
the release procedure below. Avoid `git stash`.

Contributions follow section 5 of the [Apache-2.0 license](LICENSE). Each
commit carries a Developer Certificate of Origin sign-off (`git commit -s`).
See [contribution terms](IPR.md).

## Tests and checks

- For a behavior change, write the test and observe it fail for the intended
  reason before changing the code. Record the observed failure in the commit.
- For a new check, observe it fail under a named temporary mutation. Restore
  the original code and run the suite before committing.
- Use real keys and real signing callbacks. Search for tests of the old
  contract before changing behavior.

The Node tests use real crypto for Ed25519 and ML-DSA-65 genesis and successor
descriptors and for ML-DSA-87 possession proofs. They count signing calls
to check pre-sign refusals and cover key mismatches, predecessor checks,
malformed contexts, profiles, final
compact limits, receipt claims, entry copies, and unknown algorithms.
The browser tests build the workshop bundle with its shims and run its
complete flow.

The [shared signer table](conformance/README.md) documents the recorded
Elixir outcomes and how the Node and browser suites compare with them.
`check:reference` compares the vendored table with the SHA-256 recorded in
`reference.json` and compares the verifier reference with the lockfile.
Elixir qualification compares its canonical table byte for byte with this
repository's table at the pinned `main` commit, so a table change lands here first.

`check:verifier` rebuilds the verifier archive from the commit pinned in
`reference.json` and requires the recorded integrity. It qualifies the
same signer archive with that candidate and the registry baseline.

To check a downloaded copy of the candidate, use
`npm run check:verifier -- --archive /absolute/path/package.tgz`.
The archive must match the recorded integrity. The script installs it in
a temporary checkout of the signer commit and leaves the repository lock
intact.

## Protocol dependency changes

Move the verifier requirement and lockfile together. Read its changelog,
test against the published package, and document changes to input rules
or error codes. Keep signing fixtures canonical.

Read the npm archive URL and integrity with
`npm view @charter-agreement-protocol/verifier@3.0.0 dist`. Compare the
downloaded archive's SHA-512 with `dist.integrity` and use npm provenance
to identify the verifier source commit in `reference.json`. The verifier
archive supplies the protocol conformance corpus. The signer ships the
separate Elixir signer table. See [shared signer cases](conformance/README.md).

## Docs

Keep error names, options, package metadata, and the workshop version
badge in sync with code. Put developer guides in `docs/` and
release history in [CHANGELOG.md](CHANGELOG.md). The existing package
check runs the [README example](README.md#sign-a-descriptor) against the
installed archive.

## Releases

1. Set matching versions in `package.json` and `package-lock.json`. Stamp
   the changelog and update the workshop version badge. For a paired release,
   publish and verify the verifier first.
2. Land the full commit through qualification. Send the release operator
   the repository, full commit, version, release contents, and green
   `qualified` run.
3. After owner approval, the release operator dispatches [publish.yml](https://github.com/baselabs/charter_agreement_signer_typescript/blob/main/.github/workflows/publish.yml)
   from the default branch with the full qualified SHA as `release_commit`.
   Before checkout, the first job checks the default-branch history, the
   successful `qualified` check, and the absence of the version tag.
4. Once npm serves the version, collect the verified `release-assets` artifact.
   Compare the tarball with npm's bytes and tag the commit named by
   `release.json` as `baselabs_charter_agreement_protocol_signer-v<version>`.
   Create the GitHub release from those files.

The workflow builds the supplied commit, loads the registry script from
the workflow revision, and inspects the package and workshop archives.
It refuses a package name the registry lacks, a deprecated or unpublished
version, or differing served bytes. First publication requires the owner's
decision.

The protected upload job checks the archive checksum and stages missing
bytes with `npm stage publish --provenance` through GitHub Actions OIDC.
The owner approves the stage on npmjs.com with 2FA.

A successful stage sets the upload job's `publication` output to `staged`
and reports its SHA-512 integrity. Read-back and asset export wait until
the version is served. A failed stage request fails the upload job.

After approval, dispatch the workflow again with the same `release_commit`.
OIDC cannot read pending stages. A dispatch before approval can attempt a
duplicate stage, which npm refuses without replacing the pending one.
When the served bytes match, the upload job sets `publication` to `served`
and read-back runs.

Read-back downloads the npm tarball, compares its bytes with the inspected
archive, and verifies the signed release commit. The `release-assets`
artifact contains the npm tarball, the site archive with root `index.html`
and `release.json`, and `SHA256SUMS`.

The release operator dispatches [pages.yml](https://github.com/baselabs/charter_agreement_signer_typescript/blob/main/.github/workflows/pages.yml)
separately from the default branch to build and deploy the workshop through
the `github-pages` environment. Both workflows require manual dispatch.

### Release source attestation

npm provenance identifies the default-branch workflow revision. The release
workflow also signs a predicate containing the qualified `release_commit`
over the inspected tarball's digest. Read-back verifies that predicate
against the tarball npm serves.

To verify a release, download the npm tarball, site archive, and `SHA256SUMS`
from the matching [GitHub release](https://github.com/baselabs/charter_agreement_signer_typescript/releases).
Run `sha256sum --check SHA256SUMS` in their directory. Compare the tarball's
SHA-512 with npm's `dist.integrity`. Replace `<version>` with the version
and `<release-tag>` with the tag on the GitHub release. Releases through
1.1.0 use `v<version>`.

```console
npm view '@charter-agreement-protocol/signer@<version>' repository.url dist.integrity dist.attestations
```

Download the attestation bundle before verifying the release source against
the tag. The GitHub attestation API cannot filter on custom predicate types.

```sh
published_commit=$(gh api "repos/baselabs/charter_agreement_signer_typescript/commits/<release-tag>" -q .sha)
archive="charter-agreement-protocol-signer-<version>.tgz"
digest=$(sha256sum < "$archive")
gh attestation download "$archive" --repo baselabs/charter_agreement_signer_typescript &&
gh attestation verify "$archive" \
  --repo baselabs/charter_agreement_signer_typescript \
  --bundle "sha256:${digest%% *}.jsonl" \
  --signer-workflow baselabs/charter_agreement_signer_typescript/.github/workflows/publish.yml \
  --source-ref refs/heads/main \
  --predicate-type 'https://github.com/baselabs/charter_agreement_signer_typescript/blob/main/README.md#release-source-attestation' \
  --format json |
  jq -e --arg commit "$published_commit" \
    'any(.[]; .verificationResult.statement.predicate.release_commit == $commit)'
```
