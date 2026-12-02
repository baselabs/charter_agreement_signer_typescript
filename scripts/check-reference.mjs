import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Elixir qualification compares its canonical table with this repository's
// table at the pinned main commit. This check binds the vendored bytes to the
// recorded digest so that comparison covers what the package ships.
const reference = JSON.parse(readFileSync(new URL("../reference.json", import.meta.url), "utf8"));
assert.equal(reference.package, "charter_agreement_signer");
assert.equal(process.argv.length, 2, "unknown reference-check argument");

const candidate = reference.verifier;
const lock = JSON.parse(readFileSync(new URL("../package-lock.json", import.meta.url), "utf8"));
const baseline = lock.packages["node_modules/@charter-agreement-protocol/verifier"];
assert.equal(candidate.version, baseline.version);
assert.equal(candidate.integrity, baseline.integrity);
assert.match(candidate.commit, /^[0-9a-f]{40}$/);
assert.match(candidate.integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/);

assert.match(reference.corpus_source.sha256, /^[a-f0-9]{64}$/);

const table = readFileSync(new URL("../conformance/signer_cases.json", import.meta.url));
assert.equal(createHash("sha256").update(table).digest("hex"), reference.corpus_source.sha256);
const { format_version, cases } = JSON.parse(table);
assert.equal(format_version, 1);
assert.equal(cases.length, 137);
assert.equal(new Set(cases.map(({ id }) => id)).size, cases.length, "duplicate signer case ID");
console.log(`Shared signer table: ${cases.length} rows match the recorded digest`);
