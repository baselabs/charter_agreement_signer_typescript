import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Elixir qualification compares its canonical table with this repository's
// table at the pinned main commit. This check binds the vendored bytes to the
// recorded digest so that comparison covers what the package ships.
const reference = JSON.parse(readFileSync(new URL("../reference.json", import.meta.url), "utf8"));
assert.equal(reference.package, "charter_agreement_signer");
assert.equal(process.argv.length, 2, "unknown reference-check argument");
assert.match(reference.corpus_source.sha256, /^[a-f0-9]{64}$/);

const table = readFileSync(new URL("../conformance/signer_cases.json", import.meta.url));
assert.equal(createHash("sha256").update(table).digest("hex"), reference.corpus_source.sha256);
const { cases } = JSON.parse(table);
assert.equal(cases.length, 137);
console.log(`Shared signer table: ${cases.length} rows match the recorded digest`);
