import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const reference = JSON.parse(readFileSync(new URL("../reference.json", import.meta.url), "utf8"));
const source = reference.corpus_source;
assert.equal(reference.package, "charter_agreement_signer");
assert.equal(reference.corpus_path, "priv/conformance");
assert.equal(process.argv.length, 2, "unknown reference-check argument");
assert.match(source.commit, /^[a-f0-9]{40}$/);

const table = readFileSync(new URL("../conformance/signer_cases.json", import.meta.url));
assert.equal(createHash("sha256").update(table).digest("hex"), source.sha256);
const { cases } = JSON.parse(table);
assert.equal(cases.length, 137);

const scratch = mkdtempSync(join(tmpdir(), "charter-reference-"));
try {
  const git = (...args) => execFileSync("git", args, { cwd: scratch, maxBuffer: 32 * 1024 * 1024 });
  git("init", "--quiet");
  const remote = `https://github.com/baselabs/${reference.package}.git`;
  git("fetch", "--quiet", "--no-tags", "--depth=1", remote, source.commit);
  assert.equal(git("rev-parse", "FETCH_HEAD").toString().trim(), source.commit);

  const blob = git("cat-file", "blob", `FETCH_HEAD:${reference.corpus_path}/signer_cases.json`);
  assert.deepEqual(table, blob, "TypeScript and Elixir signer tables differ");
  console.log(`Canonical Elixir source ${source.commit}: ${cases.length} exact signer rows`);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
