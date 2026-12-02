import assert from "node:assert/strict";
import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";
import { signDescriptor, type KeyHandle } from "./signer.ts";
import { sharedTable, runCase, expectedFailure, replayExpectation, resultKey, verifySuccess } from "./test/signer-cases.ts";

let bundleDirectory: string;
// The workshop flow (web/flow.ts) is typechecked under the browser target
// (npm run typecheck:web); this structural type keeps DOM types out of the
// Node typecheck.
type BundledWorkshop = new () => {
  reset(): Promise<void>;
  form(): Promise<unknown>;
  accept(): Promise<unknown>;
  signActionReceipt(): Promise<unknown>;
  receipt: string;
  view(): { revisions: string[]; acceptances: string[]; descriptors: string[]; terminations: string[] };
  tampered(kind: string): Promise<object>;
};
let browser: typeof import("./index.ts") &
  Pick<typeof import("@charter-agreement-protocol/verifier"), "inspectReceipt" | "verifyDescriptor" | "verifyReceipt" | "verifyChain"> & {
    Workshop: BundledWorkshop;
  };

before(async () => {
  const root = fileURLToPath(new URL(".", import.meta.url));
  bundleDirectory = await mkdtemp(join(tmpdir(), "cas-signer-browser-"));
  const outfile = join(bundleDirectory, "signer.mjs");
  await build({
    stdin: {
      contents: 'export * from "./index.ts"; export { inspectReceipt, verifyDescriptor, verifyReceipt, verifyChain } from "@charter-agreement-protocol/verifier"; export { Workshop } from "./web/flow.ts";',
      resolveDir: root,
    },
    absWorkingDir: root,
    bundle: true,
    platform: "browser",
    format: "esm",
    target: "es2022",
    outfile,
    alias: {
      "node:crypto": "./web/shim/node-crypto.ts",
      "node:fs": "./web/shim/node-fs.ts",
      "node:path": "./web/shim/node-path.ts",
    },
    inject: [join(root, "web/shim/buffer-global.ts")],
  });
  browser = await import(pathToFileURL(outfile).href);
});

after(async () => {
  if (bundleDirectory) await rm(bundleDirectory, { recursive: true, force: true });
});

function genesis(algorithm: "Ed25519" | "ML-DSA-65", kid = "browser-key") {
  const keys = algorithm === "Ed25519" ? generateKeyPairSync("ed25519") : generateKeyPairSync("ml-dsa-65");
  const keyBytes = algorithm === "Ed25519" ? 32 : 1952;
  const publicKey = keys.publicKey.export({ type: "spki", format: "der" }).subarray(-keyBytes).toString("base64url");
  let signs = 0;
  const handle: KeyHandle = {
    keyIdentity: () => ({ kid, publicKey }),
    sign({ transcript: message }) {
      signs += 1;
      return nodeSign(null, message, keys.privateKey);
    },
  };
  const claims = {
    protocol_revision: algorithm === "Ed25519" ? 2 : 3,
    descriptor_number: 1,
    verification_keys: [{ key_id: kid, algorithm, public_key: publicKey, status: "active" }],
    attestation_hints: [],
    extensions: { critical: {}, optional: {} },
    effective_from: "2026-08-25T10:00:00Z",
  };
  return { handle, claims, signs: () => signs };
}

test("browser shim mints and verifies an Ed25519 genesis descriptor with possession", async () => {
  const fixture = genesis("Ed25519");
  const result = await browser.signDescriptor({ ...fixture.claims, protocol_revision: 9 }, fixture.handle, {
    possessionHandles: { "browser-key": fixture.handle },
  });
  assert.ok(result.ok, JSON.stringify(result));
  assert.equal(fixture.signs(), 2);
  assert.ok(browser.verifyDescriptor(result.result.descriptor).ok);
});

test("the browser shim refuses ML-DSA-65 before signing and reports the substrate", async () => {
  const fixture = genesis("ML-DSA-65");
  const native = await signDescriptor(fixture.claims, fixture.handle, { algorithm: "ML-DSA-65" });
  assert.ok(native.ok, JSON.stringify(native));
  assert.deepEqual(browser.verifyDescriptor(native.result.descriptor),
    { ok: false, code: "algorithm_unsupported_on_substrate" });
  const result = await browser.signDescriptor(fixture.claims, fixture.handle, { algorithm: "ML-DSA-65" });
  assert.deepEqual(result, { ok: false, error: "algorithm_unsupported_on_substrate" });
  assert.equal(fixture.signs(), 1);
});

test("the browser refuses a descriptor whose possession proof needs unavailable crypto", async () => {
  const ed = genesis("Ed25519");
  const ml = genesis("ML-DSA-65", "ml-key");
  const claims = {
    ...ed.claims, protocol_revision: 9,
    verification_keys: [...ed.claims.verification_keys, ...ml.claims.verification_keys],
  };
  assert.deepEqual(await browser.signDescriptor(claims, ed.handle, {
    possessionHandles: { "browser-key": ed.handle, "ml-key": ml.handle },
  }), { ok: false, error: "algorithm_unsupported_on_substrate" });
  assert.equal(ml.signs(), 0);
  assert.ok(ed.signs() <= 1);
});

const missingLimitedRows = sharedTable.cases.filter((row) =>
  sharedTable.keys[row.key].algorithm === "ML-DSA-65" && !row.expected_limited &&
  (row.expected.shape === "ok" || row.kind === "descriptor" && typeof row.context === "string" &&
    sharedTable.contexts[row.context]?.type === "predecessor")
).map((row) => row.id);

let runRows = 0;
let edSuccesses = 0;
let substrateErrors = 0;
for (const row of sharedTable.cases) {
  test(`shared browser case ${row.id}`, async () => {
    const { result, counts, context, algorithm } = await runCase(row, browser);
    const expected = replayExpectation(row, true);
    const evidence = `${row.id}: Elixir=${JSON.stringify(expected)} TS=${JSON.stringify({ result, counts })}`;
    runRows += 1;
    assert.deepEqual(counts, {
      snapshots: Number(expected.snapshot_called), custody: Number(expected.custody_called),
    }, evidence);
    if (expected.shape !== "ok") {
      assert.deepEqual(result, expectedFailure(expected), evidence);
      if (expected.shape === "algorithm_unsupported_on_substrate") {
        assert.equal(counts.custody, 0, evidence);
        substrateErrors += 1;
      }
      return;
    }
    assert.ok(result.ok, evidence);
    const compact = result.result[resultKey(row.kind)];
    assert.deepEqual(result, { ok: true, result: { [resultKey(row.kind)]: compact } }, evidence);
    assert.equal(algorithm, "Ed25519", evidence);
    assert.equal(typeof expected.compact, "string", row.id);
    assert.equal(compact, expected.compact, evidence);
    edSuccesses += 1;
    const verified = verifySuccess(row, compact, context, browser);
    assert.ok(verified.ok, `${evidence} verification=${JSON.stringify(verified)}`);
  });
}

test("the browser bundle accounts for every shared row", () => {
  assert.deepEqual(missingLimitedRows, [], "ML-DSA browser rows need expected_limited");
  assert.equal(sharedTable.cases.length, 137);
  assert.equal(runRows, sharedTable.cases.length);
  assert.equal(edSuccesses, 16);
  assert.equal(substrateErrors, 10);
  process.stdout.write(`Shared browser table: ${runRows} run, ${missingLimitedRows.length} missing limited expectations, ${edSuccesses} exact Ed25519 successes, ${substrateErrors} substrate errors with 0 custody calls.\n`);
});

test("the workshop flow, bundled with the site's browser shims, forms, accepts, signs a receipt and verifies", async () => {
  const ws = new browser.Workshop();
  await ws.reset();
  assert.deepEqual(await ws.form(), { ok: true });
  assert.deepEqual(await ws.accept(), { ok: true });
  assert.deepEqual(await ws.signActionReceipt(), { ok: true });
  const verified = browser.verifyChain(ws.view());
  assert.ok(verified.ok, JSON.stringify(verified));
  const result = browser.inspectReceipt(ws.receipt, ws.view());
  assert.ok(result.ok, JSON.stringify(result));
  const { signed, grant, agreement } = result.inspection;
  assert.equal([signed.protected_segment, signed.payload_segment, signed.signature_segment].join("."), ws.receipt);
  assert.equal(grant.reason, "grant_reference_missing");
  assert.equal(agreement.status, "matches");
  // The evidence checks: rewritten terms and an impostor key fail; the
  // charter without the receipt still verifies.
  for (const [kind, expectOk] of [["revision", false], ["descriptor", false], ["receipt", true]] as const) {
    const world = await ws.tampered(kind);
    assert.ok(!("error" in world), kind);
    assert.equal(browser.verifyChain(world as never).ok, expectOk, kind);
  }
});
