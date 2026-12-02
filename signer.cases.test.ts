import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, test } from "node:test";
import { inspectReceipt, prepareSigning } from "@charter-agreement-protocol/verifier";
import { signPartyReplacement, type ChainView, type KeyHandle, type SigningRequest } from "./index.ts";
import { SHARED_SOURCE, fixtureBytes, sharedTable, caseContext, expectedFailure, realKey, replayExpectation, runCase, resultKey, verifySuccess } from "./test/signer-cases.ts";

// Every JSON row in this source table can be expressed by the TS signer.
// Any future exclusions must name the row id and the Elixir-only shape here.
const unexpressibleRows: Readonly<Record<string, string>> = {};
const expectedRunRows = 137;
let runRows = 0;
let edSuccesses = 0;
let mlSuccesses = 0;

test("the shared table matches the Elixir source bytes and accounts for every row", () => {
  assert.equal(createHash("sha256").update(fixtureBytes).digest("hex"), SHARED_SOURCE.sha256);
  assert.equal(sharedTable.format_version, 1);
  const ids = sharedTable.cases.map((row) => row.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(ids.length, expectedRunRows + Object.keys(unexpressibleRows).length);
  for (const [id, reason] of Object.entries(unexpressibleRows)) {
    assert.ok(ids.includes(id), id);
    assert.ok(reason.length > 0, id);
  }
});

test("the signed chain receipt reproduces the shared compact in CAP inspection", async () => {
  const row = sharedTable.cases.find((one) => one.id === "ed-receipt-chain-ok");
  assert.ok(row);
  const { result, context } = await runCase(row);
  assert.ok(result.ok);
  const checked = inspectReceipt(result.result.receipt, context as ChainView);
  assert.ok(checked.ok, JSON.stringify(checked));
  const { signed, grant } = checked.inspection;
  assert.equal([signed.protected_segment, signed.payload_segment, signed.signature_segment].join("."), row.expected.compact);
  assert.equal(grant.status, "not_verified");
});

test("party replacement custody receives a marked acceptance request", async () => {
  const row = sharedTable.cases.find((one) => one.id === "signing-assignment-departing-party");
  assert.ok(row);
  const { handle } = realKey(row);
  const requests: SigningRequest[] = [];
  const tracked: KeyHandle = {
    ...handle,
    sign(request, original) {
      assert.equal(original, tracked);
      requests.push(request);
      return handle.sign(request, original);
    },
  };
  const signed = await signPartyReplacement(row.claims, tracked, caseContext(row) as ChainView);
  assert.ok(signed.ok, JSON.stringify(signed));
  assert.equal(requests.length, 1);
  assert.equal(requests[0].purpose, "party_replacement");
  assert.equal(requests[0].kind, "acceptance");
});

test("replacement list length faults agree with preparation before reading any index", async () => {
  const row = sharedTable.cases.find((one) => one.id === "signing-assignment-departing-party");
  assert.ok(row);
  const key = sharedTable.keys[row.key];
  const set = caseContext(row) as ChainView;
  const { handle, counts } = realKey(row);
  const options = { keyIdentity: { kid: key.kid, publicKey: key.public_key } };
  assert.ok(prepareSigning("party_replacement", key.kid, row.claims, key.public_key, set).ok);

  for (const [length, code] of [
    [2 ** 32 - 1, "limit_exceeded"],
    [2 ** 32, "invalid_type"],
  ] as const) {
    let indexedReads = 0;
    const revisions = new Proxy<string[]>([], { get(target, member) {
      if (member === "length") return length;
      if (member === "0") { indexedReads++; throw new Error("oversized item read"); }
      return Reflect.get(target, member);
    } });
    const context = { ...set, revisions };
    assert.deepEqual(prepareSigning("party_replacement", key.kid, row.claims, key.public_key, context),
      { ok: false, code });
    assert.equal(indexedReads, 0);
    assert.deepEqual(await signPartyReplacement(row.claims, handle, context, options),
      { ok: false, error: "invalid_input", code });
    assert.equal(indexedReads, 0);
  }
  assert.deepEqual(counts, { snapshots: 0, custody: 0 });
});

test("replacement intent and earlier lists precede later length faults", async () => {
  const row = sharedTable.cases.find((one) => one.id === "signing-assignment-departing-party");
  assert.ok(row);
  const key = sharedTable.keys[row.key];
  const set = caseContext(row) as ChainView;
  const { handle, counts } = realKey(row);
  let lengths = 0;
  let indexedReads = 0;
  const oversized = new Proxy<string[]>([], { get(target, member) {
    if (member === "length") { lengths++; return 2 ** 32 - 1; }
    if (member === "0") { indexedReads++; throw new Error("oversized item read"); }
    return Reflect.get(target, member);
  } });

  const missingMarker = { ...set, revisions: oversized };
  assert.deepEqual(prepareSigning("party_replacement", key.kid, {}, key.public_key, missingMarker),
    { ok: false, code: "signing_refused" });
  assert.equal(lengths, 0);
  assert.deepEqual(await signPartyReplacement({}, handle, missingMarker),
    { ok: false, error: "refused", code: "signing_refused" });
  assert.equal(lengths, 1);

  const badFirstItem = { ...set, revisions: [42] as never, terminations: oversized };
  assert.deepEqual(prepareSigning("party_replacement", key.kid, row.claims, key.public_key, badFirstItem),
    { ok: false, code: "invalid_type" });
  assert.deepEqual(await signPartyReplacement(row.claims, handle, badFirstItem),
    { ok: false, error: "invalid_input", code: "invalid_type" });
  assert.equal(lengths, 1);
  assert.equal(indexedReads, 0);
  assert.deepEqual(counts, { snapshots: 2, custody: 0 });
});

for (const row of sharedTable.cases) {
  if (Object.hasOwn(unexpressibleRows, row.id)) continue;
  test(`shared case ${row.id}`, async () => {
    runRows += 1;
    const { result, counts, context, algorithm } = await runCase(row);
    const expected = replayExpectation(row);
    const evidence = `${row.id}: Elixir=${JSON.stringify(expected)} TS=${JSON.stringify({ result, counts })}`;
    assert.deepEqual(counts, {
      snapshots: Number(expected.snapshot_called), custody: Number(expected.custody_called),
    }, evidence);
    if (expected.shape === "refused") assert.equal(counts.custody, 0, evidence);
    if (expected.shape !== "ok") {
      assert.deepEqual(result, expectedFailure(expected), evidence);
      return;
    }
    assert.ok(result.ok, evidence);
    const compact = result.result[resultKey(row.kind)];
    assert.equal(typeof compact, "string", evidence);
    assert.deepEqual(result, { ok: true, result: { [resultKey(row.kind)]: compact } }, evidence);
    if (algorithm === "Ed25519") {
      assert.equal(typeof expected.compact, "string", row.id);
      assert.equal(compact, expected.compact, evidence);
      edSuccesses += 1;
    } else {
      mlSuccesses += 1;
    }
    const verified = verifySuccess(row, compact, context);
    assert.ok(verified.ok, `${evidence} verification=${JSON.stringify(verified)}`);
  });
}

after(() => {
  assert.equal(runRows, expectedRunRows);
  assert.equal(edSuccesses, 16);
  assert.equal(mlSuccesses, 7);
  process.stdout.write(`Shared table: ${runRows} run, ${Object.keys(unexpressibleRows).length} unexpressible, ${edSuccesses} exact Ed25519 successes, ${mlSuccesses} verified ML-DSA-65 successes.\n`);
});
