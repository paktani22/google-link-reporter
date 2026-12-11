import assert from "node:assert/strict";
import { crdfApprovalDigest, crdfCallback, crdfCommand, processCrdf } from "../src/crdf.js";

const url = "https://fixture.crdf-mock-domain.com/";
const ref = "20261210MockReference";
const known = { ref, url };
const values = new Map();
let queue = Promise.resolve();
const store = {
  get: async key => values.get(key),
  put: async (key, value) => values.set(key, value),
  delete: async key => values.delete(key),
  transaction: callback => queue = queue.then(() => callback(store))
};
const env = { CRDF_API_KEY: "mock-key", CRDF_PRODUCTION_ENABLED: "false",
  CRDF_APPROVED_SHA256: await crdfApprovalDigest(url) };
const run = (command, argument = "", bindings = env, adminId = 11) =>
  processCrdf(store, { command, argument, adminId }, bindings);
let posts = 0;
let reads = 0;
let expectedUrls = [url];
let expectedDigest = env.CRDF_APPROVED_SHA256;
globalThis.fetch = async (target, init) => {
  assert.equal(init.headers.Authorization, "Bearer mock-key");
  assert.equal(init.redirect, "manual");
  if (init.method === "POST") {
    posts++;
    assert.equal(target, "https://threatcenter.crdf.fr/api/v2/submissions");
    assert.equal(init.headers["Idempotency-Key"], "crdf:" + expectedDigest);
    assert.deepEqual(JSON.parse(init.body), { urls: expectedUrls });
    return Response.json({ error: false, data: { ref } }, { status: 202 });
  }
  reads++;
  assert.equal(target, "https://threatcenter.crdf.fr/api/v2/submissions/" + ref);
  return Response.json({ error: false, data: { ref, state: false,
    urls_arr: [{ url, state: "wait", verdict: "nothing" }] } });
};
assert.deepEqual(crdfCommand("/crdf_report " + url), { command: "report", argument: url });
assert.match((await run("report", url + "\nhttps://example.com")).text, /baris 2/);
const draft = await run("report", url);
const callback = draft.markup.inline_keyboard[0][0].callback_data;
const code = crdfCallback(callback).split(" ")[1];
assert.match((await run("confirm", code)).text, /terkunci/);
assert.match((await run("confirm", code, { ...env, CRDF_VERIFIED_TEST_RECEIPT: JSON.stringify(known) })).text, /sudah tercatat/);
assert.match((await run("status", "", { ...env, CRDF_VERIFIED_TEST_RECEIPT: JSON.stringify(known) })).text, /Dalam antrean/);
assert.equal(posts, 0);
const enabled = { ...env, CRDF_PRODUCTION_ENABLED: "true" };
const results = await Promise.all([run("confirm", code, enabled), run("confirm", code, enabled)]);
assert.equal(posts, 1);
assert.ok(results.some(result => result.text.includes(ref)));
assert.match((await run("status")).text, /Batas lokal/);
values.set("request-times", []);
assert.match((await run("status")).text, /Belum ada putusan/);
assert.match((await run("history")).text, new RegExp(ref));
assert.equal(reads, 2);
const second = url + "two";
const bulk = await run("report", second + "\r\n" + second + "#fragment");
assert.match(bulk.messages[0], /1 URL unik/);
const added = await run("add", url);
assert.match(added.messages[0], /2 URL unik/);
const bulkCode = crdfCallback(added.markup.inline_keyboard[0][0].callback_data).split(" ")[1];
assert.match((await run("confirm", bulkCode, enabled)).text, /sudah tercatat/);
assert.match((await run("add", Array.from({ length: 250 }, (_, i) => url + i).join("\n"))).text, /250 URL unik/);
assert.match((await run("cancel")).text, /dibatalkan/);
const many = [url, ...Array.from({ length: 8 }, (_, i) => url + i + "/" + "a".repeat(950))];
values.set("history:11", [{ ref, urls: many }]);
values.set("latest:11", { ref: "DifferentReference", urls: [second] });
values.set("request-times", []);
const pageOne = await run("status", ref);
assert.match(pageOne.text, /1\/9/);
assert.match(pageOne.text, /Dalam antrean/);
assert.match(pageOne.text, /URL belum terverifikasi/);
const next = pageOne.markup.inline_keyboard.flat().find(button => button.text === "Berikutnya");
assert.equal(crdfCallback(next.callback_data), "/crdf_status " + ref + " 2");
const pageTwo = await run("status", ref + " 2");
assert.match(pageTwo.text, /Halaman 2\//);
assert.doesNotMatch(pageTwo.text, /Dalam antrean/);
assert.ok(pageTwo.text.length < 4096);
expectedUrls = [url + "bulk-a", url + "bulk-b"];
expectedDigest = await crdfApprovalDigest(expectedUrls);
values.set("request-times", []);
const batch = await run("report", expectedUrls.join("\n") + "\n" + expectedUrls[0]);
const batchCode = crdfCallback(batch.markup.inline_keyboard[0][0].callback_data).split(" ")[1];
assert.match((await run("confirm", batchCode, { ...enabled, CRDF_APPROVED_SHA256: expectedDigest })).text, /HTTP 202/);
assert.equal(posts, 2);
console.log("PASS: locked CRDF, pre-existing receipt, exact approval, duplicate confirmation, authenticated status");
