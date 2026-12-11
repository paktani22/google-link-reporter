import assert from "node:assert/strict";
import { processSpamhaus, spamhausApprovalDigest, spamhausCallback } from "../src/spamhaus.js";

const url = "https://fixture.spamhaus-mock.com/";
const evidenceUrl = "https://github.com/openphish/public_feed/blob/main/feed.txt";
const reason = "Alasan fixture untuk pengujian lokal.";
const id = "12ad89be-ab12-40a2-bf8b-703a9d567980";
const oldId = "12ad89be-ab12-40a2-bf8b-703a9d567981";
const values = new Map();
let queue = Promise.resolve();
const storage = {
  get: async key => values.get(key), put: async (key, value) => values.set(key, value),
  delete: async key => values.delete(key),
  transaction: callback => queue = queue.then(() => callback(storage))
};
let posts = 0;
let throttle = false;
globalThis.fetch = async (target, init) => {
  assert.equal(init.headers.Authorization, "Bearer mock-key");
  assert.equal(init.redirect, "manual");
  if (init.method === "POST") {
    posts++;
    assert.equal(target, "https://submit.spamhaus.org/portal/api/v1/submissions/add/url");
    assert.deepEqual(JSON.parse(init.body), { threat_type: "phish", reason, source: { object: throttle ? url + "two" : url } });
    if (throttle) return Response.json({}, { status: 429, headers: { "Retry-After": "120" } });
    return Response.json({ id, source: { object: url } });
  }
  assert.match(target, /\/submissions\/list\?items=100&page=1$/);
  return Response.json([{ id, threat_type: "phish", source: { object: url }, listed: null, last_check: null },
    { id: oldId, submission_type: "url", threat_type: "phish", source: { object: url + "older" }, listed: ["DBL"] }]);
};
const enabled = { SPAMHAUS_API_KEY: "mock-key", SPAMHAUS_PRODUCTION_ENABLED: "true" };
async function approve(candidate, source = evidenceUrl) {
  return { ...enabled, SPAMHAUS_APPROVAL: JSON.stringify({
    digest: await spamhausApprovalDigest(candidate, reason), evidenceUrl: source,
    expiresAt: new Date(Date.now() + 3600000).toISOString()
  }) };
}
const run = (command, argument = "", env = enabled) => processSpamhaus(storage, { adminId: 11, command, argument }, env);
assert.match((await run("report", url + "\n" + url)).text, /satu URL/);
await run("report", url);
const draft = await run("reason", reason);
const code = spamhausCallback(draft.markup.inline_keyboard[0][0].callback_data).split(" ")[1];
assert.match((await run("confirm", code)).text, /terkunci/);
assert.match((await run("confirm", code, await approve(url, url))).text, /terkunci/);
const approved = await approve(url);
const results = await Promise.all([run("confirm", code, approved), run("confirm", code, approved)]);
assert.equal(posts, 1);
assert.ok(results.some(result => result.text.includes(id)));
assert.match((await run("status")).text, /Belum ada listing/);
const older = await run("status", oldId);
assert.match(older.text, /Listing: DBL/);
assert.equal(spamhausCallback(older.markup.inline_keyboard[0][0].callback_data), "/spamhaus_status " + oldId);
await run("report", url + "two");
const second = await run("reason", reason);
const nextCode = spamhausCallback(second.markup.inline_keyboard[0][0].callback_data).split(" ")[1];
throttle = true;
assert.match((await run("confirm", nextCode, await approve(url + "two"))).text, /HTTP 429/);
assert.ok(values.get("backoff") > Date.now());
assert.equal(posts, 2);
console.log("PASS: Spamhaus validation, evidence, exact approval, deduplication, real-response mapping, and Retry-After");
