import assert from "node:assert/strict";
import { processCrdf } from "../src/crdf.js";
import { processProduction } from "../src/netcraft-production.js";
import { processSpamhaus } from "../src/spamhaus.js";

const url = "https://fixture.reporter-mock.com/";
const evidence = "https://github.com/openphish/public_feed/blob/main/feed.txt";
const email = "reporter@gmail.com";
const bindings = {
  TELEGRAM_DRAFT_APPROVAL_ENABLED: "true",
  NETCRAFT_OPERATIONAL_ENABLED: "true", NETCRAFT_PRODUCTION_ENABLED: "true",
  NETCRAFT_PRODUCTION_REPORTER_EMAIL: email,
  CRDF_OPERATIONAL_ENABLED: "true", CRDF_PRODUCTION_ENABLED: "true", CRDF_API_KEY: "mock-crdf",
  SPAMHAUS_PRODUCTION_ENABLED: "true", SPAMHAUS_API_KEY: "mock-spamhaus"
};
const attempts = [];
let brandBlock = false;
bindings.BRAND_PROTECTION_ENABLED = "true";
bindings.TELEGRAM_UPDATES = {
  idFromName: value => value,
  get: () => ({
    fetch: async (_, { body }) => {
      const request = JSON.parse(body);
      assert.equal(request.argument[0], url);
      return Response.json(brandBlock ? { text: "Target kini masuk allowlist." } : {});
    }
  })
};
globalThis.fetch = async (target, init) => {
  assert.equal(init.method, "POST");
  attempts.push({ host: new URL(target).hostname, payload: JSON.parse(init.body) });
  if (target.includes("netcraft")) return Response.json({ uuid: "TelegramApprovalFixture_0123456789" });
  if (target.includes("crdf")) return Response.json({ error: false, data: { ref: "FixtureReference" } }, { status: 202 });
  return Response.json({ id: "12ad89be-ab12-40a2-bf8b-703a9d567980", source: { object: url } });
};

function setup(process) {
  const data = new Map();
  const storage = {
    get: async key => data.get(key), put: async (key, value) => data.set(key, value),
    delete: async key => data.delete(key), transaction: async fn => fn(storage)
  };
  return { data, run: (command, argument = "", adminId = 1) => process(storage, { adminId, command, argument }, bindings) };
}

for (const [process, revise, prepare, receipt] of [
  [processProduction, async run => run("gmail", "pick 0"), async run => {
    await run("reason", "Fixture reason");
    await run("gmail", "pick 0");
  }, /UUID:/],
  [processCrdf, async run => run("add", url + "extra"), async () => {}, /Referensi:/],
  [processSpamhaus, async run => run("reason", "Edited fixture reason"), async run => run("reason", "Fixture reason"), /ID:/]
]) {
  const { data, run } = setup(process);
  const before = attempts.length;
  await run("report", url);
  await prepare(run);
  await run("confirm", data.get("draft:1").code);
  assert.match((await run("evidence", "https://sub.fixture.reporter-mock.com/proof")).text, /terpisah/);
  await run("evidence", evidence);
  const replacedCode = data.get("draft:1").code;
  await revise(run);
  await run("confirm", replacedCode);
  await run("cancel");
  await run("report", url);
  await prepare(run);
  const reviewed = await run("evidence", evidence);
  assert.match(reviewed.text, /memeriksa bukti/);
  let draft = data.get("draft:1");
  draft.evidence.at -= 3600000;
  await run("confirm", draft.code);
  await run("evidence", evidence);
  draft = data.get("draft:1");
  await run("confirm", draft.code, 2);
  brandBlock = true;
  assert.match((await run("confirm", draft.code)).text, /masuk allowlist/);
  brandBlock = false;
  assert.equal(attempts.length, before);
  assert.match((await run("confirm", draft.code)).text, receipt);
  await run("confirm", draft.code);
  assert.equal(attempts.length, before + 1);
}

assert.equal(attempts[0].payload.email, email);
assert.deepEqual(attempts[1].payload, { urls: [url] });
assert.equal(attempts[2].payload.threat_type, "phish");
console.log("PASS: Telegram evidence, draft revisions, expiry, admin isolation and one POST per approved draft (mocked)");
