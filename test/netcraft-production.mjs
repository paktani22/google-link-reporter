import assert from "node:assert/strict";
import { approvalDigest, processProduction, productionCommand, productionUrl } from "../src/netcraft-production.js";

const url = "https://fixture.example.netcraft-test.example-path.com/";
const email = "reporter@example.com";
const category = "phishing";
const reason = "Synthetic description used exclusively in mocked requests";
const evidence = "Synthetic evidence used exclusively in mocked requests";
const uuid = "NetcraftProductionFixture_0123456789";
const requests = [];
let mode = "success";

function makeStore() {
  const data = new Map();
  let queue = Promise.resolve();
  const store = {
    get: async key => data.get(key),
    put: async (key, value) => data.set(key, value),
    delete: async key => data.delete(key),
    transaction: async run => {
      const task = queue.then(() => run(store));
      queue = task.catch(() => {});
      return task;
    }
  };
  return store;
}

globalThis.fetch = async (target, init) => {
  const endpoint = new URL(target);
  assert.equal(endpoint.origin, "https://report.netcraft.com");
  assert.equal(init.redirect, "manual");
  requests.push({ endpoint, method: init.method });
  if (init.method === "POST") {
    assert.equal(endpoint.pathname, "/api/v3/report/urls");
    const body = JSON.parse(init.body);
    assert.equal(body.email, email);
    assert.deepEqual(body.urls, [{ url, reason: "Category: " + category + "\n" + reason + "\nEvidence: " + evidence }]);
    if (mode === "timeout") throw new DOMException("mock timeout", "TimeoutError");
    if (mode === "redirect") return new Response(null, { status: 307, headers: { Location: "https://other.example.net/" } });
    if (mode === "sample") return Response.json({ uuid: "a".repeat(32) });
    if (typeof mode === "number") return Response.json({}, { status: mode });
    return Response.json({ uuid });
  }
  if (endpoint.pathname.endsWith("/urls")) {
    assert.equal(endpoint.searchParams.get("url"), url);
    return Response.json({ urls: [{ url: mode === "missing" ? "https://example.org/" : url, url_state: "malicious", url_takedown_state: "not started" }] });
  }
  assert.equal(endpoint.pathname, "/api/v3/submission/" + uuid);
  return Response.json({ pending: 0, state: "processing" });
};

const approved = {
  NETCRAFT_PRODUCTION_ENABLED: "true",
  NETCRAFT_PRODUCTION_REPORTER_EMAIL: email,
  NETCRAFT_PRODUCTION_APPROVED_SHA256: await approvalDigest({ url, category, reason, evidence })
};
const make = (env = approved) => {
  const store = makeStore();
  return (command, argument = "", adminId = 11) => processProduction(store, { command, argument, adminId }, env);
};
async function draft(run) {
  assert.match((await run("report", url)).text, /Draf Production dibuat/);
  return (await run("evidence", [category, reason, evidence].join(" | "))).text.match(/\/prod_confirm ([a-f0-9-]+)/)[1];
}

assert.equal(productionCommand("/status"), null);
assert.deepEqual(productionCommand("/prod_status"), { command: "status", argument: "" });
assert.throws(() => productionUrl(new URL("https://example.com")));
{
  const run = make({ ...approved, NETCRAFT_PRODUCTION_ENABLED: "false" });
  const code = await draft(run);
  assert.match((await run("confirm", code)).text, /terkunci/);
  assert.equal(requests.length, 0);
  assert.match((await run("cancel")).text, /dibatalkan/);
}
{
  const run = make();
  const old = await draft(run);
  const changed = await run("evidence", [category, "Changed evidence narrative", evidence].join(" | "));
  const code = changed.text.match(/\/prod_confirm ([a-f0-9-]+)/)[1];
  assert.match((await run("confirm", old)).text, /kode konfirmasi/);
  assert.match((await run("confirm", code)).text, /terkunci/);
  assert.equal(requests.length, 0);
}
{
  const run = make();
  const code = await draft(run);
  const results = await Promise.all([run("confirm", code), run("confirm", code)]);
  assert.equal(requests.filter(r => r.method === "POST").length, 1);
  const accepted = results.find(r => r.markup);
  assert.match(accepted.text, /UUID: NetcraftProductionFixture/);
  assert.doesNotMatch(accepted.group, /NetcraftProductionFixture|reporter@example.com/);
  assert.equal(accepted.markup.inline_keyboard[0][0].url, "https://report.netcraft.com/api/v3/submission/" + uuid);
  assert.equal(accepted.markup.inline_keyboard[1][0].callback_data, "netcraft:prod_status");
  assert.match((await run("status", "", 13)).text, /Belum ada/);
  const result = await run("status");
  assert.match(result.text, /Status pengajuan: Sedang diperiksa/);
  assert.match(result.text, /Terdeteksi berbahaya/);
  assert.match(result.text, /Tindakan Netcraft: Belum dimulai/);
  mode = "missing";
  const missing = await run("status");
  assert.match(missing.text, /URL tercantum: Belum terverifikasi/);
  assert.doesNotMatch(missing.text, /Terdeteksi berbahaya/);
}
for (const scenario of [400, 401, 403, 429, "timeout", "sample", "redirect", 503]) {
  mode = scenario;
  const run = make();
  const code = await draft(run);
  const count = requests.length;
  const result = await run("confirm", code);
  assert.doesNotMatch(result.text, /Penerimaan pengajuan dikonfirmasi/);
  assert.match(result.text, /Pengiriman ulang dikunci/);
  await run("confirm", code);
  assert.equal(requests.length, count + 1);
}
console.log("PASS: Production configuration lock, exact approval, single POST, separate group summary, status and buttons, URL mismatch and HTTP failures");
