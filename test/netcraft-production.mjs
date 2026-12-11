import assert from "node:assert/strict";
import { approvalDigest, processProduction, productionCallback, productionCommand, productionUrl } from "../src/netcraft-production.js";

const url = "https://fixture.example.netcraft-test.example-path.com/";
const email = "reporter@gmail.com";
const reason = "Synthetic description | line one\nLine two, exclusively for mocks";
const uuid = "NetcraftProductionFixture_0123456789";
const requests = [];
let mode = "success";
let expectedEmail = email;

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
    assert.deepEqual(body, { email: expectedEmail, urls: [{ url, reason }] });
    if (mode === "timeout") throw new DOMException("mock timeout", "TimeoutError");
    if (mode === "redirect") return new Response(null, { status: 307, headers: { Location: "https://other.example.net/" } });
    if (mode === "sample") return Response.json({ uuid: "a".repeat(32) });
    if (typeof mode === "number") return Response.json({}, { status: mode,
      ...(mode === 429 && { headers: { "Retry-After": "120" } }) });
    return Response.json({ uuid });
  }
  if (endpoint.pathname.endsWith("/urls")) {
    assert.equal(endpoint.searchParams.get("url"), url);
    if (mode === "url-status-denied") return Response.json({}, { status: 403 });
    return Response.json({ urls: [{ url: mode === "missing" ? "https://example.org/" : url, url_state: "malicious", url_takedown_state: "not started" }] });
  }
  assert.equal(endpoint.pathname, "/api/v3/submission/" + uuid);
  return Response.json({ pending: 0, state: "processing" });
};

const approved = {
  NETCRAFT_PRODUCTION_ENABLED: "true",
  NETCRAFT_PRODUCTION_REPORTER_EMAIL: email,
  NETCRAFT_PRODUCTION_APPROVED_SHA256: await approvalDigest({ url, reason, email })
};
const make = (env = approved) => {
  const store = makeStore();
  return (command, argument = "", adminId = 11) => processProduction(store, { command, argument, adminId }, env);
};
async function draft(run) {
  assert.match((await run("report", url)).text, /Draf Production dibuat/);
  await run("reason", reason);
  const result = await run("gmail", "pick 0");
  assert.match(result.messages[0], /1 URL unik/);
  assert.ok(result.text.includes(reason));
  const code = result.text.match(/\/prod_confirm ([a-f0-9-]+)/)[1];
  assert.equal(productionCallback(result.markup.inline_keyboard[0][0].callback_data), "/prod_confirm " + code);
  return code;
}

assert.equal(productionCommand("/status"), null);
assert.deepEqual(productionCommand("/prod_status"), { command: "status", argument: "" });
assert.deepEqual(productionCommand("/prod_reason " + reason), { command: "reason", argument: reason });
assert.throws(() => productionUrl(new URL("https://example.com")));
{
  const run = make();
  const exampleMessage = "Domain contoh tidak dapat digunakan untuk laporan Production";
  for (const input of ["https://example.com", "[https://example.com](https://example.com)",
    url + "\nhttps://www.example.org/"]) {
    const command = productionCommand("/prod_report " + input);
    assert.deepEqual(command, { command: "report", argument: input });
    assert.equal((await run(command.command, command.argument)).text, exampleMessage);
  }
  assert.match((await run("report", `[${url}](${url})`)).text, /1 URL unik/);
  assert.match((await run("report", `[${url}](https://elsewhere.example.org/)`)).text, /tidak valid/);
  assert.equal(requests.length, 0);
}
assert.equal(productionCallback("netcraft:prod_confirm:tampered"), null);
{
  const run = make();
  assert.match((await run("gmail", "add alternate@gmail.com")).text, /Belum diizinkan/);
  assert.match((await run("gmail", "pick 1")).text, /belum diizinkan/);
  assert.match((await run("gmail", "default 1")).text, /belum diizinkan/);
  assert.equal((await run("gmail", "pick")).markup.inline_keyboard.length, 2);
}
{
  const run = make({ ...approved, NETCRAFT_PRODUCTION_GMAIL_AUTHORIZED: "alternate@gmail.com" });
  const code = await draft(run);
  assert.match((await run("gmail", "add alternate@gmail.com")).text, /alternate@gmail.com/);
  assert.match((await run("confirm", code)).text, /terkunci/);
  const changed = await run("gmail", "pick 1");
  assert.match(changed.text, /Gmail pelapor: alternate@gmail.com/);
  assert.match((await run("confirm", code)).text, /kode konfirmasi/);
  const newCode = changed.text.match(/\/prod_confirm ([a-f0-9-]+)/)[1];
  assert.match((await run("confirm", newCode)).text, /terkunci/);
  assert.match((await run("gmail", "default 1")).text, /⭐ alternate@gmail.com/);
  assert.doesNotMatch((await run("gmail", "delete 1")).text, /alternate@gmail.com/);
  assert.match((await run("gmail", "pick 1")).text, /tidak tersedia/);
  assert.equal(requests.length, 0);
}
{
  const run = make();
  const second = url + "another";
  assert.match((await run("report", url + "\r\n" + second + "\n" + url + "#duplicate")).text, /2 URL unik/);
  assert.match((await run("report", url + "\nhttps://localhost/")).text, /baris 2/);
  await run("reason", reason);
  const preview = await run("gmail", "pick 0");
  assert.deepEqual(preview.messages[0].split("\n").slice(1), ["1. " + url, "2. " + second]);
  assert.ok(preview.text.includes(reason));
  assert.equal(preview.markup.inline_keyboard[0][0].callback_data, "netcraft:gmail:pick");
  assert.match((await run("confirm", crypto.randomUUID())).text, /lebih dari satu URL masih terkunci/);
  assert.match((await run("cancel")).text, /dibatalkan/);
  assert.match((await run("reason", reason)).text, /Buat draf/);
  assert.equal(requests.length, 0);
}
{
  const run = make();
  const urls = Array.from({ length: 1001 }, (_, index) => url + index);
  assert.match((await run("report", urls.join("\n"))).text, /1.000 URL unik/);
  assert.match((await run("report", urls.slice(0, 1000).join("\n"))).text, /1000 URL unik/);
  await run("reason", reason);
  const preview = await run("gmail", "pick 0");
  assert.ok(preview.messages.length > 1);
  assert.ok(preview.messages.every(page => page.length <= 3900));
  assert.ok(preview.messages.at(-1).includes("1000. " + urls[999]));
  assert.equal(requests.length, 0);
}
{
  const run = make();
  for (const invalid of ["http://127.0.0.1", "https://service.internal", "ftp://valid-domain.com",
    "https://user:pass@valid-domain.com", "https://valid-domain.com:8080", "https://[::1]"]) {
    assert.match((await run("report", invalid)).text, /tidak valid/);
  }
  assert.equal((await run("report", url)).markup.force_reply, true);
  assert.match((await run("reason", "  ")).text, /1–1200/);
  assert.match((await run("evidence", "old format")).text, /\/prod_reason/);
  assert.equal(requests.length, 0);
}
{
  const store = makeStore();
  await store.put("draft:11", { url, reason, code: "old-code", category: "phishing", evidence: "old evidence" });
  const legacy = await processProduction(store, { command: "confirm", argument: "old-code", adminId: 11 }, approved);
  assert.match(legacy.text, /Buat ulang draf/);
  assert.equal(requests.length, 0);
}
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
  await run("reason", "Changed factual reason");
  const changed = await run("gmail", "pick 0");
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
  assert.doesNotMatch(accepted.group, /NetcraftProductionFixture|reporter@gmail.com/);
  assert.equal(accepted.markup.inline_keyboard[0][0].url, "https://report.netcraft.com/submission/" + uuid);
  assert.equal(productionCallback(accepted.markup.inline_keyboard[1][0].callback_data), "/prod_status " + uuid);
  assert.match((await run("status", "", 13)).text, /Belum ada/);
  const result = await run("status");
  assert.match(result.text, /Status pengajuan: Sedang diperiksa/);
  assert.match(result.text, /Terdeteksi berbahaya/);
  assert.match(result.text, /Tindakan Netcraft: Belum dimulai/);
  mode = "missing";
  const missing = await run("status");
  assert.match(missing.text, /URL tercantum: Belum terverifikasi/);
  assert.doesNotMatch(missing.text, /Terdeteksi berbahaya/);
  mode = "url-status-denied";
  assert.match((await run("status")).text, /Baca hasil URL: Netcraft menolak akses/);
}
for (const scenario of [400, 401, 403, 429, "timeout", "sample", "redirect", 503]) {
  mode = scenario;
  const run = make();
  const code = await draft(run);
  const count = requests.length;
  const result = await run("confirm", code);
  assert.doesNotMatch(result.text, /Penerimaan pengajuan dikonfirmasi/);
  assert.match(result.text, /Pengiriman ulang dikunci/);
  if (typeof scenario === "number") assert.match(result.text, new RegExp("HTTP pengiriman: " + scenario));
  if (scenario === 429) assert.match(result.text, /Retry-After Netcraft: 120 detik/);
  await run("confirm", code);
  assert.equal(requests.length, count + 1);
}
{
  mode = "success";
  expectedEmail = "approved-alternate@gmail.com";
  const run = make({ ...approved,
    NETCRAFT_PRODUCTION_GMAIL_SEED: email + "," + expectedEmail,
    NETCRAFT_PRODUCTION_GMAIL_AUTHORIZED: expectedEmail,
    NETCRAFT_PRODUCTION_APPROVED_SHA256: await approvalDigest({ url, reason, email: expectedEmail })
  });
  await run("report", url);
  await run("reason", "/prod_reason " + reason);
  const preview = await run("gmail", "pick 1");
  assert.ok(preview.text.includes(reason));
  assert.doesNotMatch(preview.text, /\/prod_reason/);
  const code = preview.text.match(/\/prod_confirm ([a-f0-9-]+)/)[1];
  const before = requests.length;
  assert.match((await run("confirm", code)).text, /HTTP 200/);
  await run("gmail", "pick 0");
  assert.match((await run("report", url)).text, /Satu percobaan/);
  assert.equal(requests.length, before + 1);
}
{
  mode = "success";
  expectedEmail = email;
  const store = makeStore();
  const operational = { ...approved, NETCRAFT_OPERATIONAL_ENABLED: "true",
    NETCRAFT_OPERATIONAL_APPROVAL: JSON.stringify({
      digest: approved.NETCRAFT_PRODUCTION_APPROVED_SHA256,
      evidenceUrl: "https://github.com/openphish/public_feed/blob/main/feed.txt",
      expiresAt: new Date(Date.now() + 60000).toISOString()
    }) };
  const run = (command, argument = "", env = operational) =>
    processProduction(store, { adminId: 11, command, argument }, env);
  const code = await draft(run);
  const before = requests.length;
  assert.match((await run("confirm", code, { ...operational, NETCRAFT_OPERATIONAL_APPROVAL: "{}" })).text, /terkunci/);
  await store.put("operational-attempt-times", Array(50).fill(Date.now()));
  assert.match((await run("confirm", code)).text, /Batas Netcraft aktif/);
  assert.equal(requests.length, before);
  await store.delete("operational-attempt-times");
  assert.match((await run("confirm", code)).text, /HTTP 200/);
  const duplicate = await draft(run);
  assert.match((await run("confirm", duplicate)).text, /sudah memiliki percobaan/);
  assert.equal(requests.length, before + 1);
  assert.match((await run("status", uuid, { ...operational, NETCRAFT_PRODUCTION_ENABLED: "false" })).text, /Terdeteksi berbahaya/);
}
console.log("PASS: Production lock, approved Gmail payload, exact operational approval, quotas, deduplication, receipts, and HTTP failures");
