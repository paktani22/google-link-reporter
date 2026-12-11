import assert from "node:assert/strict";
import { processAnalysis, analysisCallback } from "../src/threat-analysis.js";
import { processBrand } from "../src/brand-protection.js";
import { processProduction, productionUrl } from "../src/netcraft-production.js";
import { processCrdf } from "../src/crdf.js";
import { processSpamhaus } from "../src/spamhaus.js";

function store() {
  const values = new Map();
  const storage = {
    get: async key => values.get(key),
    put: async (key, value) => values.set(key, structuredClone(value)),
    delete: async key => values.delete(key),
    transaction: fn => fn(storage)
  };
  return storage;
}

const state = store();
const env = { URLSCAN_API_KEY: "fixture", URLSCAN_ARCHIVE_USE_APPROVED: "true", BRAND_PROTECTION_ENABLED: "true",
  NETCRAFT_OPERATIONAL_ENABLED: "true", CRDF_OPERATIONAL_ENABLED: "true", TELEGRAM_DRAFT_APPROVAL_ENABLED: "true",
  NETCRAFT_PRODUCTION_REPORTER_EMAIL: "fixture@gmail.com" };
const id = "12ad89be-ab12-40a2-bf8b-703a9d567980";
const tagId = "12ad89be-ab12-40a2-bf8b-703a9d567981";
const url = "https://dewa88.mock-fixture.com/";
const tagUrl = "https://raja88.mock-fixture.com/";
const shadowUrl = "https://unknown.mock-fixture.com/";
let dnsToken;
let throttle = false;
let requests = 0;
globalThis.fetch = async (input, options) => {
  const endpoint = new URL(input);
  if (endpoint.hostname === "safebrowsing.googleapis.com") {
    assert.equal(options.method, "POST");
    assert.equal(options.redirect, "manual");
    const [{ url }] = JSON.parse(options.body).threatInfo.threatEntries;
    return Response.json({ matches: [{ threatType: "SOCIAL_ENGINEERING", threat: { url } }] });
  }
  assert.equal(options.method ?? "GET", "GET");
  if (endpoint.hostname === "dns.google") {
    return Response.json({ Status: 0, Answer: [{ name: endpoint.searchParams.get("name") + ".", type: 16, data: '"' + dnsToken + '"' }] });
  }
  assert.equal(endpoint.hostname, "urlscan.io");
  assert.equal(options.headers["API-Key"], "fixture");
  requests++;
  if (throttle) return Response.json({}, { status: 429, headers: { "Retry-After": "120", "X-Rate-Limit-Remaining": "0" } });
  if (endpoint.pathname.endsWith("/search/")) return Response.json({ results: [
    { task: { uuid: id }, page: { url } }, { task: { uuid: id }, page: { url } },
    { task: { uuid: tagId }, page: { url: tagUrl } }
  ] });
  const tag = endpoint.pathname.includes(tagId);
  const target = tag ? tagUrl : url;
  return Response.json({
    task: { url: target, time: new Date(Date.now() - 10000).toISOString(), visibility: "public",
      tags: ["phishing"], screenshotURL: tag ? "https://untrusted.invalid/path" : "https://urlscan.io/screenshots/" + id + ".png" },
    page: { url: target }, verdicts: { urlscan: { malicious: !tag, categories: tag ? [] : ["phishing"] } }
  });
};
const run = (command, argument = "", bindings = env) => processAnalysis(state, bindings, { adminId: 11, command, argument });
const brand = (command, argument) => processBrand(state, { adminId: 11, command, argument }, productionUrl);
env.TELEGRAM_UPDATES = { idFromName: name => name, get: () => ({
  fetch: async (_, { body }) => Response.json(await processBrand(state, JSON.parse(body), productionUrl))
}) };

assert.match((await run("scan", "", {})).text, /belum tersedia/);
assert.match((await run("scan", "", { URLSCAN_API_KEY: "fixture" })).text, /izin penggunaan/);
assert.match((await run("candidates", "", { URLSCAN_API_KEY: "fixture" })).text, /izin penggunaan/);
const deniedReputation = await run("check", url, { GOOGLE_SAFE_BROWSING_KEY: "fixture" });
assert.match(deniedReputation.text, /dijeda/);
const reputation = await run("check", url, { GOOGLE_SAFE_BROWSING_KEY: "fixture", GOOGLE_SAFE_BROWSING_USE_AUTHORIZED: "true" });
assert.match(reputation.text, /SOCIAL_ENGINEERING/);
assert.match(reputation.text, /berpotensi berbahaya/);
assert.match(reputation.text, /safe-browsing\/v4\/advisory/);
assert.match((await run("history")).text, /respons terverifikasi/);
assert.equal(requests, 0);
const summary = await run("phish");
assert.match(summary.text, /DEWA88, KAYABET99/);
assert.match(summary.text, /RAJA88/);
assert.match(summary.text, /Hasil arsip terkini: 2/);
assert.match((await run("history")).text, /2 hasil/);
assert.equal((await run("candidates")).markup.inline_keyboard.length, 2);
assert.match((await run("detail", tagId)).text, /Belum Terverifikasi/);
assert.doesNotMatch((await run("proof", tagId)).text, /untrusted/);
assert.match((await run("proof", id)).text, /screenshots/);
assert.match((await run("draft", id)).text, /ditinjau/);
await brand("review", url + " https://www.iana.org/domains");
const choices = await run("draft", id);
assert.equal(choices.markup.inline_keyboard.length, 4);

for (const [service, processor] of [["netcraft", processProduction], ["crdf", processCrdf], ["spamhaus", processSpamhaus]]) {
  const { draft } = await run(service, id);
  const bank = store();
  const prepare = { adminId: 11, command: "prepare", argument: draft.url,
    prepared: { evidence: draft.evidence, reason: draft.reason } };
  const result = await processor(bank, prepare, env);
  assert.match(result.text, /Bukti|Pilih Gmail/);
  assert.match((await processor(bank, prepare, env)).text, /masih aktif/);
}
assert.equal(analysisCallback("threat:spamhaus:" + id), "/threat_spamhaus " + id);

const challenge = await brand("challenge", "DEWA88 dewa88.mock-fixture.com");
dnsToken = challenge.text.match(/Nilai: (glr=[a-f0-9-]+)/)[1];
assert.match((await brand("verify", "dewa88.mock-fixture.com")).text, /DNS terverifikasi/);
assert.match((await run("detail", id)).text, /Domain Resmi.*Indikasi keamanan/s);
assert.match((await run("draft", id)).text, /domain resmi/);
assert.equal((await run("candidates")).markup.inline_keyboard.length, 1);
assert.match((await run("remove", tagId)).text, /dikeluarkan/);
assert.match((await run("detail", tagId)).text, /tidak ditemukan/);
assert.match((await run("check", shadowUrl)).text, /Hasil arsip terkini: 0/);
const priorRequests = requests;
assert.match((await run("check", url + "?access_token=synthetic")).text, /tanpa kredensial/);
assert.equal(requests, priorRequests);
const old = await state.get("analysis:results");
await state.put("analysis:results", old.map(item => ({ ...item, date: Date.now() - 8 * 86400000 })));
assert.match((await run("detail", id)).text, /tidak ditemukan/);
throttle = true;
assert.match((await run("scan")).text, /HTTP 429/);
const before = requests;
assert.match((await run("scan")).text, /jeda/);
assert.equal(requests, before);
console.log("PASS: passive public archive, seven names, URL deduplication, DNS ownership, evidence, drafts and quota backoff");
