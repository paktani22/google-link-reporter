import assert from "node:assert/strict";
import { timingSafeEqual } from "node:crypto";
import worker, { TelegramUpdate } from "../src/index.js";

crypto.subtle.timingSafeEqual ??= (a, b) => timingSafeEqual(a, b);
const messages = [];
const submissions = [];
let mode = "ok";
const uuid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
globalThis.fetch = async (target, init) => {
  const url = new URL(target);
  if (url.hostname === "api.telegram.org") {
    messages.push(JSON.parse(init.body));
    return Response.json({ ok: true });
  }
  if (url.hostname === "safebrowsing.googleapis.com") return Response.json({});
  if (url.hostname === "example.com") return new Response("<html>Example Domain</html>", { headers: { "content-type": "text/html" } });
  assert.equal(url.hostname, "report.netcraft.com");
  assert.equal(init.redirect, "manual");
  if (url.pathname === "/api/v3/test/report/urls") {
    submissions.push(JSON.parse(init.body));
    if (mode === "throttle") return Response.json({}, { status: 429 });
    if (mode === "timeout") throw new DOMException("timeout", "TimeoutError");
    if (mode === "invalid") return Response.json({ message: "unverified success" });
    if (mode === "redirect") return new Response(null, { status: 307, headers: { Location: "https://report.netcraft.com/api/v3/report/urls" } });
    return Response.json({ uuid });
  }
  assert.equal(url.pathname, "/api/v3/test/submission/" + uuid);
  return Response.json({ pending: 0, state: "processing" });
};

function harness(enabled = true) {
  const objects = new Map();
  let update = 0;
  const env = {
    NETCRAFT_SANDBOX_ENABLED: String(enabled), NETCRAFT_ADMIN_IDS: "11, 13",
    TELEGRAM_WEBHOOK_SECRET: "test", TELEGRAM_BOT_TOKEN: "mock",
    TELEGRAM_CHAT_ID: -99, GOOGLE_SAFE_BROWSING_KEY: "mock", NETCRAFT_PRODUCTION_REPORTER_EMAIL: "reporter@gmail.com",
    BRAND_PROTECTION_ENABLED: "true", GOOGLE_SAFE_BROWSING_USE_AUTHORIZED: "true",
    TELEGRAM_UPDATES: {
      idFromName: name => name,
      get(name) {
        if (!objects.has(name)) {
          const values = new Map();
          let queue = Promise.resolve();
          const storage = {
            get: key => values.get(key), put: (key, value) => values.set(key, value),
            delete: key => values.delete(key), setAlarm: () => {},
            transaction: callback => queue = queue.then(() => callback(storage))
          };
          objects.set(name, new TelegramUpdate({ storage }, env));
        }
        return { fetch: (input, init) => objects.get(name).fetch(new Request(input, init)) };
      }
    }
  };
  return async (text, { user = 11, id = ++update, secret = "test", callback, type = "private", replyTo } = {}) => {
    const pending = [];
    const message = { text, from: { id: user }, chat: { id: user, type }, reply_to_message: replyTo };
    const response = await worker.fetch(new Request("https://worker.example.com/", {
      method: "POST",
      headers: { "X-Telegram-Bot-Api-Secret-Token": secret },
      body: JSON.stringify({ update_id: id, ...(callback
        ? { callback_query: { id: "mock-query", from: message.from, message, data: callback } }
        : { message }) })
    }), env, { waitUntil: promise => pending.push(promise) });
    await Promise.all(pending);
    return response.status;
  };
}

const last = () => messages.at(-1).text;
async function draft(send) {
  await send("/report https://example.com");
  assert.match(last(), /Draf Sandbox dibuat/);
  await send("/reason Tes koneksi, tanpa tuduhan pelanggaran");
  return last().match(/\/confirm ([a-f0-9-]+)/)[1];
}

const send = harness();
await send("/brand_list");
assert.match(last(), /DEWA88, KAYABET99, DEWALANGIT, INDOTOTO, DEWATOTO, MJTOTO, RAJA88/);
await send("/brand_allow DEWA88 official.reporter-fixture.com https://www.iana.org/domains", { user: 12 });
assert.match(last(), /tersedia untuk admin/);
await send("/brand_allow DEWA88 official.reporter-fixture.com https://www.iana.org/domains");
assert.match(last(), /disimpan/);
for (const provider of ["prod", "crdf", "spamhaus"]) {
  await send("/" + provider + "_report https://sub.official.reporter-fixture.com/");
  assert.match(last(), /domain resmi/);
  await send("/" + provider + "_report https://dewa88.reporter-fixture.com/");
  assert.match(last(), /belum ditinjau/);
}
await send("/brand_revoke official.reporter-fixture.com");
assert.match(last(), /disimpan/);
await send("/menu");
assert.match(last(), /Spamhaus: menunggu verifikasi Production/);
assert.ok(messages.at(-1).reply_markup.inline_keyboard.flat().some(button => button.text === "Kuota CRDF"));
await send("", { callback: "menu:spamhaus" });
assert.ok(messages.slice(-2).some(message => /Spamhaus admin/.test(message.text)));
await send("/spamhaus_status", { user: 12 });
assert.match(last(), /admin yang diizinkan/);
await send("", { callback: "spamhaus:status" });
assert.ok(messages.slice(-2).some(message => /Belum ada pengajuan Spamhaus/.test(message.text)));
await send("/crdf_status", { user: 12 });
assert.match(last(), /admin yang diizinkan/);
await send("/crdf_status", { secret: "wrong" }).then(status => assert.equal(status, 403));
await send("", { callback: "crdf:status" });
assert.ok(messages.slice(-2).some(message => /Belum ada pengajuan CRDF/.test(message.text)));
{
  const production = harness();
  await production("/prod_report https://fixture.netcraft-test-domain.com/");
  const prompt = messages.at(-1);
  assert.equal(prompt.reply_markup.force_reply, true);
  await production("Alasan sintetis", { replyTo: { text: prompt.text,
    from: { username: "GoogleLinkReporter2026_bot", is_bot: true } } });
  await production("", { callback: messages.findLast(message => message.reply_markup).reply_markup.inline_keyboard[0][0].callback_data });
  const callback = messages.findLast(message => message.reply_markup).reply_markup.inline_keyboard[0][0].callback_data;
  assert.equal(await production("", { callback, secret: "wrong" }), 403);
  const count = messages.length;
  await production("", { callback, type: "group" });
  assert.equal(messages.length, count);
  await production("", { callback, user: 12 });
  assert.ok(messages.slice(count).some(message => /admin yang diizinkan/.test(message.text)));
  const beforeConfirm = messages.length;
  await production("", { callback });
  assert.ok(messages.slice(beforeConfirm).some(message => /Production masih terkunci/.test(message.text)));
  await production("/prod_cancel");
  assert.match(last(), /dibatalkan/);
  await production("/prod_report https://fixture.netcraft-test-domain.com/new");
  await production("Alasan usang", { replyTo: { text: prompt.text,
    from: { username: "GoogleLinkReporter2026_bot", is_bot: true } } });
  assert.match(last(), /draf lama/);
  await production("Alasan sintetis tanpa fitur balas");
  assert.match(last(), /Pilih Gmail/);
  await production("/prod_cancel");
  await production("Teks di luar draf");
  assert.match(last(), /URL tidak valid/);
}
assert.equal(await send("/report https://example.com", { secret: "wrong" }), 403);
await send("/report https://example.com", { user: 12 });
assert.match(last(), /hanya tersedia untuk admin/);
await harness(false)("/report https://example.com");
assert.match(last(), /hanya tersedia untuk admin/);
await send("/help");
assert.match(last(), /Sandbox admin/);
await send("/help", { user: 12 });
assert.doesNotMatch(last(), /Sandbox admin/);
await send("/start");
assert.match(last(), /Mulai bot/);
await send("/report http://localhost");
assert.match(last(), /URL tidak valid/);
await send("/report https://www.example.com");
assert.match(last(), /Gunakan \/report https:\/\/example.com/);
const stale = await draft(send);
await send("/status");
assert.match(last(), /draf/);
await send("/cancel");
assert.match(last(), /dibatalkan/);
await send("/confirm " + stale);
assert.match(last(), /Belum ada/);
const code = await draft(send);
await send("/confirm " + stale);
assert.match(last(), /kode.*draf terbaru/);
await Promise.all([send("/confirm " + code), send("/confirm " + code)]);
assert.equal(submissions.length, 1);
assert.equal(submissions[0].urls[0].url, "https://example.com/");
assert.match(submissions[0].urls[0].reason, /No violation is alleged/);
assert.equal(messages.filter(m => m.chat_id === -99 && /UUID contoh Sandbox.*Pemrosesan URL belum diverifikasi/.test(m.text)).length, 1);
assert.equal(messages.filter(m => m.chat_id === 11 && m.text.includes("UUID: " + uuid)).length, 1);
assert.ok(messages.filter(m => m.chat_id === -99).every(m => !m.text.includes(uuid)));
await send("/status");
assert.match(last(), /Status contoh Sandbox: processing/);
assert.match(last(), /tidak memverifikasi pemrosesan URL secara individual/);
assert.match(last(), new RegExp("UUID: " + uuid));
await send("/report https://example.com", { user: 13 });
await send("/reason Tes admin kedua", { user: 13 });
const secondCode = last().match(/\/confirm ([a-f0-9-]+)/)[1];
await send("/confirm " + secondCode, { user: 13 });
assert.match(last(), /satu jam/);
assert.equal(submissions.length, 1);

for (const [scenario, expected] of [["throttle", /HTTP 429/], ["timeout", /Waktu tunggu/], ["invalid", /belum terkonfirmasi/], ["redirect", /Pengalihan Sandbox ditolak/]]) {
  mode = scenario;
  const attempt = harness();
  const token = await draft(attempt);
  const count = submissions.length;
  await attempt("/confirm " + token);
  assert.match(messages.at(-2).text, expected);
  assert.match(last(), /belum terkonfirmasi/);
  await attempt("/confirm " + token);
  assert.equal(submissions.length, count + 1);
  if (scenario !== "throttle") {
    const newCode = await draft(attempt);
    await attempt("/confirm " + newCode);
    assert.match(last(), /Pengiriman ulang URL ini diblokir/);
    assert.equal(submissions.length, count + 1);
  }
}

const old = harness(false);
const before = messages.length;
await Promise.all([old("https://example.com", { id: 42 }), old("https://example.com", { id: 42 })]);
const group = messages.slice(before).filter(m => m.chat_id === -99);
assert.equal(group.length, 1);
assert.match(group[0].text, /GOOGLE LINK REPORTER/);
assert.match(group[0].text, /HTTP STATUS: 200/);
assert.match(group[0].text, /Tidak ada kecocokan saat diperiksa/);
console.log("PASS: webhook authorization, admin gating, URL, draft, reason, cancel, confirm, deduplication, status, timeout, 429, malformed receipt, group messages and Stage 1 regression");
