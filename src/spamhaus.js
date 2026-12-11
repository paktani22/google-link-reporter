import { currentEvidence, evidenceSource, productionUrl } from "./netcraft-production.js";
import { brandHold } from "./brand-protection.js";

const base = "https://submit.spamhaus.org/portal/api/v1";
const commands = /^\/spamhaus_(report|reason|evidence|confirm|cancel|status|history|usage)(?:@GoogleLinkReporter2026_bot)?(?:\s+([\s\S]*))?$/i;
const idPattern = /^[a-z0-9-]{16,128}$/i;
export const spamhausHelp = "Spamhaus admin: /spamhaus_report <satu URL>, /spamhaus_reason <alasan phishing>, /spamhaus_cancel, /spamhaus_status, /spamhaus_history. Kategori yang didukung bot: phishing (phish).";

export function spamhausCommand(text) {
  const match = commands.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2]?.trim() ?? "" };
}

export function spamhausCallback(data) {
  const status = /^spamhaus:status:([a-z0-9-]{16,48})$/i.exec(data);
  if (status) return "/spamhaus_status " + status[1];
  if (data === "spamhaus:status") return "/spamhaus_status";
  if (data === "spamhaus:history") return "/spamhaus_history";
  if (data === "spamhaus:usage") return "/spamhaus_usage";
  if (data === "spamhaus:cancel") return "/spamhaus_cancel";
  const match = /^spamhaus:confirm:([0-9a-f-]{36})$/.exec(data);
  return match ? "/spamhaus_confirm " + match[1] : null;
}

export async function spamhausApprovalDigest(url, reason) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(["spamhaus-phish-v1", url, reason])));
  return [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
}

function externalApproval(env, digest, url, now) {
  try {
    const approval = JSON.parse(env.SPAMHAUS_APPROVAL ?? "null");
    if (approval?.digest !== digest) return false;
    const expiry = Date.parse(approval.expiresAt);
    const evidence = new URL(approval.evidenceUrl);
    return expiry > now && expiry <= now + 3600000 && evidence.protocol === "https:" &&
      productionUrl(evidence) && evidence.hostname !== new URL(url).hostname;
  } catch { return false; }
}

async function request(storage, env, path, payload) {
  try {
    const response = await fetch(base + path, {
      method: payload ? "POST" : "GET", redirect: "manual", signal: AbortSignal.timeout(10000),
      headers: { Authorization: "Bearer " + env.SPAMHAUS_API_KEY,
        ...(payload && { "Content-Type": "application/json" }) },
      ...(payload && { body: JSON.stringify(payload) })
    });
    const result = { http: response.status, retryAfter: response.headers.get("Retry-After"),
      data: await response.json().catch(() => null) };
    if (result.http === 429 || (result.http === 503 && result.retryAfter)) {
      const now = Date.now();
      const until = /^\d{1,8}$/.test(result.retryAfter ?? "") ? now + Number(result.retryAfter) * 1000 :
        Date.parse(result.retryAfter);
      await storage.transaction(async txn => txn.put("backoff",
        Math.max(await txn.get("backoff") ?? 0, until > now ? until : now + 3600000)));
    }
    return result;
  } catch { return { http: 0 }; }
}

function outcome(http) {
  if (http === 0) return "Koneksi atau waktu tunggu gagal.";
  const labels = { 208: "Spamhaus melaporkan duplikat", 401: "Autentikasi ditolak", 403: "Akses ditolak",
    429: "Spamhaus membatasi permintaan" };
  return "HTTP " + http + (labels[http] ? " · " + labels[http] : "") + ".";
}

const statusButton = { inline_keyboard: [[{ text: "Perbarui Status Spamhaus", callback_data: "spamhaus:status" }]] };
const itemStatusButton = id => id.length <= 48 ? { inline_keyboard: [[{
  text: "Perbarui Status Spamhaus", callback_data: "spamhaus:status:" + id
}]] } : undefined;

export async function processSpamhaus(storage, { adminId, command, argument, prepared }, env) {
  const draftKey = "draft:" + adminId;
  const latestKey = "latest:" + adminId;
  const telegramApproval = env.TELEGRAM_DRAFT_APPROVAL_ENABLED === "true";
  if (command === "view") {
    const draft = await storage.get(draftKey);
    return { text: draft ? "Spamhaus · 1 URL · " + (draft.reason ? "alasan tersedia" : "menunggu alasan") :
      "Spamhaus · belum ada draf." };
  }
  let prior;
  try {
    const stored = JSON.parse(env.SPAMHAUS_VERIFIED_TEST_RECEIPT ?? "null");
    if (idPattern.test(stored?.id ?? "") && typeof stored.url === "string") prior = stored;
  } catch { /* Optional verified receipt. */ }
  if (command === "usage") {
    const unknown = "Kuota numerik Spamhaus belum dikonfirmasi.";
    if (!env.SPAMHAUS_API_KEY) return { text: "Key Spamhaus belum tersedia. " + unknown };
    if ((await storage.get("backoff") ?? 0) > Date.now()) return { text: "Jeda permintaan Spamhaus masih berlaku. " + unknown };
    const answer = await request(storage, env, "/submissions/count");
    const { total, matched } = answer.data ?? {};
    if (answer.http !== 200 || !Number.isSafeInteger(total) || !Number.isSafeInteger(matched) ||
        matched < 0 || total < matched) return { text: "Aktivitas Spamhaus belum terverifikasi. " + outcome(answer.http) + " " + unknown };
    return { text: "Aktivitas Spamhaus · 30 hari terakhir\nJumlah pengajuan: " + total +
      "\nDitemukan pada dataset: " + matched + "\n" + unknown };
  }
  if (command === "history") {
    if (!env.SPAMHAUS_API_KEY) return { text: "Key Spamhaus belum tersedia." };
    if ((await storage.get("backoff") ?? 0) > Date.now()) return { text: "Jeda permintaan Spamhaus masih berlaku." };
    const answer = await request(storage, env, "/submissions/list?items=10&page=1");
    if (answer.http !== 200 || !Array.isArray(answer.data)) return { text: "Riwayat Spamhaus belum tersedia. " + outcome(answer.http) };
    const lines = answer.data.filter(row => row?.submission_type === "url" &&
      idPattern.test(row.id ?? "") && typeof row.source?.object === "string").slice(0, 10)
      .map(row => row.id + " · " + row.source.object.slice(0, 250));
    return { text: lines.length ? "Riwayat URL Spamhaus · 30 hari terakhir\n" + lines.join("\n") :
      "Tidak ada laporan URL pada halaman terbaru Spamhaus." };
  }
  if (command === "status") {
    if (argument && !idPattern.test(argument)) return { text: "Gunakan /spamhaus_status [ID laporan]." };
    const last = await storage.get(latestKey) ?? prior;
    const receipt = argument ? [last, prior].find(item => item?.id === argument) : last;
    if (!argument && !receipt) return { text: "Belum ada pengajuan Spamhaus." };
    if (!argument && !receipt.id) return { text: "Penerimaan belum terkonfirmasi. " + outcome(receipt.http) + " Pengiriman ulang dikunci." };
    const id = argument || receipt.id;
    if (!env.SPAMHAUS_API_KEY) return { text: "Key Spamhaus belum tersedia." };
    if ((await storage.get("backoff") ?? 0) > Date.now()) return { text: "Jeda permintaan Spamhaus masih berlaku." };
    const answer = await request(storage, env, "/submissions/list?items=100&page=1");
    const row = Array.isArray(answer.data) && answer.data.find(item => item?.id === id);
    const verifiedUrl = row?.source?.object;
    let validUrl = false;
    try { validUrl = typeof verifiedUrl === "string" && productionUrl(new URL(verifiedUrl)).length <= 1200; }
    catch { /* Malformed or nonpublic URL. */ }
    const markup = itemStatusButton(id);
    if (answer.http !== 200 || !validUrl || (receipt ? verifiedUrl !== receipt.url : row.submission_type !== "url")) return {
      text: "Status belum terverifikasi pada halaman terbaru Spamhaus. " + outcome(answer.http), markup };
    const listed = Array.isArray(row.listed) && row.listed.filter(value => typeof value === "string").slice(0, 20).join(", ");
    return { text: "SPAMHAUS PRODUCTION · HTTP 200\nID: " + id + "\nURL tercantum: " + verifiedUrl +
      "\nKategori: " + (row.threat_type === "phish" ? "Phishing" : "Belum diketahui") +
      "\nListing: " + (listed || "Belum ada listing yang dilaporkan") +
      "\nPemeriksaan terakhir: " + (row.last_check || "Belum dilaporkan"), markup };
  }
  const reviewed = command === "confirm" ? await storage.get(draftKey) : null;
  const digest = reviewed?.code ? await spamhausApprovalDigest(reviewed.url, reviewed.reason) : null;
  const action = await storage.transaction(async txn => {
    if (command === "cancel") {
      await txn.delete(draftKey);
      return { text: "Draf Spamhaus dibatalkan." };
    }
    if (command === "report" || command === "prepare") {
      let url;
      try {
        if (argument.length > 1200 || /\s/.test(argument) || !/^https?:\/\//i.test(argument)) throw new Error();
        url = productionUrl(new URL(argument));
        if (url.length > 1200) throw new Error();
      } catch { return { text: "Masukkan satu URL HTTP(S) publik untuk Spamhaus." }; }
      const hold = await brandHold(env, adminId, [url]);
      if (hold) return { text: hold };
      if (command === "prepare") {
        if (await txn.get(draftKey)) return { text: "Draf Spamhaus masih aktif. Selesaikan atau batalkan dahulu dengan /spamhaus_cancel." };
        const source = evidenceSource(prepared?.evidence ?? "", [url]);
        if (!source || !prepared?.reason || prepared.reason.length > 3999) {
          return { text: "Bukti kandidat Spamhaus belum memenuhi syarat." };
        }
        const evidence = { url: source, at: Date.now() };
        const code = crypto.randomUUID();
        await txn.put(draftKey, { url, evidence, code, reason: prepared.reason });
        return { messages: ["Draf Spamhaus · Phishing\nURL: " + url, "Alasan:\n" + prepared.reason],
          text: "Bukti: " + source + "\nTinjau bukti dan draf sebelum mengonfirmasi.",
          markup: { inline_keyboard: [[{ text: "Konfirmasi Spamhaus", callback_data: "spamhaus:confirm:" + code },
            { text: "Batalkan", callback_data: "spamhaus:cancel" }]] } };
      }
      await txn.put(draftKey, { url });
      return { text: "Draf dibuat. Gunakan /spamhaus_reason dengan alasan phishing yang faktual." };
    }
    const draft = await txn.get(draftKey);
    if (!draft) return { text: "Buat draf dengan /spamhaus_report." };
    if (command === "reason") {
      const reason = argument.trim();
      if (!reason || reason.length > 3999) return { text: "Alasan harus berisi 1–3999 karakter." };
      const code = crypto.randomUUID();
      await txn.put(draftKey, { url: draft.url, reason, code });
      return { messages: ["Draf Spamhaus · Phishing\nURL: " + draft.url, "Alasan:\n" + reason],
        text: telegramApproval ? "Tambahkan sumber bukti independen dengan /spamhaus_evidence <URL HTTPS>." :
          "Konfirmasi hanya setelah draf dan sumber bukti disetujui.",
        markup: { inline_keyboard: [[...(!telegramApproval ? [{ text: "Konfirmasi Spamhaus", callback_data: "spamhaus:confirm:" + code }] : []),
          { text: "Batalkan", callback_data: "spamhaus:cancel" }]] } };
    }
    if (command === "evidence" && telegramApproval) {
      if (!draft.reason) return { text: "Isi alasan dengan /spamhaus_reason sebelum menambahkan bukti." };
      const url = evidenceSource(argument, [draft.url]);
      if (!url) return { text: "Bukti harus berupa URL HTTPS publik dari sumber yang terpisah dari target." };
      const evidence = { url, at: Date.now() };
      const code = crypto.randomUUID();
      await txn.put(draftKey, { ...draft, evidence, code });
      return { messages: ["Draf Spamhaus · Phishing\nURL: " + draft.url, "Alasan:\n" + draft.reason],
        text: "Bukti: " + url + "\nKonfirmasi berarti Anda telah memeriksa bukti untuk URL ini dan menyetujui pengiriman. Bukti berlaku satu jam.",
        markup: { inline_keyboard: [[{ text: "Konfirmasi Spamhaus", callback_data: "spamhaus:confirm:" + code },
          { text: "Batalkan", callback_data: "spamhaus:cancel" }]] } };
    }
    if (command !== "confirm" || !digest || draft.code !== argument || reviewed.code !== draft.code) {
      return { text: "Gunakan tombol konfirmasi pada draf terbaru." };
    }
    const attemptKey = "attempt:" + draft.url;
    if (draft.url === prior?.url || await txn.get(attemptKey)) {
      return { text: "URL ini sudah memiliki percobaan Spamhaus. Gunakan /spamhaus_status." };
    }
    const now = Date.now();
    if (!env.SPAMHAUS_API_KEY || env.SPAMHAUS_PRODUCTION_ENABLED !== "true" ||
        !(telegramApproval ? currentEvidence(draft.evidence, [draft.url], now) :
          externalApproval(env, digest, draft.url, now))) return { text: "Pengiriman Spamhaus masih terkunci." };
    if ((await txn.get("backoff") ?? 0) > now) return { text: "Jeda permintaan Spamhaus masih berlaku." };
    const hold = await brandHold(env, adminId, [draft.url]);
    if (hold) return { text: hold };
    const receipt = { url: draft.url, http: 0, at: new Date(now).toISOString(),
      ...(telegramApproval && { evidence: draft.evidence, owner: adminId }) };
    await txn.put(attemptKey, receipt);
    await txn.put(latestKey, receipt);
    await txn.delete(draftKey);
    return { receipt, attemptKey, payload: { threat_type: "phish", reason: draft.reason, source: { object: draft.url } } };
  });
  if (!action.payload) return action;
  const response = await request(storage, env, "/submissions/add/url", action.payload);
  const id = response.http === 200 && idPattern.test(response.data?.id ?? "") &&
    response.data?.source?.object === action.receipt.url ? response.data.id : null;
  const receipt = { ...action.receipt, http: response.http, id };
  await storage.transaction(async txn => {
    await txn.put(action.attemptKey, receipt);
    const latest = await txn.get(latestKey);
    if (latest?.url === receipt.url && latest.at === receipt.at) await txn.put(latestKey, receipt);
  });
  return id ? { text: "Spamhaus menerima pengajuan · HTTP 200\nID: " + id, markup: statusButton }
    : { text: "Penerimaan baru belum terkonfirmasi. " + outcome(response.http) + " Pengiriman ulang dikunci." };
}
