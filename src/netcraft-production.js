import { authorizedGmail, gmailDirectory, gmailMenu, manageGmail, selectedEmail } from "./netcraft-gmail.js";
import { brandHold } from "./brand-protection.js";

const reportOrigin = "https://report.netcraft.com";
const base = reportOrigin + "/api/v3";
const productionCommands = /^\/prod_(report|reason|evidence|confirm|cancel|status|history|gmail|quota)(?:@GoogleLinkReporter2026_bot)?(?:\s+([\s\S]*))?$/i;
const sampleUuid = "a".repeat(32);
const maxUrls = 1000;
const hourlyLimit = 50;
class ExampleDomainError extends Error {}
const states = { processing: "Sedang diperiksa", "no threats": "Tidak ditemukan ancaman",
  unavailable: "URL tidak dapat diakses", malicious: "Terdeteksi berbahaya",
  rejected: "Ditolak Netcraft", suspicious: "Mencurigakan" };
const takedowns = { "not injected": "Belum diteruskan", "not started": "Belum dimulai",
  "in progress": "Sedang berlangsung", resolved: "Selesai menurut Netcraft" };

export const productionHelp = "Production admin: /prod_report <URL> (satu URL per baris), /prod_reason <alasan>, /prod_confirm <kode>, /prod_cancel, /prod_status. Draf multi-URL dapat ditinjau, pengiriman saat ini dibatasi satu URL.";
const reasonPrompt = "Balas pesan ini atau kirim teks biasa berisi alasan faktual.";
const reasonPromptPattern = /^Draf Production dibuat untuk \d+ URL unik\.\nBalas pesan ini atau kirim teks biasa berisi alasan faktual\.\nDraf: ([a-f0-9-]{36})$/;

export function productionCommand(text) {
  const match = productionCommands.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2]?.trim() ?? "" };
}

export function productionReasonReply(message) {
  const original = message.reply_to_message;
  if (original?.from?.is_bot !== true || original.from.username?.toLowerCase() !== "googlelinkreporter2026_bot") return null;
  const reference = reasonPromptPattern.exec(original.text)?.[1] ??
    (/^Draf Production dibuat untuk \d+ URL unik\.\nBalas pesan ini dengan alasan faktual untuk draf Production\.$/.test(original.text)
      ? "legacy" : null);
  return reference && !message.text.trimStart().startsWith("/")
    ? { command: "reason-reply", argument: message.text.trim(), reference } : null;
}

export function productionCallback(data) {
  if (data === "netcraft:gmail:back") return "/menu";
  if (data === "netcraft:prod_status") return "/prod_status";
  const status = /^netcraft:prod_status:([A-Za-z0-9_-]{16,43})$/.exec(data);
  if (status) return "/prod_status " + status[1];
  if (data === "netcraft:prod_history") return "/prod_history";
  if (data === "netcraft:prod_quota") return "/prod_quota";
  if (data === "netcraft:prod_cancel") return "/prod_cancel";
  const gmail = /^netcraft:gmail:(list|pick|add|delete|default|back)(?::(\d{1,10}))?$/.exec(data);
  if (gmail) return "/prod_gmail " + gmail[1] + (gmail[2] ? " " + gmail[2] : "");
  const match = /^netcraft:prod_confirm:([a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12})$/.exec(data);
  return match ? "/prod_confirm " + match[1] : null;
}

function parseUrls(argument) {
  const urls = new Set();
  for (const [index, line] of argument.split(/\r?\n/).entries()) {
    const trimmed = line.trim();
    const markdown = /^\[(https?:\/\/[^\]]+)\]\((https?:\/\/.+)\)$/i.exec(trimmed);
    const entry = markdown && markdown[1] === markdown[2] ? markdown[2] : trimmed;
    if (!entry) continue;
    try {
      if (entry.length > 1200 || /\s/.test(entry) || !/^https?:\/\//i.test(entry)) throw new Error();
      const url = productionUrl(new URL(entry));
      if (url.length > 1200) throw new Error();
      urls.add(url);
    } catch (error) {
      if (error instanceof ExampleDomainError) throw error;
      throw new Error("URL Production tidak valid pada baris " + (index + 1) + ". Gunakan satu URL HTTP atau HTTPS publik per baris.");
    }
    if (urls.size > maxUrls) throw new Error("Draf melebihi batas 1.000 URL unik.");
  }
  if (!urls.size) throw new Error("Masukkan minimal satu URL publik.");
  return [...urls];
}

function preview(urls, reason, code, email, evidence, telegramApproval) {
  const messages = [];
  let page = "Draf Netcraft PRODUCTION · " + urls.length + " URL unik";
  for (const [index, url] of urls.entries()) {
    const row = "\n" + (index + 1) + ". " + url;
    if (page.length + row.length > 3900) {
      messages.push(page);
      page = "Draf Netcraft PRODUCTION · lanjutan";
    }
    page += row;
  }
  messages.push(page);
  const ready = urls.length === 1 && (!telegramApproval || evidence);
  return { messages, text: "Alasan untuk daftar URL:\n" + reason + "\n\nGmail pelapor: " + email + (urls.length === 1
    ? telegramApproval ? (evidence ? "\n\nBukti: " + evidence.url + "\nKonfirmasi berarti Anda telah memeriksa bukti untuk URL ini dan menyetujui pengiriman. Bukti berlaku satu jam."
      : "\n\nTambahkan sumber bukti independen dengan /prod_evidence <URL HTTPS>.") : "\n\nSetelah persetujuan eksternal, gunakan tombol atau /prod_confirm " + code
    : "\n\nPengiriman lebih dari satu URL masih terkunci."),
    markup: { inline_keyboard: [...(ready ? [[{
      text: "Konfirmasi Production", callback_data: "netcraft:prod_confirm:" + code
    }]] : []), [{ text: "🔄 Ganti Gmail", callback_data: "netcraft:gmail:pick" },
      { text: "Batalkan", callback_data: "netcraft:prod_cancel" }]] } };
}

export function productionUrl(url) {
  const hostname = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (/(?:^|\.)(?:example\.(?:com|net|org)|example)$/.test(hostname)) {
    throw new ExampleDomainError("Domain contoh tidak dapat digunakan untuk laporan Production");
  }
  if (!["http:", "https:"].includes(url.protocol) || url.username || url.password ||
      (url.port && !["80", "443"].includes(url.port)) || !hostname.includes(".") ||
      /^\d+\.\d+\.\d+\.\d+$/.test(hostname) ||
      /(?:^|\.)(?:invalid|test|localhost|local|internal)$/.test(hostname)) {
    throw new Error("Production requires a real public domain");
  }
  url.hostname = hostname;
  url.hash = "";
  return url.href;
}

export function evidenceSource(value, targets) {
  try {
    if (value.length > 1000 || /\s/.test(value)) return null;
    const source = new URL(productionUrl(new URL(value)));
    if (source.protocol !== "https:") return null;
    const related = targets.some(target => {
      const host = new URL(target).hostname;
      return host === source.hostname || host.endsWith("." + source.hostname) || source.hostname.endsWith("." + host);
    });
    return related ? null : source.href;
  } catch { return null; }
}

export function currentEvidence(evidence, targets, now) {
  return evidence && evidence.at <= now && now - evidence.at < 3600000 && evidenceSource(evidence.url, targets) !== null;
}

export async function approvalDigest({ url, reason, email }) {
  const payload = JSON.stringify(["production-url-reason-gmail-v1", productionUrl(new URL(url)), reason.trim(), email.trim().toLowerCase()]);
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payload));
  return [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
}

function validOperationalApproval(env, digest, target, now) {
  try {
    const approval = JSON.parse(env.NETCRAFT_OPERATIONAL_APPROVAL ?? "null");
    if (!approval || approval.digest !== digest) return false;
    const expiry = Date.parse(approval.expiresAt);
    const evidence = new URL(approval.evidenceUrl);
    return expiry > now && expiry <= now + 3600000 &&
      evidence.protocol === "https:" && productionUrl(evidence) &&
      evidence.hostname !== new URL(target).hostname;
  } catch {
    return false;
  }
}

async function requestNetcraft(path, body) {
  try {
    const response = await fetch(base + path, {
      method: body ? "POST" : "GET",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      redirect: "manual",
      signal: AbortSignal.timeout(10000)
    });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      return { status: response.status };
    }
    return { status: response.status, data: await response.json().catch(() => null),
      retryAfter: response.headers.get("Retry-After") };
  } catch {
    return { status: 0 };
  }
}

function failure(status) {
  return {
    0: "Koneksi gagal atau waktu tunggu habis.",
    400: "Netcraft menolak permintaan atau mendeteksi duplikat.",
    401: "Netcraft meminta autentikasi.",
    403: "Netcraft menolak akses.",
    429: "Netcraft membatasi laju permintaan."
  }[status] ?? "Respons HTTP " + status + " belum membuktikan penerimaan.";
}

function isReceipt(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,128}$/.test(value) && value.toLowerCase() !== sampleUuid;
}

function reportButtons(uuid) {
  return { inline_keyboard: [
    ...(uuid ? [[{ text: "Cek Hasil di Netcraft", url: reportOrigin + "/submission/" + uuid }]] : []),
    ...(!uuid || uuid.length <= 43 ? [[{ text: "Perbarui Status", callback_data: uuid
      ? "netcraft:prod_status:" + uuid : "netcraft:prod_status" }]] : [])
  ] };
}

async function readReport(report) {
  if (!report) return { text: "Belum ada pengajuan Production." };
  const heading = "NETCRAFT PRODUCTION\nWaktu pengiriman UTC: " + report.at;
  if (report.state !== "received") {
    const label = report.state === "rejected" ? "Permintaan ditolak. " + failure(report.http) :
      "Penerimaan belum terkonfirmasi. " + (report.http === undefined ? "" : failure(report.http));
    const http = report.http > 0 ? "\nHTTP pengiriman: " + report.http : "";
    const wait = /^\d{1,8}$/.test(report.retryAfter ?? "") ? "\nRetry-After Netcraft: " + report.retryAfter + " detik." : "";
    return { text: heading + "\n" + label + http + wait + "\nPengiriman ulang dikunci." };
  }
  const path = "/submission/" + report.uuid;
  const [submission, urls] = await Promise.all([
    requestNetcraft(path),
    requestNetcraft(path + "/urls?count=10&url=" + encodeURIComponent(report.url))
  ]);
  const records = Array.isArray(urls.data?.urls) ? urls.data.urls : [];
  const match = urls.status === 200 && records.find(item => item?.url === report.url);
  const state = submission.status === 200 && (submission.data?.pending === 1
    ? states.processing : states[submission.data?.state]);
  return { text: heading + "\nHTTP 200 dan UUID Production diterima." +
    "\nUUID: " + report.uuid +
    "\nStatus pengajuan: " + (state || "Belum terverifikasi") +
    (submission.status !== 200 ? "\nBaca pengajuan: " + failure(submission.status) : "") +
    (urls.status !== 200 ? "\nBaca hasil URL: " + failure(urls.status) : "") +
    "\nURL tercantum: " + (match ? match.url : "Belum terverifikasi") +
    "\nPemeriksaan URL: " + (states[match?.url_state] ?? "Belum terverifikasi") +
    "\nTindakan Netcraft: " + (takedowns[match?.url_takedown_state] ?? "Belum terverifikasi"),
    markup: reportButtons(report.uuid) };
}

export async function processProduction(storage, { adminId, command, argument, reference, prepared }, env) {
  const key = "draft:" + adminId;
  // Only drafts using the current form can match a new external approval.
  const reviewed = command === "confirm" && await storage.get(key);
  const reviewedUrls = reviewed?.urls ?? (reviewed?.url ? [reviewed.url] : []);
  const digest = reviewedUrls.length === 1 && reviewed?.code && reviewed.email
    ? await approvalDigest({ url: reviewedUrls[0], reason: reviewed.reason, email: reviewed.email }) : null;
  const operational = env.NETCRAFT_OPERATIONAL_ENABLED === "true";
  const telegramApproval = operational && env.TELEGRAM_DRAFT_APPROVAL_ENABLED === "true";
  const action = await storage.transaction(async txn => {
    const draft = await txn.get(key);
    const legacy = await txn.get("attempt");
    const report = operational ? null : legacy;
    if (command === "quota") {
      const now = Date.now();
      const since = now - 3600000;
      const attempts = (await txn.get("operational-attempt-times") ?? []).filter(at => at > since).length +
        Number(Date.parse(legacy?.at) > since);
      const backoff = await txn.get("operational-backoff") ?? 0;
      return { text: "Batas Netcraft yang dikonfirmasi: 50 pengajuan per jam. " +
        "Worker: " + attempts + "/" + hourlyLimit + " percobaan dalam satu jam bergulir." +
        (backoff > now ? "\nJeda pengiriman sampai " + new Date(backoff).toISOString() + "." : "") +
        "\nSisa kuota akun dari Netcraft tidak tersedia." };
    }
    if (command === "view") return { text: draft ? "Netcraft · " + (draft.urls ?? [draft.url]).length + " URL · " +
      (draft.reason ? "alasan tersedia" : "menunggu alasan") : "Netcraft · belum ada draf." };
    if (command === "reason-text" && (!draft || ![1, 2].includes(draft.form) || draft.reason || report)) return { ignored: true };
    if (command === "reason-reply" && draft?.reference !== reference) {
      return { text: "Pesan ini merujuk ke draf lama. Gunakan draf terbaru atau /prod_reason." };
    }
    if (command === "status") {
      const latest = argument ? await txn.get("receipt:" + argument) : await txn.get("latest:" + adminId);
      const selected = latest ?? (!argument || legacy?.uuid === argument ? legacy : null);
      return { lookup: true, report: selected?.owner === adminId ? selected : null };
    }
    if (command === "history") {
      const history = await txn.get("history:" + adminId) ?? [];
      const latest = await txn.get("latest:" + adminId);
      const receipts = [latest, ...history, legacy].filter((item, index, all) =>
        item?.owner === adminId && all.findIndex(row => row?.url === item.url && row?.at === item.at) === index);
      return { text: "Riwayat Netcraft Production\n" + (receipts.slice(0, 10).map(item =>
        (item.uuid ?? "Tanpa UUID") + " · " + (item.http ? "HTTP " + item.http : "Penerimaan belum terkonfirmasi") +
        " · " + item.url.slice(0, 240)).join("\n") || "Belum ada pengajuan.") };
    }
    if (command === "gmail") {
      const [operation = "list", value = ""] = argument.trim().split(/\s+/, 2);
      const directory = await gmailDirectory(txn, env);
      const result = await manageGmail(txn, directory, adminId, operation || "list", value, env);
      if (!result.picked || !value || !draft?.reason || ![1, 2].includes(draft.form) || report) return result;
      const email = selectedEmail(directory, adminId);
      const code = crypto.randomUUID();
      await txn.put(key, { ...draft, email, code, gmailRevision: directory.revision ?? 0 });
      if (telegramApproval && !authorizedGmail(env, email)) {
        return { text: "Gmail ini terdaftar tetapi belum diizinkan untuk mengirim laporan Netcraft. Pilih Gmail lain.", markup: gmailMenu };
      }
      return preview(draft.urls ?? [draft.url], draft.reason, code, email, draft.evidence, telegramApproval);
    }
    if (report) return { text: "Satu percobaan Production sudah dicatat. Gunakan /prod_status." };
    if (command === "cancel") {
      if (!draft) return { text: "Belum ada draf Production." };
      await txn.delete(key);
      return { text: "Draf Production dibatalkan." };
    }
    if (command === "report" || command === "prepare") {
      let urls;
      try { urls = parseUrls(argument); }
      catch (error) { return { text: error.message }; }
      const reference = crypto.randomUUID();
      const hold = await brandHold(env, adminId, urls);
      if (hold) return { text: hold };
      if (command === "prepare") {
        if (draft) return { text: "Draf Netcraft masih aktif. Selesaikan atau batalkan dahulu dengan /prod_cancel." };
        const source = evidenceSource(prepared?.evidence ?? "", urls);
        if (urls.length !== 1 || !source || !prepared?.reason || prepared.reason.length > 1200) {
          return { text: "Bukti kandidat Netcraft belum memenuhi syarat." };
        }
        await txn.put(key, { urls, form: 2, reference, reason: prepared.reason,
          evidence: { url: source, at: Date.now() } });
        return manageGmail(txn, await gmailDirectory(txn, env), adminId, "pick", "", env);
      }
      await txn.put(key, { urls, form: 2, reference });
      return { text: "Draf Production dibuat untuk " + urls.length + " URL unik.\n" + reasonPrompt + "\nDraf: " + reference,
        markup: { force_reply: true, input_field_placeholder: "Alasan faktual" } };
    }
    if (!draft) return { text: "Buat draf dengan /prod_report." };
    if (![1, 2].includes(draft.form)) return { text: "Buat ulang draf dengan /prod_report untuk memakai formulir terbaru." };
    const urls = draft.urls ?? [draft.url];
    if (command === "evidence") {
      if (!telegramApproval) return { text: "Formulir diperbarui. Gunakan /prod_reason <alasan faktual>." };
      if (!draft.reason || !draft.email) return { text: "Isi alasan dan pilih Gmail sebelum menambahkan bukti." };
      if (!authorizedGmail(env, draft.email)) return { text: "Pilih Gmail berizin sebelum menambahkan bukti.", markup: gmailMenu };
      const url = evidenceSource(argument, urls);
      if (!url) return { text: "Bukti harus berupa URL HTTPS publik dari sumber yang terpisah dari target." };
      const evidence = { url, at: Date.now() };
      const code = crypto.randomUUID();
      await txn.put(key, { ...draft, evidence, code });
      return preview(urls, draft.reason, code, draft.email, evidence, telegramApproval);
    }
    if (["reason", "reason-text", "reason-reply"].includes(command)) {
      const reason = argument.replace(/^(?:\/prod_reason(?:@GoogleLinkReporter2026_bot)?(?:\s+|$))+/i, "").trim();
      if (!reason || reason.length > 1200) {
        return { text: "Tulis alasan faktual sepanjang 1–1200 karakter." };
      }
      await txn.put(key, { ...draft, reason, code: null, email: null, evidence: null });
      const directory = await gmailDirectory(txn, env);
      return manageGmail(txn, directory, adminId, "pick", "", env);
    }
    if (command !== "confirm") return { text: productionHelp };
    if (urls.length !== 1) return { text: "Pengiriman lebih dari satu URL masih terkunci." };
    if (!draft.code || draft.code !== argument) return { text: "Gunakan kode konfirmasi dari ringkasan draf terbaru." };
    const directory = await gmailDirectory(txn, env);
    const email = selectedEmail(directory, adminId);
    const now = Date.now();
    const approved = telegramApproval ? currentEvidence(draft.evidence, urls, now) : digest && (operational
      ? validOperationalApproval(env, digest, urls[0], now)
      : digest === env.NETCRAFT_PRODUCTION_APPROVED_SHA256);
    if (env.NETCRAFT_PRODUCTION_ENABLED !== "true" || !email || email !== draft.email || !authorizedGmail(env, email) ||
        draft.gmailRevision !== (directory.revision ?? 0) ||
        reviewed?.code !== draft.code || !approved) {
      return { text: "Pengiriman Production masih terkunci. Persetujuan untuk draf dan email tersebut diperlukan." };
    }
    const hold = await brandHold(env, adminId, urls);
    if (hold) return { text: hold };
    const attemptKey = operational ? "operational-url:" + urls[0] : "attempt";
    if (operational) {
      if (legacy?.url === urls[0] || await txn.get(attemptKey)) {
        return { text: "URL ini sudah memiliki percobaan Production. Gunakan /prod_status." };
      }
      const windowStart = now - 3600000;
      const attempts = (await txn.get("operational-attempt-times") ?? []).filter(at => at > windowStart);
      const legacyInWindow = Date.parse(legacy?.at) > windowStart;
      const backoff = await txn.get("operational-backoff") ?? 0;
      if (backoff > now || attempts.length + Number(legacyInWindow) >= hourlyLimit) {
        return { text: "Batas Netcraft aktif. Draf tidak dikirim dan dapat ditinjau kembali setelah batas berakhir." };
      }
      await txn.put("operational-attempt-times", [...attempts, now]);
    }
    // Reserve before the external call. A crash or uncertain response leaves the reservation closed.
    const reserved = { owner: adminId, url: urls[0], state: "sending", at: new Date(now).toISOString(),
      ...(telegramApproval && { evidence: draft.evidence }) };
    await txn.put(attemptKey, reserved);
    if (operational) await txn.put("latest:" + adminId, reserved);
    await txn.delete(key);
    return { submit: { url: urls[0], reason: draft.reason, email }, reserved, attemptKey };
  });
  if (action.lookup) return readReport(action.report);
  if (!action.submit) return action;

  const { url, reason, email } = action.submit;
  const result = await requestNetcraft("/report/urls", {
    email, urls: [{ url, reason }]
  });
  const uuid = result.data?.uuid;
  const received = result.status === 200 && isReceipt(uuid);
  const rejected = [400, 401, 403, 429].includes(result.status);
  const report = { ...action.reserved, state: received ? "received" : rejected ? "rejected" : "unknown",
    http: result.status, ...(result.retryAfter && { retryAfter: result.retryAfter }), ...(received && { uuid }) };
  await storage.transaction(async txn => {
    await txn.put(action.attemptKey, report);
    if (operational) {
      const latestKey = "latest:" + adminId;
      const latest = await txn.get(latestKey);
      if (latest?.at === report.at && latest.url === report.url) await txn.put(latestKey, report);
      if (received) await txn.put("receipt:" + uuid, report);
      const history = await txn.get("history:" + adminId) ?? [];
      await txn.put("history:" + adminId, [report, ...history].slice(0, 10));
      if (result.status === 429) {
        const retryTime = /^\d{1,8}$/.test(result.retryAfter ?? "") ? Date.now() + Number(result.retryAfter) * 1000 :
          Date.parse(result.retryAfter);
        const until = Number.isFinite(retryTime) && retryTime > Date.now() ? retryTime : Date.now() + 3600000;
        await txn.put("operational-backoff", Math.max(await txn.get("operational-backoff") ?? 0, until));
      }
    }
  });
  if (!received) return readReport(report);
  return {
    text: "NETCRAFT PRODUCTION\nPenerimaan pengajuan dikonfirmasi (HTTP " + result.status + ").\nWaktu pengiriman UTC: " + report.at +
      "\nUUID: " + uuid + "\nPilih Perbarui Status untuk memverifikasi catatan URL.",
    markup: reportButtons(uuid),
    group: "NETCRAFT PRODUCTION\nPenerimaan satu pengajuan dikonfirmasi. Klasifikasi URL dan tindakan Netcraft belum diverifikasi."
  };
}
