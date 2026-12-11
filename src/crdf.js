import { currentEvidence, evidenceSource, productionUrl } from "./netcraft-production.js";
import { brandHold } from "./brand-protection.js";

const base = "https://threatcenter.crdf.fr/api/v2/submissions";
const commands = /^\/crdf_(report|add|evidence|confirm|cancel|status|history|quota)(?:@GoogleLinkReporter2026_bot)?(?:\s+([\s\S]*))?$/i;
const referencePattern = /^[A-Za-z0-9]{1,80}$/;
const codePattern = /^[0-9a-f-]{36}$/;
export const crdfHelp = "CRDF admin: /crdf_report <URL per baris>, /crdf_add <URL per baris>, /crdf_cancel, /crdf_status, /crdf_history, /crdf_quota. Maksimum 250 URL unik. CRDF menerima URL tanpa alasan, kategori, atau email.";

export function crdfCommand(text) {
  const match = commands.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2]?.trim() ?? "" };
}

export function crdfCallback(data) {
  const status = /^crdf:status:([A-Za-z0-9]{1,48})(?::([1-9]\d{0,2}))?$/.exec(data);
  if (status) return "/crdf_status " + status[1] + (status[2] ? " " + status[2] : "");
  const action = /^crdf:(status|history|quota|cancel)$/.exec(data);
  if (action) return "/crdf_" + action[1];
  const match = /^crdf:confirm:([0-9a-f-]{36})$/.exec(data);
  return match ? "/crdf_confirm " + match[1] : null;
}

async function request(storage, env, path, post) {
  const now = Date.now();
  const admitted = await storage.transaction(async txn => {
    const backoff = await txn.get("provider-backoff") ?? 0;
    const recent = (await txn.get("request-times") ?? []).filter(at => at > now - 86400000);
    const minute = recent.filter(at => at > now - 60000);
    const next = Math.max(backoff, recent.length >= 200 ? recent[0] + 86400000 : 0,
      minute.length >= 2 ? minute[0] + 60000 : 0);
    if (next > now) return Math.ceil((next - now) / 1000);
    await txn.put("request-times", [...recent, now]);
    return 0;
  });
  if (admitted) return { http: 429, retryAfter: String(admitted), localLimit: true };
  try {
    const metadata = path === "quota";
    const response = await fetch(metadata ? "https://threatcenter.crdf.fr/api/v1/info_key.json" : base + path, {
      method: post || metadata ? "POST" : "GET",
      headers: { Authorization: "Bearer " + env.CRDF_API_KEY,
        ...((post || metadata) && { "Content-Type": "application/json" }),
        ...(post && { "Idempotency-Key": post.id }) },
      ...(post || metadata ? { body: JSON.stringify(metadata ? { method: "info_key" } : { urls: post.urls }) } : {}),
      redirect: "manual", signal: AbortSignal.timeout(10000)
    });
    const retryAfter = response.headers.get("Retry-After");
    if (response.status === 429 || (response.status === 503 && retryAfter)) {
      const seconds = /^\d{1,8}$/.test(retryAfter) ? Number(retryAfter) : (Date.parse(retryAfter) - Date.now()) / 1000;
      const until = Date.now() + (seconds > 0 ? seconds : 3600) * 1000;
      await storage.transaction(async txn => {
        await txn.put("provider-backoff", Math.max(await txn.get("provider-backoff") ?? 0, until));
      });
    }
    return { http: response.status, data: await response.json().catch(() => null), retryAfter };
  } catch {
    return { http: 0 };
  }
}

function failure(result) {
  if (result.localLimit) return "Batas lokal CRDF aktif. Tunggu " + result.retryAfter + " detik.";
  if (result.http === 0) return "Koneksi atau batas waktu gagal.";
  const detail = { 401: "Autentikasi ditolak", 403: "Akses ditolak", 404: "Referensi tidak ditemukan",
    409: "Konflik pengajuan", 429: "Batas laju CRDF tercapai", 503: "Antrean CRDF belum tersedia" };
  const retryAfter = /^\d{1,8}$/.test(result.retryAfter ?? "") ? " Tunggu " + result.retryAfter + " detik sebelum membaca ulang." : "";
  return "HTTP " + result.http + (detail[result.http] ? " — " + detail[result.http] : "") + "." + retryAfter;
}

async function readStatus(storage, env, receipt, requestedPage = 1) {
  if (!receipt) return { text: "Belum ada pengajuan CRDF." };
  if (!receipt.ref) return { text: "Penerimaan CRDF belum terkonfirmasi. " + failure(receipt) + " Pengiriman ulang dikunci." };
  if (!env.CRDF_API_KEY) return { text: "Key CRDF belum tersedia untuk membaca status." };
  const result = await request(storage, env, "/" + receipt.ref);
  const data = result.data?.data;
  if (result.http !== 200 || result.data?.error !== false || data?.ref !== receipt.ref) {
    return { text: "Status CRDF belum terverifikasi. " + failure(result) };
  }
  const urls = receipt.urls ?? [receipt.url];
  const items = new Map((Array.isArray(data.urls_arr) ? data.urls_arr : [])
    .filter(item => typeof item?.url === "string").map(item => [item.url, item]));
  const listed = new Set(Array.isArray(data.urls) ? data.urls : []);
  const matches = urls.filter(url => items.has(url) || listed.has(url)).length;
  const states = { wait: "Dalam antrean", pending: "Menunggu", accepted: "Diterima untuk pemrosesan",
    rejected: "Ditolak", error: "Gagal diproses" };
  const verdicts = { whitelisted: "Dalam daftar izin", malicious: "Berbahaya", suspicious: "Mencurigakan",
    clean: "Bersih", deleted: "Dihapus", nothing: "Belum ada putusan", pending: "Belum ada putusan" };
  const keyboard = [];
  try {
    const link = new URL(data.report_url ?? receipt.reportUrl);
    if (link.origin === "https://threatcenter.crdf.fr" && link.pathname === "/submit_url.php" &&
        link.searchParams.get("ref") === receipt.ref) keyboard.unshift([{ text: "Buka Hasil CRDF", url: link.href }]);
  } catch { /* A status receipt can be useful without a browser link. */ }
  const heading = "CRDF PRODUCTION · HTTP 200\nReferensi: " + receipt.ref +
    "\nPengajuan: " + (data.state === true ? "Pemrosesan selesai" : data.state === false ? "Belum selesai" : "Belum diketahui") +
    "\nURL tercantum: " + matches + "/" + urls.length;
  const lines = urls.map((url, index) => {
    if (!items.has(url) && !listed.has(url)) return (index + 1) + ". " + url + "\nURL belum terverifikasi pada respons CRDF.";
    const item = items.get(url);
    return (index + 1) + ". " + url +
      "\nStatus URL: " + (Object.hasOwn(states, item?.state) ? states[item.state] : "Belum diketahui") +
      "\nPutusan: " + (Object.hasOwn(verdicts, item?.verdict) ? verdicts[item.verdict] : "Belum diketahui");
  });
  const pages = [];
  let page = "";
  for (const line of lines) {
    if (page.length + line.length + 2 > 3400) {
      pages.push(page);
      page = "";
    }
    page += "\n\n" + line;
  }
  pages.push(page);
  if (requestedPage > pages.length) return { text: "Halaman tidak tersedia. Total halaman status CRDF: " + pages.length + "." };
  const prefix = "crdf:status:" + receipt.ref + ":";
  if (receipt.ref.length <= 48) {
    if (pages.length > 1) {
      const navigation = [];
      if (requestedPage > 1) navigation.push({ text: "Sebelumnya", callback_data: prefix + (requestedPage - 1) });
      if (requestedPage < pages.length) navigation.push({ text: "Berikutnya", callback_data: prefix + (requestedPage + 1) });
      keyboard.push(navigation);
    }
    keyboard.push([{ text: "Perbarui Status CRDF", callback_data: prefix + requestedPage }]);
  }
  return { text: heading + (pages.length > 1 ? "\nHalaman " + requestedPage + "/" + pages.length +
    "\n/crdf_status " + receipt.ref + " <halaman>" : "") + pages[requestedPage - 1],
    ...(keyboard.length && { markup: { inline_keyboard: keyboard } }) };
}

export async function crdfApprovalDigest(url) {
  const value = Array.isArray(url) ? (url.length === 1 ? url[0] : JSON.stringify([...url].sort())) : url;
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("crdf-v2:" + value));
  return [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
}

function draftPreview(urls, code, telegramApproval, evidence) {
  const messages = [];
  let page = "Draf CRDF Production · " + urls.length + " URL unik";
  for (const [index, url] of urls.entries()) {
    const row = "\n" + (index + 1) + ". " + url;
    if (page.length + row.length > 3900) {
      messages.push(page);
      page = "Draf CRDF Production · lanjutan";
    }
    page += row;
  }
  messages.push(page);
  return { messages, text: telegramApproval ? (evidence ? "Bukti: " + evidence.url +
    "\nKonfirmasi berarti Anda telah memeriksa bukti untuk seluruh daftar dan menyetujui pengiriman. Bukti berlaku satu jam."
    : "Tambahkan sumber bukti untuk seluruh daftar dengan /crdf_evidence <URL HTTPS>.") :
    "Konfirmasi hanya setelah persetujuan atas daftar URL ini.",
    markup: { inline_keyboard: [[...(!telegramApproval || evidence ? [{ text: "Konfirmasi CRDF", callback_data: "crdf:confirm:" + code }] : []),
      { text: "Batalkan", callback_data: "crdf:cancel" }]] } };
}

function externallyApproved(env, digest, urls, now) {
  if (env.CRDF_OPERATIONAL_ENABLED !== "true") return digest === env.CRDF_APPROVED_SHA256;
  try {
    const approval = JSON.parse(env.CRDF_OPERATIONAL_APPROVAL ?? "null");
    if (approval?.digest !== digest) return false;
    const expiry = Date.parse(approval.expiresAt);
    const evidence = new URL(approval.evidenceUrl);
    return expiry > now && expiry <= now + 3600000 && evidence.protocol === "https:" &&
      productionUrl(evidence) && urls.every(url => new URL(url).hostname !== evidence.hostname);
  } catch { return false; }
}

export async function processCrdf(storage, { adminId, command, argument, prepared }, env) {
  const draftKey = "draft:" + adminId;
  const telegramApproval = env.CRDF_OPERATIONAL_ENABLED === "true" && env.TELEGRAM_DRAFT_APPROVAL_ENABLED === "true";
  let prior;
  try {
    const configured = JSON.parse(env.CRDF_VERIFIED_TEST_RECEIPT ?? "null");
    if (referencePattern.test(configured?.ref ?? "") && typeof configured.url === "string") prior = configured;
  } catch { /* Ignore invalid optional receipt configuration. */ }
  if (command === "status") {
    const latest = await storage.get("latest:" + adminId);
    if (!argument) return readStatus(storage, env, latest ?? prior);
    const parsed = /^([A-Za-z0-9]{1,80})(?:\s+([1-9]\d{0,2}))?$/.exec(argument);
    if (!parsed) return { text: "Gunakan /crdf_status [referensi] [halaman]." };
    const history = await storage.get("history:" + adminId) ?? [];
    const selected = [latest, ...history, prior].find(receipt => receipt?.ref === parsed[1]);
    return selected ? readStatus(storage, env, selected, Number(parsed[2] ?? 1)) : { text: "Referensi tidak ditemukan di riwayat CRDF." };
  }
  if (command === "history") {
    const history = await storage.get("history:" + adminId) ?? [];
    const lines = [...history, ...(prior ? [{ ...prior, http: 202 }] : [])].map(receipt =>
      (receipt.ref ?? "Tanpa referensi") + " · " + (receipt.urls?.length ?? 1) + " URL · " +
      (receipt.http ? "HTTP " + receipt.http : "Penerimaan belum terkonfirmasi"));
    return { text: "Riwayat CRDF\n" + (lines.join("\n") || "Belum ada pengajuan.") };
  }
  if (command === "quota") {
    if (!env.CRDF_API_KEY) return { text: "Key CRDF belum tersedia untuk membaca kuota." };
    const result = await request(storage, env, "quota");
    const windows = result.data?.data?.usage_windows;
    const present = window => Number.isSafeInteger(window?.remaining) && Number.isSafeInteger(window?.limit) &&
      window.remaining >= 0 && window.remaining <= window.limit;
    if (result.http !== 200 || result.data?.error !== false || !present(windows?.minute) || !present(windows?.day)) {
      return { text: "Kuota CRDF belum terverifikasi. " + failure(result) };
    }
    return { text: "Kuota CRDF dari API resmi\nMenit: " + (windows.minute?.remaining ?? "?") + "/" +
      (windows.minute?.limit ?? "?") + "\nHari: " + (windows.day?.remaining ?? "?") + "/" + (windows.day?.limit ?? "?") };
  }
  if (command === "view") {
    const draft = await storage.get(draftKey);
    return { text: draft ? "CRDF · " + (draft.urls ?? [draft.url]).length + " URL" : "CRDF · belum ada draf." };
  }
  const approvedDraft = command === "confirm" && codePattern.test(argument) ? await storage.get(draftKey) : null;
  const approvedUrls = approvedDraft?.urls ?? (approvedDraft?.url ? [approvedDraft.url] : []);
  const approvedDigest = approvedUrls.length ? await crdfApprovalDigest(approvedUrls) : null;
  const perUrl = await Promise.all(approvedUrls.map(async url => "url:" + await crdfApprovalDigest(url)));
  const action = await storage.transaction(async txn => {
    if (command === "cancel") {
      await txn.delete(draftKey);
      return { text: "Draf CRDF dibatalkan." };
    }
    if (command === "report" || command === "add" || command === "prepare") {
      const existing = command === "add" ? await txn.get(draftKey) : null;
      if (command === "add" && !existing) return { text: "Buat draf dahulu dengan /crdf_report." };
      const urls = new Set(existing?.urls ?? (existing?.url ? [existing.url] : []));
      const lines = argument.split(/\r?\n/);
      for (const [index, line] of lines.entries()) {
        const entry = line.trim();
        if (!entry) continue;
        try {
          if (entry.length > 1200 || /\s/.test(entry) || !/^https?:\/\//i.test(entry)) throw new Error();
          const url = productionUrl(new URL(entry));
          if (url.length > 1200) throw new Error();
          urls.add(url);
        } catch { return { text: "URL CRDF tidak valid pada baris " + (index + 1) + "." }; }
        if (urls.size > 250) return { text: "Batas CRDF adalah 250 URL unik per pengajuan." };
      }
      if (!argument.trim() || !urls.size) return { text: "Masukkan minimal satu URL HTTP(S) publik." };
      const code = crypto.randomUUID();
      const hold = await brandHold(env, adminId, [...urls]);
      if (hold) return { text: hold };
      if (command === "prepare") {
        if (await txn.get(draftKey)) return { text: "Draf CRDF masih aktif. Selesaikan atau batalkan dahulu dengan /crdf_cancel." };
        const source = evidenceSource(prepared?.evidence ?? "", [...urls]);
        if (!source) return { text: "Bukti kandidat CRDF belum memenuhi syarat." };
        const evidence = { url: source, at: Date.now() };
        await txn.put(draftKey, { urls: [...urls], code, evidence });
        return draftPreview([...urls], code, telegramApproval, evidence);
      }
      await txn.put(draftKey, { urls: [...urls], code });
      return draftPreview([...urls], code, telegramApproval);
    }
    const draft = await txn.get(draftKey);
    if (command === "evidence" && telegramApproval && draft) {
      const urls = draft.urls ?? [draft.url];
      const url = evidenceSource(argument, urls);
      if (!url) return { text: "Bukti harus berupa URL HTTPS publik dari sumber yang terpisah dari target." };
      const evidence = { url, at: Date.now() };
      const code = crypto.randomUUID();
      await txn.put(draftKey, { ...draft, evidence, code });
      return draftPreview(urls, code, telegramApproval, evidence);
    }
    if (command !== "confirm" || !draft || argument !== draft.code || approvedDraft?.code !== draft.code) {
      return { text: "Gunakan tombol konfirmasi draf CRDF terbaru." };
    }
    const id = "crdf:" + approvedDigest;
    if (approvedUrls.includes(prior?.url) || await txn.get(id) || (await Promise.all(perUrl.map(key => txn.get(key)))).some(Boolean)) {
      return { text: "Percobaan untuk setidaknya satu URL ini sudah tercatat. Gunakan /crdf_status." };
    }
    if (env.CRDF_PRODUCTION_ENABLED !== "true" || !env.CRDF_API_KEY ||
        !approvedDigest || !(telegramApproval ? currentEvidence(draft.evidence, approvedUrls, Date.now()) :
          externallyApproved(env, approvedDigest, approvedUrls, Date.now()))) {
      return { text: "Pengiriman CRDF masih terkunci." };
    }
    const hold = await brandHold(env, adminId, approvedUrls);
    if (hold) return { text: hold };
    const attempt = { urls: approvedUrls, http: 0, startedAt: new Date().toISOString(), attemptId: id,
      ...(telegramApproval && { evidence: draft.evidence, owner: adminId }) };
    await txn.put(id, attempt);
    for (const key of perUrl) await txn.put(key, id);
    await txn.put("latest:" + adminId, attempt);
    await txn.delete(draftKey);
    return { post: { urls: approvedUrls, id }, attempt };
  });
  if (!action.post) return action;
  const result = await request(storage, env, "", action.post);
  const data = result.data?.data;
  const ref = [200, 202].includes(result.http) && result.data?.error === false &&
    referencePattern.test(data?.ref ?? "") ? data.ref : undefined;
  const receipt = { ...action.attempt, http: result.http, retryAfter: result.retryAfter, ref,
    reportUrl: ref ? data.report_url : undefined };
  await storage.transaction(async txn => {
    if (result.localLimit) {
      await txn.delete(action.post.id);
      for (const key of perUrl) await txn.delete(key);
      const replacement = await txn.get(draftKey);
      if (!replacement) await txn.put(draftKey, approvedDraft);
      if ((await txn.get("latest:" + adminId))?.attemptId === action.post.id) {
        const history = await txn.get("history:" + adminId) ?? [];
        if (history.length) await txn.put("latest:" + adminId, history[0]);
        else await txn.delete("latest:" + adminId);
      }
      return;
    }
    await txn.put(action.post.id, receipt);
    const history = await txn.get("history:" + adminId) ?? [];
    if ((await txn.get("latest:" + adminId))?.attemptId === action.post.id) {
      await txn.put("latest:" + adminId, receipt);
    }
    await txn.put("history:" + adminId, [receipt, ...history]
      .sort((left, right) => Date.parse(right.startedAt) - Date.parse(left.startedAt)).slice(0, 10));
  });
  if (result.localLimit) return { text: failure(result) + " Draf dapat dikonfirmasi kembali secara manual." };
  return ref ? { text: "CRDF menerima pengajuan · HTTP " + result.http + "\nReferensi: " + ref,
    markup: { inline_keyboard: [[{ text: "Cek Status CRDF", callback_data: "crdf:status" }]] } }
    : { text: "Penerimaan CRDF belum terkonfirmasi. " + failure(result) + " Pengiriman ulang dikunci." };
}
