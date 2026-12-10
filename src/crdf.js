import { productionUrl } from "./netcraft-production.js";

const base = "https://threatcenter.crdf.fr/api/v2/submissions";
const commands = /^\/crdf_(report|confirm|cancel|status)(?:@GoogleLinkReporter2026_bot)?(?:\s+([\s\S]*))?$/i;
const referencePattern = /^[A-Za-z0-9]{1,80}$/;
const codePattern = /^[0-9a-f-]{36}$/;
export const crdfHelp = "CRDF admin: /crdf_report <satu URL>, /crdf_cancel, /crdf_status. CRDF menerima URL tanpa kolom alasan, kategori, atau email.";

export function crdfCommand(text) {
  const match = commands.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2]?.trim() ?? "" };
}

export function crdfCallback(data) {
  if (data === "crdf:status") return "/crdf_status";
  const match = /^crdf:confirm:([0-9a-f-]{36})$/.exec(data);
  return match ? "/crdf_confirm " + match[1] : null;
}

async function request(env, path, post) {
  try {
    const response = await fetch(base + path, {
      method: post ? "POST" : "GET",
      headers: { Authorization: "Bearer " + env.CRDF_API_KEY,
        ...(post && { "Content-Type": "application/json", "Idempotency-Key": post.id }) },
      ...(post && { body: JSON.stringify({ urls: [post.url] }) }),
      redirect: "manual", signal: AbortSignal.timeout(10000)
    });
    return { http: response.status, data: await response.json().catch(() => null),
      retryAfter: response.headers.get("Retry-After") };
  } catch {
    return { http: 0 };
  }
}

function failure(result) {
  if (result.http === 0) return "Koneksi atau batas waktu gagal.";
  const detail = { 401: "Autentikasi ditolak", 403: "Akses ditolak", 404: "Referensi tidak ditemukan",
    409: "Konflik pengajuan", 429: "Batas laju CRDF tercapai", 503: "Antrean CRDF belum tersedia" };
  const retryAfter = /^\d{1,8}$/.test(result.retryAfter ?? "") ? " Tunggu " + result.retryAfter + " detik sebelum membaca ulang." : "";
  return "HTTP " + result.http + (detail[result.http] ? " — " + detail[result.http] : "") + "." + retryAfter;
}

async function readStatus(env, receipt) {
  if (!receipt) return { text: "Belum ada pengajuan CRDF." };
  if (!receipt.ref) return { text: "Penerimaan CRDF belum terkonfirmasi. " + failure(receipt) + " Pengiriman ulang dikunci." };
  if (!env.CRDF_API_KEY) return { text: "Key CRDF belum tersedia untuk membaca status." };
  const result = await request(env, "/" + receipt.ref);
  const data = result.data?.data;
  if (result.http !== 200 || result.data?.error !== false || data?.ref !== receipt.ref) {
    return { text: "Status CRDF belum terverifikasi. " + failure(result) };
  }
  const item = data.urls_arr?.find?.(row => row?.url === receipt.url);
  const matches = item || data.urls?.includes?.(receipt.url);
  const states = { wait: "Dalam antrean", pending: "Menunggu", accepted: "Diterima untuk pemrosesan",
    rejected: "Ditolak", error: "Gagal diproses" };
  const verdicts = { whitelisted: "Dalam daftar izin", malicious: "Berbahaya", suspicious: "Mencurigakan",
    clean: "Bersih", deleted: "Dihapus", nothing: "Belum ada putusan" };
  const keyboard = [[{ text: "Perbarui Status CRDF", callback_data: "crdf:status" }]];
  try {
    const link = new URL(data.report_url ?? receipt.reportUrl);
    if (link.origin === "https://threatcenter.crdf.fr" && link.pathname === "/submit_url.php" &&
        link.searchParams.get("ref") === receipt.ref) keyboard.unshift([{ text: "Buka Hasil CRDF", url: link.href }]);
  } catch { /* A status receipt can be useful without a browser link. */ }
  return { text: "CRDF PRODUCTION · HTTP 200\nReferensi: " + receipt.ref +
    "\nPengajuan: " + (data.state === true ? "Pemrosesan selesai" : data.state === false ? "Belum selesai" : "Belum diketahui") +
    "\nURL tercantum: " + (matches ? receipt.url : "Belum terverifikasi") +
    "\nStatus URL: " + (Object.hasOwn(states, item?.state) ? states[item.state] : "Belum diketahui") +
    "\nPutusan: " + (Object.hasOwn(verdicts, item?.verdict) ? verdicts[item.verdict] : "Belum diketahui"),
    markup: { inline_keyboard: keyboard } };
}

export async function crdfApprovalDigest(url) {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("crdf-v2:" + url));
  return [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
}

export async function processCrdf(storage, { adminId, command, argument }, env) {
  const draftKey = "draft:" + adminId;
  let prior;
  try {
    const configured = JSON.parse(env.CRDF_VERIFIED_TEST_RECEIPT ?? "null");
    if (referencePattern.test(configured?.ref ?? "") && typeof configured.url === "string") prior = configured;
  } catch { /* Ignore invalid optional receipt configuration. */ }
  if (command === "status") return readStatus(env, await storage.get("latest:" + adminId) ?? prior);
  const approvedDraft = command === "confirm" && codePattern.test(argument) ? await storage.get(draftKey) : null;
  const approvedDigest = approvedDraft ? await crdfApprovalDigest(approvedDraft.url) : null;
  const action = await storage.transaction(async txn => {
    if (command === "cancel") {
      await txn.delete(draftKey);
      return { text: "Draf CRDF dibatalkan." };
    }
    if (command === "report") {
      let url;
      try {
        if (argument.length > 1200 || /\s/.test(argument) || !/^https?:\/\//i.test(argument)) throw new Error();
        url = productionUrl(new URL(argument));
        if (url.length > 1200) throw new Error();
      } catch { return { text: "Masukkan satu URL HTTP(S) publik yang valid untuk CRDF." }; }
      const code = crypto.randomUUID();
      await txn.put(draftKey, { url, code });
      return { text: "Draf CRDF Production\n" + url + "\nKonfirmasi hanya setelah persetujuan atas URL yang sama.",
        markup: { inline_keyboard: [[{ text: "Konfirmasi CRDF", callback_data: "crdf:confirm:" + code }]] } };
    }
    const draft = await txn.get(draftKey);
    if (command !== "confirm" || !draft || argument !== draft.code || approvedDraft?.code !== draft.code) {
      return { text: "Gunakan tombol konfirmasi draf CRDF terbaru." };
    }
    const id = "crdf:" + approvedDigest;
    if (draft.url === prior?.url || await txn.get(id)) return { text: "Percobaan untuk URL ini sudah tercatat. Gunakan /crdf_status." };
    if (env.CRDF_PRODUCTION_ENABLED !== "true" || !env.CRDF_API_KEY ||
        !approvedDigest || approvedDigest !== env.CRDF_APPROVED_SHA256) return { text: "Pengiriman CRDF masih terkunci." };
    const attempt = { url: draft.url, http: 0, startedAt: new Date().toISOString() };
    await txn.put(id, attempt);
    await txn.put("latest:" + adminId, attempt);
    await txn.delete(draftKey);
    return { post: { url: draft.url, id }, attempt };
  });
  if (!action.post) return action;
  const result = await request(env, "", action.post);
  const data = result.data?.data;
  const ref = [200, 202].includes(result.http) && result.data?.error === false &&
    referencePattern.test(data?.ref ?? "") ? data.ref : undefined;
  const receipt = { ...action.attempt, http: result.http, retryAfter: result.retryAfter, ref,
    reportUrl: ref ? data.report_url : undefined };
  await storage.transaction(async txn => {
    await txn.put(action.post.id, receipt);
    await txn.put("latest:" + adminId, receipt);
  });
  return ref ? { text: "CRDF menerima pengajuan · HTTP " + result.http + "\nReferensi: " + ref,
    markup: { inline_keyboard: [[{ text: "Cek Status CRDF", callback_data: "crdf:status" }]] } }
    : { text: "Penerimaan CRDF belum terkonfirmasi. " + failure(result) + " Pengiriman ulang dikunci." };
}
