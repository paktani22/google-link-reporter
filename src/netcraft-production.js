const base = "https://report.netcraft.com/api/v3";
const productionCommands = /^\/prod_(report|evidence|confirm|cancel|status)(?:@GoogleLinkReporter2026_bot)?(?:\s+([\s\S]*))?$/i;
const categories = new Set(["phishing", "phishing kit", "malware", "scam", "fake shop", "web shell"]);
const sampleUuid = "a".repeat(32);
const states = { processing: "Sedang diperiksa", "no threats": "Tidak ditemukan ancaman",
  unavailable: "URL tidak dapat diakses", malicious: "Terdeteksi berbahaya",
  rejected: "Ditolak Netcraft", suspicious: "Mencurigakan" };
const takedowns = { "not injected": "Belum diteruskan", "not started": "Belum dimulai",
  "in progress": "Sedang berlangsung", resolved: "Selesai menurut Netcraft" };

export const productionHelp = "Production admin: /prod_report <URL>, /prod_evidence kategori | alasan | bukti, /prod_confirm <kode>, /prod_cancel, /prod_status.";

export function productionCommand(text) {
  const match = productionCommands.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2]?.trim() ?? "" };
}

export function productionUrl(url) {
  const hostname = url.hostname.toLowerCase().replace(/\.+$/, "");
  if (/(:|^\d+\.\d+\.\d+\.\d+$)/.test(hostname) ||
      /(?:^|\.)(?:example\.(?:com|net|org)|invalid|test|localhost)$/.test(hostname)) {
    throw new Error("Production requires a real public domain");
  }
  url.hostname = hostname;
  url.hash = "";
  return url.href;
}

export async function approvalDigest({ url, category, reason, evidence }) {
  const payload = JSON.stringify([url, category, reason, evidence]);
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(payload));
  return [...new Uint8Array(bytes)].map(value => value.toString(16).padStart(2, "0")).join("");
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
    return { status: response.status, data: await response.json().catch(() => null) };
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
    ...(uuid ? [[{ text: "Cek Hasil di Netcraft", url: base + "/submission/" + uuid }]] : []),
    [{ text: "Perbarui Status", callback_data: "netcraft:prod_status" }]
  ] };
}

async function readReport(report) {
  if (!report) return { text: "Belum ada pengajuan Production." };
  const heading = "NETCRAFT PRODUCTION\nWaktu pengiriman UTC: " + report.at;
  if (report.state !== "received") {
    const label = report.state === "rejected" ? "Permintaan ditolak. " + failure(report.http) :
      "Penerimaan belum terkonfirmasi. " + (report.http === undefined ? "" : failure(report.http));
    return { text: heading + "\n" + label + "\nPengiriman ulang dikunci." };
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
    "\nURL tercantum: " + (match ? match.url : "Belum terverifikasi") +
    "\nPemeriksaan URL: " + (states[match?.url_state] ?? "Belum terverifikasi") +
    "\nTindakan Netcraft: " + (takedowns[match?.url_takedown_state] ?? "Belum terverifikasi"),
    markup: reportButtons(report.uuid) };
}

export async function processProduction(storage, { adminId, command, argument }, env) {
  const key = "draft:" + adminId;
  const email = env.NETCRAFT_PRODUCTION_REPORTER_EMAIL?.trim();
  // The digest binds one externally approved URL, reason, evidence and category.
  const reviewed = command === "confirm" && await storage.get(key);
  const digest = reviewed?.code ? await approvalDigest(reviewed) : null;
  const action = await storage.transaction(async txn => {
    const draft = await txn.get(key);
    const report = await txn.get("attempt");
    if (command === "status") return { lookup: true, report: report?.owner === adminId ? report : null };
    if (report) return { text: "Satu percobaan Production sudah dicatat. Gunakan /prod_status." };
    if (command === "cancel") {
      if (!draft) return { text: "Belum ada draf Production." };
      await txn.delete(key);
      return { text: "Draf Production dibatalkan." };
    }
    if (command === "report") {
      await txn.put(key, { url: argument });
      return { text: "Draf Production dibuat. Gunakan /prod_evidence kategori | alasan | bukti." };
    }
    if (!draft) return { text: "Buat draf dengan /prod_report." };
    if (command === "evidence") {
      const parts = argument.split("|").map(value => value.trim());
      const [category, reason, evidence] = parts;
      if (parts.length !== 3 || !categories.has(category) || !reason || !evidence ||
          reason.length > 1200 || evidence.length > 1600) {
        return { text: "Gunakan kategori phishing, phishing kit, malware, scam, fake shop atau web shell, lalu alasan dan sumber bukti yang faktual." };
      }
      const code = crypto.randomUUID();
      await txn.put(key, { ...draft, category, reason, evidence, code });
      return { text: "Draf Netcraft PRODUCTION\nURL: " + draft.url
        + "\nKategori: " + category + "\nAlasan: " + reason + "\nBukti: " + evidence
        + "\nKonfirmasi setelah persetujuan: /prod_confirm " + code };
    }
    if (!draft.code || draft.code !== argument) return { text: "Gunakan kode konfirmasi dari ringkasan draf terbaru." };
    if (env.NETCRAFT_PRODUCTION_ENABLED !== "true" || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
        reviewed?.code !== draft.code || !digest || digest !== env.NETCRAFT_PRODUCTION_APPROVED_SHA256) {
      return { text: "Pengiriman Production masih terkunci. Persetujuan untuk draf dan email tersebut diperlukan." };
    }
    // Reserve before the external call. A crash or uncertain response leaves the reservation closed.
    const reserved = { owner: adminId, url: draft.url, state: "sending", at: new Date().toISOString() };
    await txn.put("attempt", reserved);
    await txn.delete(key);
    return { submit: draft, reserved };
  });
  if (action.lookup) return readReport(action.report);
  if (!action.submit) return action;

  const { url, category, reason, evidence } = action.submit;
  const result = await requestNetcraft("/report/urls", {
    email, urls: [{ url, reason: "Category: " + category + "\n" + reason + "\nEvidence: " + evidence }]
  });
  const uuid = result.data?.uuid;
  const received = result.status === 200 && isReceipt(uuid);
  const rejected = [400, 401, 403, 429].includes(result.status);
  const report = { ...action.reserved, state: received ? "received" : rejected ? "rejected" : "unknown",
    http: result.status, ...(received && { uuid }) };
  await storage.put("attempt", report);
  if (!received) return readReport(report);
  return {
    text: "NETCRAFT PRODUCTION\nPenerimaan pengajuan dikonfirmasi.\nWaktu pengiriman UTC: " + report.at +
      "\nUUID: " + uuid + "\nPilih Perbarui Status untuk memverifikasi catatan URL.",
    markup: reportButtons(uuid),
    group: "NETCRAFT PRODUCTION\nPenerimaan satu pengajuan dikonfirmasi. Klasifikasi URL dan tindakan Netcraft belum diverifikasi."
  };
}
