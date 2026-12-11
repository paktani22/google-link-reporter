import { processBrand, registry } from "./brand-protection.js";
import { productionUrl } from "./netcraft-production.js";
import { checkGoogle } from "./safe-browsing.js";

const archive = "https://urlscan.io";
const scanId = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
const week = 7 * 86400000;
const historyKey = "analysis:history";
const resultsKey = "analysis:results";
const lockKey = "analysis:lock";
const quotaKey = "analysis:quota";

export const analysisMenu = { inline_keyboard: [
  [{ text: "🔍 Cari & Analisis Situs", callback_data: "threat:scan" }, { text: "🚨 Phishing Terdeteksi", callback_data: "threat:phish" }],
  [{ text: "🔗 Cek URL", callback_data: "threat:check" }, { text: "⚠️ Situs Mencurigakan", callback_data: "threat:suspicious" }],
  [{ text: "📊 Hasil Analisis", callback_data: "threat:results" }, { text: "📥 Kandidat Laporan", callback_data: "threat:candidates" }],
  [{ text: "📝 Draft Laporan", callback_data: "threat:drafts" }, { text: "📁 Riwayat Pemeriksaan", callback_data: "threat:history" }],
  [{ text: "📈 Kuota API", callback_data: "threat:quota" }, { text: "⚙️ Pengaturan", callback_data: "threat:settings" }],
  [{ text: "Kembali", callback_data: "menu:home" }]
] };

export function analysisCallback(value) {
  const match = /^threat:(scan|phish|history|results|candidates|suspicious|check|quota|settings|drafts|home)$/.exec(value);
  if (match) return "/threat_" + match[1];
  const item = /^threat:(detail|proof|refresh|remove|draft|netcraft|crdf|spamhaus):([a-f0-9-]{36})$/i.exec(value);
  return item ? "/threat_" + item[1] + " " + item[2] : null;
}

export function analysisCommand(text) {
  const match = /^\/threat_(scan|phish|history|results|candidates|suspicious|check|quota|settings|drafts|home|detail|proof|refresh|remove|draft|netcraft|crdf|spamhaus)(?:@GoogleLinkReporter2026_bot)?(?:\s+(\S+))?$/i.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2] ?? "" };
}

function canonical(value) {
  try {
    if (value.length > 1200) return null;
    const url = new URL(value);
    const sensitiveParameters = /^(?:access[-_]?token|api[-_]?key|auth(?:orization)?|client[-_]?secret|credential|id[-_]?token|jwt|otp|pass(?:word|wd)|refresh[-_]?token|session(?:id)?|signature|token|x-amz-.+)$/i;
    if ([...url.searchParams.keys()].some(name => sensitiveParameters.test(name))) return null;
    return productionUrl(url);
  } catch { return null; }
}

function matchingNames(value, names) {
  const host = new URL(value).hostname.replace(/[^a-z0-9]/g, "");
  return names.filter(name => host.includes(name.toLowerCase().replaceAll("-", "")));
}

function proofLink(id) {
  return archive + "/result/" + id + "/";
}

function fresh(item, now) {
  return Number.isFinite(item.date) && item.date <= now && now - item.date <= week;
}

function rateHeaders(response) {
  const keys = ["scope", "limit", "remaining", "reset"];
  return Object.fromEntries(keys.map(key => [key, response.headers.get("X-Rate-Limit-" + key)]));
}

async function readArchive(env, pathname, deadline) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) return { http: 0 };
  try {
    const response = await fetch(archive + pathname, {
      headers: { "API-Key": env.URLSCAN_API_KEY },
      redirect: "error", signal: AbortSignal.timeout(Math.min(remaining, 4500))
    });
    return { http: response.status, rate: rateHeaders(response), retry: response.headers.get("Retry-After"),
      data: response.ok ? await response.json() : null };
  } catch { return { http: 0 }; }
}

function profile(details, id, expected, state, now) {
  const submitted = canonical(details?.task?.url);
  const url = canonical(details?.page?.url);
  const date = Date.parse(details?.task?.time);
  if (details?.task?.visibility !== "public" || !url || !submitted || (expected && url !== expected) ||
      !Number.isFinite(date) || date > now || now - date > week) return null;
  const brands = [...new Set([...matchingNames(url, state.names), ...matchingNames(submitted, state.names)])];
  const verdict = details.verdicts?.urlscan;
  const categories = Array.isArray(verdict?.categories) ? verdict.categories.map(x => String(x).toLowerCase()) : [];
  const detected = verdict?.malicious === true && (categories.includes("phishing") ? "phishing" :
    categories.includes("malware") ? "malware" : categories.includes("scam") ? "scam" : null);
  const externalRedirect = new URL(url).hostname !== new URL(submitted).hostname;
  const reason = detected ? "Verdik resmi URLScan " + detected + " pada URL akhir arsip." :
    externalRedirect ? "Arsip menunjukkan pengalihan ke host lain. Perlu tinjauan." :
      "Arsip tersedia. Belum ada putusan spesifik URLScan untuk phishing, scam, atau malware.";
  return { id, url, submitted, brands, date, reason, detected,
    signal: detected === "phishing" ? "🚨 Phishing Terdeteksi" : detected === "malware" ? "🦠 Malware Terdeteksi" :
        detected === "scam" ? "🚫 Scam Terdeteksi" : externalRedirect ? "⚠️ Situs Mencurigakan" : "❔ Belum Terverifikasi",
    screenshot: Boolean(typeof details.task.screenshotURL === "string" &&
      details.task.screenshotURL === archive + "/screenshots/" + id + ".png") };
}

function itemButtons(item) {
  const action = (text, name) => ({ text, callback_data: "threat:" + name + ":" + item.id });
  return { inline_keyboard: [[action("Lihat Bukti", "proof"), action("Cek Ulang", "refresh")],
    ...(item.detected && !item.official ? [[action("Buat Draft Laporan", "draft")]] : []),
    [action("Keluarkan dari Daftar", "remove"), { text: "Kembali", callback_data: "threat:results" }]] };
}

const mutedUrl = value => value.replace(/^http/, "hxxp").replaceAll(".", "[.]");

function currentOwnership(item, state, now) {
  const host = new URL(item.url).hostname;
  const official = state.domains.find(entry => host === entry.host || host.endsWith("." + entry.host));
  const reviewed = state.reviews.some(entry => entry.url === item.url && entry.until > now);
  return { ...item, official: official?.host, reviewed,
    ownership: official ? "Domain resmi" : reviewed ? "Nonresmi ditinjau admin" : "Belum ditinjau",
    label: official ? "🛡 Domain Resmi Terverifikasi" : item.signal };
}

function present(item) {
  return { text: [item.label, "Nama terkait: " + (item.brands.join(", ") || "Tidak ada kecocokan"), mutedUrl(item.url),
    "Tanggal arsip: " + new Date(item.date).toISOString(), "Alasan: " + item.reason,
    "Kepemilikan: " + item.ownership,
    ...(item.reputation ? ["Google Safe Browsing: " + item.reputation] : []),
    ...(item.official && item.detected ? ["⚠️ Indikasi keamanan pada domain resmi: " + item.detected + ". Tinjau terpisah."] : []),
    ...(item.submitted !== item.url ? ["URL awal arsip: " + mutedUrl(item.submitted)] : []),
    item.screenshot ? "Screenshot tersedia di arsip." : "Screenshot belum dikonfirmasi.",
    item.detected && !item.official ? "Layanan: Netcraft, CRDF" + (item.detected === "phishing" ? ", Spamhaus" : "") : ""
  ].filter(Boolean).join("\n"), markup: itemButtons(item) };
}

function searchPath(names, exact) {
  const terms = names.map(name => ".*" + name.toLowerCase() + ".*").join("|");
  const escape = value => value.replace(/([+\-=!(){}\[\]^"~*?:\\/<>|&])/g, "\\$1");
  const query = "task.visibility:public AND date:>now-7d AND " +
    (exact ? 'canonical.page.url:"' + escape(exact) + '"' :
      "(page.domain.keyword:/(" + terms + ")/ OR task.domain.keyword:/(" + terms + ")/)");
  return "/api/v1/search/?" + new URLSearchParams({ q: query, size: exact ? "3" : "7" });
}

async function search(storage, env, command, argument) {
  const now = Date.now();
  const deadline = now + 19500;
  const state = await registry(storage);
  const exact = command === "check" ? canonical(argument) : null;
  if (command === "check" && !exact) return { text: "Gunakan URL HTTP(S) publik tanpa kredensial atau token." };
  const archiveAllowed = env.URLSCAN_ARCHIVE_USE_APPROVED === "true";
  const archiveState = !env.URLSCAN_API_KEY ? "key belum tersedia" :
    !archiveAllowed ? "izin penggunaan dan penyimpanan arsip belum dikonfirmasi" : null;
  if (archiveState) {
    if (!exact || !env.GOOGLE_SAFE_BROWSING_KEY) {
      return { text: "URLScan belum tersedia: " + archiveState + "." };
    }
    const findings = await reputation([exact], env, deadline);
    const owner = currentOwnership({ url: exact }, state, now);
    await storage.transaction(async txn => {
      const history = await txn.get(historyKey) ?? [];
      await txn.put(historyKey, [{ at: now, count: 0,
        statuses: ["Cek URL · Google Safe Browsing: " + (findings.checked ? "respons terverifikasi" : findings.error),
          "URLScan: " + archiveState] }, ...history].slice(0, 10));
    });
    return { text: mutedUrl(exact) + "\nGoogle Safe Browsing: " + (findings.matches.get(exact) ?? findings.error) +
      "\nKepemilikan: " + owner.ownership + "\nArsip URLScan: " + archiveState + ".", markup: analysisMenu };
  }
  if (!exact && !state.names.length) return { text: "Daftar nama kosong. Gunakan /brand_add." };
  const runId = crypto.randomUUID();
  const admission = await storage.transaction(async txn => {
    const lock = await txn.get(lockKey);
    if (lock?.until > now) return false;
    const quota = await txn.get(quotaKey);
    if (quota?.until > now) return false;
    await txn.put(lockKey, { id: runId, until: now + 90000 });
    return true;
  });
  if (!admission) return { text: "Pencarian sedang berjalan atau URLScan meminta jeda. Lihat /threat_quota." };
  const saved = [];
  const statuses = [];
  const examined = new Set();
  const groups = exact ? [[]] : Array.from({ length: Math.ceil(state.names.length / 2) }, (_, i) => state.names.slice(i * 2, i * 2 + 2));
  let lastRate;
  let stop = 0;
  let retry = null;
  const matches = [];
  try {
    for (const names of groups) {
      const result = await readArchive(env, searchPath(names, exact), deadline);
      lastRate = result.rate ?? lastRate;
      statuses.push((names.join(", ") || "URL tunggal") + " · " + (result.http ? "HTTP " + result.http : "Koneksi gagal"));
      if ([401, 403, 429].includes(result.http)) { stop = result.http; retry = result.retry; break; }
      if (!Array.isArray(result.data?.results)) continue;
      matches.push(...result.data.results.slice(0, 3));
    }
    if (!stop) {
      for (const entry of matches) {
        const id = entry.task?.uuid;
        const url = canonical(entry.page?.url);
        if (saved.length >= 12 || examined.size >= 16 || Date.now() >= deadline) break;
        if (!scanId.test(id ?? "") || !url || (exact && exact !== url) || examined.has(url)) continue;
        examined.add(url);
        const details = await readArchive(env, "/api/v1/result/" + id + "/", deadline);
        lastRate = details.rate ?? lastRate;
        if ([401, 403, 429].includes(details.http)) {
          stop = details.http;
          retry = details.retry;
          statuses.push("Detail arsip · HTTP " + details.http);
          break;
        }
        if (!details.data) {
          statuses.push("Detail arsip · " + (details.http ? "HTTP " + details.http : "koneksi gagal"));
          continue;
        }
        const item = profile(details.data, id, url, state, now);
        if (item) saved.push(item);
      }
    }
    const lookup = [...new Set([...saved.map(item => item.url), ...(exact ? [exact] : [])])];
    const findings = lookup.length ? await reputation(lookup, env, deadline) : null;
    for (const item of saved) item.reputation = findings.matches.get(item.url) ?? findings.error;
    await storage.transaction(async txn => {
      const old = await txn.get(resultsKey) ?? [];
      const hidden = await txn.get("analysis:hidden") ?? [];
      const merged = [...saved, ...old].filter((item, i, all) =>
        fresh(item, now) && canonical(item.url) && canonical(item.submitted) &&
        !hidden.includes(item.url) && all.findIndex(other => other.url === item.url) === i).slice(0, 60);
      const history = await txn.get(historyKey) ?? [];
      await txn.put(resultsKey, merged);
      await txn.put(historyKey, [{ at: now, count: saved.length, statuses }, ...history].slice(0, 10));
      const epoch = lastRate?.reset;
      const resetAt = /^\d{10}$/.test(epoch ?? "") ? Number(epoch) * 1000 : Date.parse(epoch) || 0;
      const retryAt = /^\d+$/.test(retry ?? "") ? Date.now() + Number(retry) * 1000 : Date.parse(retry) || 0;
      const until = stop === 429 ? Math.max(Date.now() + 60000, resetAt, retryAt) : 0;
      await txn.put(quotaKey, { rate: lastRate, until, at: Date.now() });
    });
    return { text: "Pemeriksaan arsip selesai" + (stop ? " sebagian (HTTP " + stop + ")" : "") + ".\n" +
      statuses.join("\n") + "\nURL diperiksa: " + examined.size + " · Hasil arsip terkini: " + saved.length +
      (exact && findings ? "\nGoogle Safe Browsing: " + (findings.matches.get(exact) ?? findings.error) : "") +
      (Date.now() >= deadline ? "\nBatas waktu Worker tercapai. Sebagian detail belum diperiksa." : "") +
      "\nLihat /threat_results atau /threat_candidates.", markup: analysisMenu };
  } finally {
    await storage.transaction(async txn => {
      if ((await txn.get(lockKey))?.id === runId) await txn.delete(lockKey);
    });
  }
}

async function reputation(urls, env, deadline) {
  const remaining = deadline - Date.now();
  const matches = new Map();
  if (!env.GOOGLE_SAFE_BROWSING_KEY) return { matches, error: "Key belum tersedia." };
  if (remaining <= 100) return { matches, error: "Batas waktu pemeriksaan tercapai." };
  try {
    const results = await checkGoogle(urls, env.GOOGLE_SAFE_BROWSING_KEY, AbortSignal.timeout(Math.min(remaining, 4500)));
    if (results.some(match => !urls.includes(match.threat?.url))) return { matches, error: "Respons tidak cocok dengan URL yang diperiksa." };
    for (const url of urls) matches.set(url, [...new Set(results.filter(match => match.threat.url === url)
      .map(match => match.threatType))].join(", ") || "Tidak ada kecocokan saat diperiksa.");
    return { matches, checked: true };
  } catch (error) {
    return { matches, error: error.http ? "HTTP " + error.http + ". Pemeriksaan belum berhasil." :
      error.name === "TimeoutError" || error.name === "AbortError" ? "Waktu tunggu habis." : "Koneksi atau respons gagal." };
  }
}

export async function processAnalysis(storage, env, { adminId, command, argument }) {
  if (command === "home") return { text: "Analisis pasif dan peninjauan bukti.", markup: analysisMenu };
  if (command === "scan" || command === "phish" || (command === "check" && argument)) {
    return search(storage, env, command, argument);
  }
  if (command === "check") return { text: "Gunakan /threat_check <URL publik> untuk memeriksa reputasi dan mencari arsip." };
  if (command === "settings") {
    const state = await registry(storage);
    return { text: "Nama aktif: " + state.names.join(", ") + "\nURLScan: " +
      (env.URLSCAN_API_KEY ? "key tersedia; akses terlihat pada pencarian." : "key belum tersedia.") +
      "\nIzin penggunaan dan penyimpanan arsip: " + (env.URLSCAN_ARCHIVE_USE_APPROVED === "true" ? "dikonfirmasi." : "belum dikonfirmasi.") +
      "\nPencarian pasif memakai arsip publik tujuh hari terakhir. Lihat /brand_official.",
      markup: analysisMenu };
  }
  if (command === "quota") {
    const quota = await storage.get(quotaKey);
    const data = quota?.rate;
    return { text: data ? "Header URLScan terakhir\nSisa: " + (data.remaining ?? "?") + "/" + (data.limit ?? "?") +
      "\nLingkup: " + (data.scope ?? "?") + "\nReset: " + (data.reset ?? "?") : "Kuota URLScan belum terbaca.", markup: analysisMenu };
  }
  if (command === "history") {
    const history = await storage.get(historyKey) ?? [];
    return { text: history.map(run => new Date(run.at).toISOString() + " · " + run.count + " hasil · " +
      run.statuses.join(", ").slice(0, 230)).join("\n") || "Belum ada pemeriksaan.", markup: analysisMenu };
  }
  if (command === "drafts") {
    return { text: "Gunakan tombol masing-masing layanan untuk melihat draf aktif.", viewDrafts: true };
  }
  if (env.URLSCAN_ARCHIVE_USE_APPROVED !== "true") {
    return { text: "Akses hasil arsip menunggu konfirmasi izin penggunaan dan penyimpanan URLScan.", markup: analysisMenu };
  }
  const state = await registry(storage);
  const now = Date.now();
  const list = (await storage.get(resultsKey) ?? [])
    .filter(item => fresh(item, now) && canonical(item.url) && canonical(item.submitted))
    .map(item => currentOwnership(item, state, now));
  if (["results", "candidates", "suspicious"].includes(command)) {
    const filtered = list.filter(item => command === "results" || (command === "suspicious"
      ? item.label.startsWith("⚠️") : item.detected && !item.official)).slice(0, 12);
    return { text: filtered.length ? "Pilih hasil untuk melihat detail." : "Belum ada hasil tersimpan dalam kategori ini.",
      markup: { inline_keyboard: [...filtered.map(item => [{ text: item.label + " · " + new URL(item.url).hostname.slice(0, 36),
        callback_data: "threat:detail:" + item.id }]), [{ text: "Kembali", callback_data: "threat:home" }]] } };
  }
  const item = list.find(row => row.id === argument);
  if (!item) return { text: "Hasil arsip tidak ditemukan.", markup: analysisMenu };
  if (command === "detail") return present(item);
  if (command === "proof") {
    return { text: proofLink(item.id) + (item.screenshot ? "\n" + archive + "/screenshots/" + item.id + ".png" : ""),
      markup: itemButtons(item) };
  }
  if (command === "refresh") return search(storage, env, "check", item.url);
  if (command === "remove") {
    await storage.transaction(async txn => {
      const current = await txn.get(resultsKey) ?? [];
      const hidden = await txn.get("analysis:hidden") ?? [];
      await txn.put(resultsKey, current.filter(row => row.url !== item.url));
      await txn.put("analysis:hidden", [...hidden.filter(url => url !== item.url), item.url].slice(-100));
    });
    return { text: "Hasil dikeluarkan dari daftar.", markup: analysisMenu };
  }
  const hold = await processBrand(storage, { adminId, command: "check", argument: [item.url] });
  if (hold.text || item.official || !item.detected ||
      !state.reviews.some(review => review.url === item.url && review.until > now)) {
    return { text: hold.text ?? "Penyiapan draf memerlukan bukti arsip terkini dan tinjauan kepemilikan aktif dengan /brand_review.", markup: itemButtons(item) };
  }
  if (command === "draft") {
    const services = item.detected === "phishing" ? ["netcraft", "crdf", "spamhaus"] : ["netcraft", "crdf"];
    return { text: "Pilih layanan. Bot menyiapkan draf untuk ditinjau admin.", markup: {
      inline_keyboard: [...services.map(service => [{ text: service.toUpperCase(), callback_data: "threat:" + service + ":" + item.id }]),
        [{ text: "Kembali", callback_data: "threat:detail:" + item.id }]] } };
  }
  if (command === "spamhaus" && item.detected !== "phishing") return { text: "Alur Spamhaus hanya menerima phishing." };
  return { draft: { service: command, url: item.url, evidence: proofLink(item.id),
    reason: item.reason + " Scan " + new Date(item.date).toISOString() + ". Bukti: " + proofLink(item.id) } };
}
