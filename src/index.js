import { isNetcraftAdmin, netcraftCommand, netcraftHelp, processNetcraft } from "./netcraft.js";
import { productionCallback, productionCommand, productionHelp, productionReasonReply, productionUrl, processProduction } from "./netcraft-production.js";
import { crdfCallback, crdfCommand, crdfHelp, processCrdf } from "./crdf.js";
import { spamhausCallback, spamhausCommand, spamhausHelp, processSpamhaus } from "./spamhaus.js";
import { brandCommand, processBrand } from "./brand-protection.js";
import { analysisCallback, analysisCommand, processAnalysis } from "./threat-analysis.js";

const serviceMenu = { inline_keyboard: [
  [{ text: "CRDF Threat Center", callback_data: "menu:crdf" }, { text: "Netcraft", callback_data: "menu:netcraft" }],
  [{ text: "Spamhaus", callback_data: "menu:spamhaus" }, { text: "Buat laporan", callback_data: "menu:create" }],
  [{ text: "Cek status laporan", callback_data: "menu:status" }, { text: "Riwayat CRDF", callback_data: "crdf:history" }],
  [{ text: "Riwayat Spamhaus", callback_data: "spamhaus:history" }, { text: "Riwayat Netcraft", callback_data: "netcraft:prod_history" }],
  [{ text: "📧 Daftar Gmail", callback_data: "netcraft:gmail:list" }, { text: "Kuota CRDF", callback_data: "crdf:quota" }],
  [{ text: "🛡 Perlindungan Domain Resmi", callback_data: "brand:official" }, { text: "📋 Daftar Nama Situs", callback_data: "brand:list" }],
  [{ text: "🔍 Cari & Analisis Situs", callback_data: "threat:home" }],
  [{ text: "Panduan penggunaan", callback_data: "menu:help" }]
] };
function serviceStatus(env) {
  const crdf = env.CRDF_API_KEY ? "akses Production terverifikasi" : "key belum tersedia";
  const sandbox = env.NETCRAFT_SANDBOX_ENABLED === "true" ? "Sandbox aktif" : "Sandbox terkunci";
  const dispatch = (enabled, approval) => enabled === "true" && (Boolean(approval) ||
    env.TELEGRAM_DRAFT_APPROVAL_ENABLED === "true") ? "memerlukan bukti dan konfirmasi admin" : "terkunci";
  const spamhaus = env.SPAMHAUS_VERIFIED_TEST_RECEIPT ? "akses Production terverifikasi, pengiriman " +
    dispatch(env.SPAMHAUS_PRODUCTION_ENABLED, env.SPAMHAUS_APPROVAL) : "menunggu verifikasi Production";
  const crdfApproval = env.CRDF_OPERATIONAL_ENABLED === "true" ? env.CRDF_OPERATIONAL_APPROVAL : env.CRDF_APPROVED_SHA256;
  return "CRDF: " + crdf + ", pengiriman " + dispatch(env.CRDF_PRODUCTION_ENABLED, crdfApproval) +
    ".\nNetcraft: " + sandbox + ", Production " +
    dispatch(env.NETCRAFT_PRODUCTION_ENABLED, env.NETCRAFT_OPERATIONAL_ENABLED === "true" ?
      env.NETCRAFT_OPERATIONAL_APPROVAL : env.NETCRAFT_PRODUCTION_APPROVED_SHA256) +
    ".\nSpamhaus: " + spamhaus + ".";
}
const serviceDetails = {
  crdf: crdfHelp + "\nAlur: buat draf → /crdf_evidence <URL HTTPS> → tinjau → konfirmasi.",
  netcraft: "Netcraft Sandbox: /report dan /status.\n" + productionHelp +
    "\nAlur: buat draf → balas dengan alasan faktual → pilih Gmail → /prod_evidence <URL HTTPS> → tinjau → konfirmasi. Riwayat: /prod_history.",
  spamhaus: spamhausHelp + "\nAlur: buat draf → isi alasan → /spamhaus_evidence <URL HTTPS> → tinjau → konfirmasi.",
  create: "Pilih /crdf_report, /prod_report, atau /spamhaus_report. Spamhaus menerima satu URL per pengajuan.",
  status: "Pilih /crdf_status, /prod_status, /spamhaus_status, atau /status untuk Sandbox Netcraft.",
  help: "Periksa bukti yang mencakup setiap URL sebelum konfirmasi. CRDF menerima URL tanpa Gmail. " +
    "Netcraft memakai Gmail yang diizinkan. Spamhaus menerima satu URL phishing dan alasan tanpa Gmail. " +
    "Jika penerimaan belum pasti, buka status dan jangan mengirim ulang."
};

const JUDI_STRONG = [
  "judi online", "judi togel", "togel online",
  "slot online", "casino online", "kasino online",
  "taruhan online", "sportsbook", "agen togel",
  "situs togel", "situs slot", "bet online",
  "bandar togel", "live casino"
];

const JUDI_SUPPORT = [
  "deposit", "withdraw", "jackpot", "maxwin",
  "rtp slot", "spin slot", "bonus member",
  "daftar slot", "bocoran togel", "pasaran togel",
  "pragmatic play", "mahjong ways", "pola slot",
  "taruhan bola"
];

function cleanText(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;|&#160;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&quot;/gi, '"')
    .replace(/&#39;|&apos;/gi, "'")
    .replace(/\s+/g, " ")
    .toLowerCase();
}

function inspectJudi(domain, content) {
  const text = (domain + " " + content).toLowerCase();

  const strong = JUDI_STRONG.filter(word =>
    text.includes(word)
  );

  const supporting = JUDI_SUPPORT.filter(word =>
    text.includes(word)
  );

  return {
    detected: strong.length >= 1 || supporting.length >= 3,
    strong,
    supporting
  };
}

// Memeriksa URL agar tidak mengarah ke alamat lokal/privat.
function validateUrl(url) {
  if (!["http:", "https:"].includes(url.protocol)) {
    throw new Error("Protokol URL tidak diizinkan.");
  }

  if (
    url.username ||
    url.password ||
    (url.port && !["80", "443"].includes(url.port))
  ) {
    throw new Error("Format URL tidak diizinkan.");
  }

  const host = url.hostname.toLowerCase().replace(/\.+$/, "");

  if (
    !host.includes(".") ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".test") ||
    host.startsWith("[")
  ) {
    throw new Error("Alamat lokal atau privat tidak diizinkan.");
  }

  // Blokir alamat IPv4 privat dan alamat khusus.
  const parts = host.split(".");

  if (
    parts.length === 4 &&
    parts.every(part => /^\d+$/.test(part))
  ) {
    const ip = parts.map(Number);

    if (
      ip.some(n => n < 0 || n > 255) ||
      ip[0] === 0 ||
      ip[0] === 10 ||
      ip[0] === 127 ||
      ip[0] >= 224 ||
      (ip[0] === 198 && [18, 19].includes(ip[1])) ||
      (ip[0] === 192 && ip[1] === 0) ||
      (ip[0] === 198 && ip[1] === 51 && ip[2] === 100) ||
      (ip[0] === 203 && ip[1] === 0 && ip[2] === 113) ||
      (ip[0] === 100 && ip[1] >= 64 && ip[1] <= 127) ||
      (ip[0] === 169 && ip[1] === 254) ||
      (ip[0] === 172 && ip[1] >= 16 && ip[1] <= 31) ||
      (ip[0] === 192 && ip[1] === 168)
    ) {
      throw new Error("Alamat IP privat atau khusus tidak diizinkan.");
    }
  }

  return url;
}

async function inspectWebsite(link, signal) {
  let current = validateUrl(new URL(link));

  for (let i = 0; i < 3; i++) {
    const response = await fetch(current.toString(), {
      method: "GET",
      redirect: "manual",
      headers: {
        "User-Agent": "GoogleLinkReporter/1.0",
        "Accept": "text/html"
      },
      signal
    });

    // Ikuti redirect, tetapi periksa alamat tujuan terlebih dahulu.
    if ([301, 302, 303, 307, 308].includes(response.status)) {
      const location = response.headers.get("location");
      await response.body?.cancel();

      if (!location) {
        throw new Error("Redirect tidak memiliki alamat tujuan.");
      }

      const next = validateUrl(new URL(location, current));
      current = next;
      continue;
    }

    const status = response.status;

    const statusLabel =
      status >= 400
        ? "HALAMAN ERROR"
        : "AKTIF";

    const contentType =
      response.headers.get("content-type") || "";

    let content = "";

    if (
      contentType.toLowerCase().includes("text/html") &&
      response.body
    ) {
      const reader = response.body.getReader();
      const chunks = [];
      let total = 0;

      while (total < 150000) {
        const { done, value } = await reader.read();

        if (done) break;

        const remaining = 150000 - total;
        const chunk = value.slice(0, remaining);

        chunks.push(chunk);
        total += chunk.length;

        if (chunk.length < value.length) break;
      }

      await reader.cancel().catch(() => {});

      const bytes = new Uint8Array(total);
      let offset = 0;

      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.length;
      }

      content = cleanText(
        new TextDecoder().decode(bytes)
      );
    }

    return {
      domain: current.hostname,
      finalUrl: current.toString(),
      content,
      httpStatus: status,
      statusLabel,
      isHtml: contentType.toLowerCase().includes("text/html")
    };
  }

  throw new Error("Terlalu banyak redirect.");
}

async function checkGoogle(link, key, signal) {
  const endpoint = new URL(
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
  );

  endpoint.searchParams.set("key", key);

  const response = await fetch(endpoint.toString(), {
    method: "POST",
    headers: {
      "Content-Type": "application/json"
    },
    body: JSON.stringify({
      client: {
        clientId: "google-link-reporter",
        clientVersion: "1.0"
      },
      threatInfo: {
        threatTypes: [
          "MALWARE",
          "SOCIAL_ENGINEERING",
          "UNWANTED_SOFTWARE"
        ],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: [{ url: link }]
      }
    }),
    signal
  });

  if (!response.ok) {
    await response.body?.cancel();
    throw new Error("Google Safe Browsing HTTP " + response.status);
  }

  const data = await response.json();
  const threatTypes = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"];
  if (!data || typeof data !== "object" || Array.isArray(data) ||
      (data.matches !== undefined && (!Array.isArray(data.matches) ||
        data.matches.some(match => !threatTypes.includes(match?.threatType)))) ||
      (data.matches === undefined && Object.keys(data).length !== 0)) {
    throw new Error("Respons Google Safe Browsing tidak valid");
  }

  return data.matches ?? [];
}

function telegram(env, chatId, text, markup) {
  return telegramRequest(env, "sendMessage", {
    chat_id: chatId,
    text,
    link_preview_options: { is_disabled: true },
    ...(markup && { reply_markup: markup })
  });
}

async function telegramRequest(env, method, body) {
  if (!env.TELEGRAM_BOT_TOKEN) {
    console.error("Binding token Telegram belum tersedia");
    return false;
  }
  try {
    const response = await fetch(
      "https://api.telegram.org/bot" + env.TELEGRAM_BOT_TOKEN + "/" + method,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
        signal: AbortSignal.timeout(5000)
      }
    );
    const result = await response.json();
    if (!response.ok || result.ok !== true) {
      console.error("Telegram menolak pengiriman", response.status);
      return false;
    }
    return true;
  } catch {
    // A timed-out send may already have reached Telegram.
    console.error("Status pengiriman Telegram tidak dapat dikonfirmasi");
    return false;
  }
}

export class TelegramUpdate {
  constructor(state, env) {
    this.storage = state.storage;
    this.env = env;
  }

  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === "/analysis") {
      const input = await request.json();
      if (!isNetcraftAdmin(this.env, input.adminId)) return new Response(null, { status: 403 });
      return Response.json(await processAnalysis(this.storage, this.env, input));
    }
    if (path === "/brand") {
      const input = await request.json();
      if (!isNetcraftAdmin(this.env, input.adminId)) return new Response(null, { status: 403 });
      return Response.json(await processBrand(this.storage, input, productionUrl));
    }
    if (path === "/netcraft-production" || path === "/crdf" || path === "/spamhaus") {
      const input = await request.json();
      if (!isNetcraftAdmin(this.env, input.adminId)) return new Response(null, { status: 403 });
      const process = path === "/crdf" ? processCrdf : path === "/spamhaus" ? processSpamhaus : processProduction;
      return Response.json(await process(this.storage, input, this.env));
    }
    if (path === "/netcraft") {
      const input = await request.json();
      if (this.env.NETCRAFT_SANDBOX_ENABLED !== "true" || !isNetcraftAdmin(this.env, input.adminId)) {
        return new Response(null, { status: 403 });
      }
      return Response.json(await processNetcraft(this.storage, input));
    }
    return this.storage.transaction(async txn => {
      if (await txn.get("claimed")) return new Response(null, { status: 409 });
      await txn.put("claimed", true);
      await txn.setAlarm(Date.now() + 25 * 60 * 60 * 1000);
      return new Response(null, { status: 201 });
    });
  }

  async alarm() {
    await this.storage.deleteAll();
  }
}

export default {
  async fetch(request, env, ctx) {
    const path = new URL(request.url).pathname;
    if (path !== "/") return new Response("Not Found", { status: 404 });
    if (request.method === "GET") return new Response("Google Link Reporter Aktif!");
    if (request.method !== "POST") return new Response("Method Not Allowed", { status: 405 });

    const provided = request.headers.get("X-Telegram-Bot-Api-Secret-Token");
    const expected = env.TELEGRAM_WEBHOOK_SECRET;
    if (!expected || !provided || !/^[A-Za-z0-9_-]{1,256}$/.test(provided) ||
        provided.length !== expected.length ||
        !crypto.subtle.timingSafeEqual(new TextEncoder().encode(provided), new TextEncoder().encode(expected))) {
      return new Response("Forbidden", { status: 403 });
    }

    let update;
    try {
      update = await request.json();
    } catch {
      return new Response("Bad Request", { status: 400 });
    }

    const callback = update?.callback_query;
    const callbackCommand = typeof callback?.id === "string" &&
      typeof callback.data === "string" && (productionCallback(callback.data) ?? crdfCallback(callback.data) ?? spamhausCallback(callback.data) ?? analysisCallback(callback.data) ??
        (/^brand:(official|list)$/.test(callback.data) ? "/brand_" + callback.data.slice(6) : null) ??
        (/^menu:(home|crdf|netcraft|spamhaus|create|status|help)$/.test(callback.data) ? "/menu " + callback.data.slice(5) : null));
    const message = callbackCommand
      ? { chat: callback.message?.chat, from: callback.from, text: callbackCommand }
      : update?.message;
    if (
      message?.chat?.type !== "private" ||
      !Number.isSafeInteger(message.chat.id) ||
      !Number.isSafeInteger(update.update_id) ||
      typeof message.text !== "string"
    ) {
      return new Response("OK");
    }

    try {
      const key = env.TELEGRAM_UPDATES.idFromName(String(update.update_id));
      const claim = await env.TELEGRAM_UPDATES.get(key).fetch("https://updates/claim");
      if (claim.status === 409) return new Response("OK");
      if (claim.status !== 201) throw new Error("Claim failed");
    } catch {
      console.error("Penyimpanan ID update Telegram gagal");
      return new Response("Try Again", { status: 503 });
    }

    const jobs = [handleMessage(message, env)];
    if (callbackCommand) jobs.push(telegramRequest(env, "answerCallbackQuery", { callback_query_id: callback.id }));
    ctx.waitUntil(Promise.all(jobs).catch(() => {
      console.error("Pemrosesan pesan Telegram gagal");
    }));
    return new Response("OK");
  }
};

async function callObject(env, name, path, input) {
  const id = env.TELEGRAM_UPDATES.idFromName(name);
  const response = await env.TELEGRAM_UPDATES.get(id).fetch("https://updates" + path, {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(input)
  });
  if (!response.ok) throw new Error("Storage request failed");
  return response.json();
}

function callProvider(env, service, input) {
  return service === "netcraft"
    ? callObject(env, "netcraft:production:stage-3a", "/netcraft-production", input)
    : callObject(env, service + ":production:v1", "/" + service, input);
}

async function handleMessage(message, env) {
  const reply = text => telegram(env, message.chat.id, text);
  const text = message.text.trim();
  const adminId = message.from?.id;
  const sandboxAdmin = env.NETCRAFT_SANDBOX_ENABLED === "true" && isNetcraftAdmin(env, adminId);
  const analysis = analysisCommand(text);
  if (analysis) {
    if (!isNetcraftAdmin(env, adminId)) return reply("Analisis pasif tersedia untuk admin.");
    try {
      if (env.URLSCAN_API_KEY && (["scan", "phish", "refresh"].includes(analysis.command) ||
          (analysis.command === "check" && analysis.argument))) {
        await reply("Memulai pemeriksaan arsip URLScan. Ringkasan akan menampilkan cakupan dan kendala.");
      }
      const result = await callObject(env, "brand:protection:v1", "/analysis", { ...analysis, adminId });
      if (result.draft) {
        const { service, url, ...prepared } = result.draft;
        const data = await callProvider(env, service, { command: "prepare", adminId, argument: url, prepared });
        for (const page of data.messages ?? []) {
          if (!await reply(page)) return reply("Ringkasan draf belum lengkap. Jangan konfirmasi draf ini.");
        }
        return telegram(env, message.chat.id, data.text, data.markup);
      }
      if (result.viewDrafts) {
        const drafts = await Promise.all(["netcraft", "crdf", "spamhaus"].map(service =>
          callProvider(env, service, { command: "view", adminId })));
        return telegram(env, message.chat.id, drafts.map(draft => draft.text).join("\n"),
          { inline_keyboard: [[{ text: "Kembali", callback_data: "threat:home" }]] });
      }
      return telegram(env, message.chat.id, result.text, result.markup);
    } catch {
      return reply("Analisis belum dapat diselesaikan. Coba lihat riwayat atau kuota sebelum mengulang.");
    }
  }
  const brand = brandCommand(text);
  if (brand) {
    if (!isNetcraftAdmin(env, adminId)) return reply("Perlindungan merek tersedia untuk admin.");
    try {
      const id = env.TELEGRAM_UPDATES.idFromName("brand:protection:v1");
      const response = await env.TELEGRAM_UPDATES.get(id).fetch("https://updates/brand", {
        method: "POST", body: JSON.stringify({ ...brand, adminId })
      });
      if (!response.ok) throw new Error("Brand registry unavailable");
      const result = await response.json();
      return telegram(env, message.chat.id, result.text, result.markup);
    } catch {
      return reply("Daftar perlindungan merek belum dapat dibaca.");
    }
  }
  const menu = /^\/menu(?:@GoogleLinkReporter2026_bot)?(?:\s+(home|crdf|netcraft|spamhaus|create|status|help))?$/i.exec(text);
  if (menu) {
    if (!isNetcraftAdmin(env, adminId)) return reply("Menu pelaporan tersedia untuk admin yang diizinkan.");
    const section = menu[1]?.toLowerCase() ?? "home";
    return telegram(env, message.chat.id, section === "home" ? serviceStatus(env) : serviceDetails[section],
      section === "home" ? serviceMenu : { inline_keyboard: [[{ text: "Kembali ke menu utama", callback_data: "menu:home" }]] });
  }
  const crdf = crdfCommand(text);
  const spamhaus = spamhausCommand(text);
  const plainReason = isNetcraftAdmin(env, adminId) && !message.reply_to_message &&
    !text.startsWith("/") && !/^(?:https?:\/\/\S+\s*)+$/i.test(text)
    ? { command: "reason-text", argument: text } : null;
  const production = crdf ?? spamhaus ?? productionCommand(text) ?? productionReasonReply(message) ?? plainReason;
  if (production) {
    if (!isNetcraftAdmin(env, adminId)) {
      await reply("Perintah Production tersedia untuk admin yang diizinkan.");
      return;
    }
    try {
      const { text: resultText, group, markup, messages = [], ignored } = await callProvider(env,
        crdf ? "crdf" : spamhaus ? "spamhaus" : "netcraft", { ...production, adminId });
      if (!ignored) {
        for (const page of messages) {
          if (!await reply(page)) {
            await reply("Ringkasan draf belum lengkap. Buka kembali draf sebelum konfirmasi.");
            return;
          }
        }
        await telegram(env, message.chat.id, resultText, markup);
        if (group && !await telegram(env, env.TELEGRAM_CHAT_ID, group)) {
          await reply("Pengiriman ringkasan Production ke grup belum terkonfirmasi.");
        }
        return;
      }
    } catch {
      console.error("Pemrosesan perintah Production gagal");
      await reply("Perintah Production belum dapat diselesaikan. Periksa " +
        (crdf ? "/crdf_status" : spamhaus ? "/spamhaus_status" : "/prod_status") + " sebelum tindakan lain.");
      return;
    }
  }
  const netcraft = netcraftCommand(text);
  if (netcraft) {
    if (!sandboxAdmin) {
      await reply("Perintah Netcraft hanya tersedia untuk admin Sandbox yang diizinkan.");
      return;
    }
    if (netcraft.command === "report") {
      try {
        const url = validateUrl(new URL(netcraft.argument));
        url.hash = "";
        netcraft.argument = url.href;
      } catch {
        await reply("URL tidak valid. Gunakan /report https://example.com untuk Sandbox.");
        return;
      }
    }
    try {
      const object = env.TELEGRAM_UPDATES.idFromName("netcraft:sandbox");
      const result = await env.TELEGRAM_UPDATES.get(object).fetch("https://updates/netcraft", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ ...netcraft, adminId })
      });
      if (!result.ok) throw new Error("Sandbox storage failed");
      const { text: resultText, group } = await result.json();
      await reply(resultText);
      if (group && !await telegram(env, env.TELEGRAM_CHAT_ID, group)) {
        await reply("Pengiriman hasil pengujian ke grup belum terkonfirmasi.");
      }
    } catch {
      console.error("Pemrosesan perintah Netcraft Sandbox gagal");
      await reply("Perintah Sandbox belum dapat diselesaikan. Periksa /status sebelum mengulang.");
    }
    return;
  }
  if (/^\/start(?:@GoogleLinkReporter2026_bot)?(?:\s|$)/i.test(text)) {
    await telegram(env, message.chat.id, "GOOGLE LINK REPORTER\n\nKirim link website yang ingin diperiksa.\n\nPerintah:\n/start - Mulai bot\n/help - Bantuan", isNetcraftAdmin(env, adminId) ? serviceMenu : undefined);
    return;
  }
  if (/^\/help(?:@GoogleLinkReporter2026_bot)?(?:\s|$)/i.test(text)) {
    await telegram(env, message.chat.id, "Kirim URL website untuk diperiksa. Contoh: https://example.com\nHasil pemeriksaan dikirim ke grup yang terdaftar." +
      (sandboxAdmin ? "\n\n" + netcraftHelp : "") +
      (isNetcraftAdmin(env, adminId) ? "\n\nGunakan /menu untuk panduan dan layanan pelaporan." : ""), isNetcraftAdmin(env, adminId) ? serviceMenu : undefined);
    return;
  }
  if (text.startsWith("/")) {
    await reply("Perintah tidak tersedia. Gunakan /help.");
    return;
  }

  const found = text.match(/https?:\/\/[^\s<>"']+/gi) ?? [];
  const urls = new Set();
  let invalid = false;
  for (const value of found) {
    try {
      const url = validateUrl(new URL(value.replace(/[),.!?;:]+$/g, "")));
      url.hash = "";
      urls.add(url.href);
    } catch {
      invalid = true;
    }
  }

  if (!urls.size) {
    await reply("URL tidak valid. Kirim alamat publik dengan format https://example.com");
    return;
  }

  if (!env.TELEGRAM_CHAT_ID || !env.GOOGLE_SAFE_BROWSING_KEY) {
    console.error("Konfigurasi pemeriksaan URL belum lengkap");
    await reply("Pemeriksaan gagal karena konfigurasi layanan belum lengkap.");
    return;
  }

  const links = [...urls].slice(0, 10);
  const deadline = AbortSignal.timeout(18000);
  let failed = false;
  const results = [];
  for (const link of links) {
    const details = ["LINK: " + link];

    // Google Safe Browsing
    try {
      const matches = await checkGoogle(
        link,
        env.GOOGLE_SAFE_BROWSING_KEY,
        deadline
      );

      if (matches.length > 0) {
        const types = [
          ...new Set(matches.map(item => item.threatType))
        ];

        details.push(
          "GOOGLE SAFE BROWSING: BERBAHAYA",
          "Jenis ancaman: " + types.join(", ")
        );
      } else {
        details.push(
          "GOOGLE SAFE BROWSING: Tidak ditemukan dalam daftar ancaman"
        );
      }
    } catch {
      failed = true;
      details.push(
        "GOOGLE SAFE BROWSING: GAGAL DIPERIKSA",
        "Keterangan: Layanan tidak dapat menyelesaikan pemeriksaan."
      );
    }

    // Pemeriksaan status domain dan halaman
    try {
      const page = await inspectWebsite(link, deadline);

      details.push(
        "STATUS DOMAIN: " + page.statusLabel,
        "HTTP STATUS: " + page.httpStatus,
        "DOMAIN AKHIR: " + page.domain
      );

      if (page.statusLabel === "HALAMAN ERROR") {
        details.push(
          "Keterangan: Domain merespons, tetapi halaman memberikan error."
        );
      }

      // Deteksi indikasi judi online
      if (page.isHtml) {
        const judi = inspectJudi(
          page.domain,
          page.content
        );

        if (judi.detected) {
          details.push(
            "KLASIFIKASI: DUGAAN JUDI ONLINE",
            "Indikator: " +
            [...judi.strong, ...judi.supporting].join(", ")
          );
        } else {
          details.push(
            "KLASIFIKASI: Tidak ditemukan indikasi kuat judi online"
          );
        }

        details.push(
          "PEMERIKSAAN WEBSITE: Berhasil membaca halaman"
        );
      } else {
        details.push(
          "PEMERIKSAAN WEBSITE: Halaman bukan HTML",
          "KLASIFIKASI JUDI: Belum dapat dipastikan"
        );
      }
    } catch {
      failed = true;
      details.push(
        "STATUS DOMAIN: TIDAK DAPAT DIAKSES",
        "PEMERIKSAAN WEBSITE: GAGAL",
        "Keterangan: Layanan tidak dapat menyelesaikan pemeriksaan.",
        "KLASIFIKASI JUDI: Belum dapat dipastikan"
      );
    }

    results.push(details.join("\n"));
  }

  const sender = message.from?.username ? "@" + message.from.username : message.from?.first_name || "Pengguna";
  const report =
    "GOOGLE LINK REPORTER\n\n" +
    "Pengirim: " + sender + "\n" +
    "Jumlah link: " + links.length + "\n\n" +
    results.join("\n\n--------------------\n\n");

  const delivered = await telegram(env, env.TELEGRAM_CHAT_ID, report.slice(0, 4000));
  const notes = [];
  if (!delivered) notes.push("Pengiriman hasil ke grup tidak dapat dikonfirmasi.");
  else notes.push("Hasil pemeriksaan dikirim ke grup.");
  if (failed) notes.push("Sebagian pemeriksaan gagal. Lihat status di laporan.");
  if (invalid) notes.push("URL yang tidak valid dilewati.");
  if (urls.size > links.length) notes.push("Maksimal 10 URL diperiksa per pesan.");
  await reply(notes.join("\n"));
}
