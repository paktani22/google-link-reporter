const defaults = ["DEWA88", "KAYABET99", "DEWALANGIT", "INDOTOTO", "DEWATOTO", "MJTOTO", "RAJA88"];
const registryKey = "brand-protection:v1";
const token = /^[A-Z0-9][A-Z0-9-]{1,28}[A-Z0-9]$/;

export const brandMenu = { inline_keyboard: [
  [{ text: "🛡 Perlindungan Domain Resmi", callback_data: "brand:official" }],
  [{ text: "📋 Daftar Nama Situs", callback_data: "brand:list" }],
  [{ text: "Kembali", callback_data: "menu:home" }]
] };

export function brandCommand(text) {
  const m = /^\/brand(?:_(list|official|add|rename|remove|allow|revoke|review|challenge|verify))?(?:@GoogleLinkReporter2026_bot)?(?:\s+([^\n]*))?$/i.exec(text);
  return m && { command: m[1]?.toLowerCase() ?? "list", argument: m[2]?.trim() ?? "" };
}

function hostMatches(host, root) {
  return host === root || host.endsWith("." + root);
}

export async function registry(storage) {
  return await storage.get(registryKey) ?? { names: defaults, domains: [], reviews: [] };
}

function parseHttps(value) {
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" || url.username || url.password || url.port ||
        !/^(?=.*[a-z])(?:[a-z0-9-]+\.)+[a-z0-9-]+$/.test(url.hostname) ||
        /\.(?:invalid|test|localhost|local|internal|example)$/.test(url.hostname)) return null;
    url.hash = "";
    return url;
  } catch { return null; }
}

export async function processBrand(storage, { adminId, command, argument }, canonicalUrl) {
  if (command === "check") {
    const state = await registry(storage);
    for (const input of argument) {
      const url = new URL(input);
      if (state.domains.some(entry => hostMatches(url.hostname, entry.host))) {
        return { text: "Target cocok dengan domain resmi atau subdomainnya. Pelaporan penyamaran ditahan. Gunakan pemeriksaan keamanan terpisah." };
      }
      const label = url.hostname.replace(/[^a-z0-9]/g, "");
      if (state.names.some(name => label.includes(name.toLowerCase().replaceAll("-", ""))) &&
          !state.reviews.some(review => review.url === input && review.until > Date.now())) {
        return { text: "Kepemilikan target terkait merek belum ditinjau. Pelaporan ditahan. Buka /brand_official." };
      }
    }
    return {};
  }
  if (command === "list" || command === "official") {
    const state = await registry(storage);
    const text = command === "list" ? "Daftar nama situs\n" + state.names.join(", ") +
      "\n/brand_add <nama>\n/brand_rename <lama> <baru>\n/brand_remove <nama>" :
      "Domain resmi yang dikonfirmasi admin\n" + (state.domains.slice(0, 25).map(x => x.brand + " · " + x.host).join("\n") || "Belum ada domain dengan bukti kepemilikan.") +
      (state.domains.length > 25 ? "\nTotal " + state.domains.length + " domain. Maksimal 25 ditampilkan." : "") +
      "\nGunakan /brand_challenge <nama> <domain> untuk verifikasi DNS atau /brand_allow <nama> <domain> <URL bukti HTTPS> setelah peninjauan manual.\n/brand_revoke <domain>\n" +
      "/brand_review <URL target> <URL bukti HTTPS> setelah memverifikasi target bukan milik merek; berlaku satu jam dan tidak menggantikan bukti phishing.";
    return { text, markup: brandMenu };
  }
  if (command === "challenge" || command === "verify") return verifyDns(storage, { adminId, command, argument });
  return storage.transaction(async txn => {
    const state = await registry(txn);
    const args = argument.split(/\s+/);
    const name = args[0].toUpperCase();
    const next = args[1]?.toUpperCase();
    if (command === "add") {
      if (args.length !== 1 || !token.test(name) || state.names.includes(name) || state.names.length >= 25) {
        return { text: "Gunakan satu nama unik, 3–30 karakter huruf, angka atau tanda hubung. Maksimum 25 nama." };
      }
      state.names = [...state.names, name];
    } else if (command === "rename" || command === "remove") {
      if (!state.names.includes(name) || (command === "remove" && args.length !== 1) ||
          (command === "rename" && (args.length !== 2 || !token.test(next) || state.names.includes(next)))) {
        return { text: "Periksa nama lama dan nama baru di /brand_list." };
      }
      state.names = command === "rename" ? state.names.map(x => x === name ? next : x) : state.names.filter(x => x !== name);
      if (command === "rename") state.domains = state.domains.map(x => x.brand === name ? { ...x, brand: next } : x);
    } else if (command === "allow") {
      const domain = parseHttps("https://" + args[1]);
      const proof = parseHttps(args[2]);
      if (args.length !== 3 || !state.names.includes(name) || !domain || domain.hostname !== args[1]?.toLowerCase() || !proof ||
          argument.length > 1400 || state.domains.length >= 50) return { text: "Gunakan /brand_allow <nama> <domain> <URL bukti HTTPS>." };
      if (state.domains.some(x => x.host === domain.hostname)) return { text: "Domain sudah tercatat." };
      state.domains.push({ brand: name, host: domain.hostname, proof: proof.href, at: Date.now(), adminId });
    } else if (command === "revoke") {
      if (args.length !== 1 || !state.domains.some(x => x.host === args[0].toLowerCase())) return { text: "Domain belum tercatat." };
      state.domains = state.domains.filter(x => x.host !== args[0].toLowerCase());
    } else if (command === "review") {
      let url;
      try { url = canonicalUrl(new URL(args[0])); } catch { return { text: "Target URL tidak valid." }; }
      const host = new URL(url).hostname;
      const proof = parseHttps(args[1]);
      if (args.length !== 2 || !proof || argument.length > 2100 || hostMatches(proof.hostname, host) || hostMatches(host, proof.hostname) ||
          state.domains.some(x => hostMatches(host, x.host))) return { text: "Gunakan target nonresmi dan sumber HTTPS independen." };
      const now = Date.now();
      state.reviews = state.reviews.filter(item => item.until > now && item.url !== url).slice(-49);
      state.reviews.push({ url, proof: proof.href, adminId, until: now + 3600000 });
    } else return { text: "Perintah perlindungan merek tidak dikenal." };
    await txn.put(registryKey, state);
    return { text: "Perubahan pemeriksaan merek disimpan.", markup: brandMenu };
  });
}

async function verifyDns(storage, { adminId, command, argument }) {
  const parts = argument.split(/\s+/);
  const input = parts.at(-1)?.toLowerCase();
  const domain = parseHttps("https://" + input);
  if (!domain || domain.hostname !== input || parts.length !== (command === "challenge" ? 2 : 1)) {
    return { text: "Gunakan /brand_challenge <nama> <domain> atau /brand_verify <domain>." };
  }
  const host = domain.hostname;
  const dnsName = "_google-link-reporter." + host;
  const key = "brand:dns:" + adminId;
  if (command === "challenge") {
    const brand = parts[0].toUpperCase();
    if (!(await registry(storage)).names.includes(brand)) return { text: "Merek belum terdaftar." };
    const token = "glr=" + crypto.randomUUID();
    await storage.put(key, { host, brand, token, until: Date.now() + 86400000 });
    return { text: "Pasang TXT pada " + dnsName + "\nNilai: " + token +
      "\nSetelah DNS tersedia, jalankan /brand_verify " + host + ". Tantangan berlaku 24 jam." };
  }
  const pending = await storage.get(key);
  if (!pending || pending.host !== host || pending.until <= Date.now()) return { text: "Tantangan DNS tidak tersedia atau kedaluwarsa." };
  const proof = "https://dns.google/resolve?" + new URLSearchParams({ name: dnsName, type: "TXT" });
  let verified = false;
  try {
    const response = await fetch(proof, { redirect: "error", signal: AbortSignal.timeout(4000) });
    const data = response.ok ? await response.json() : null;
    verified = data?.Status === 0 && Array.isArray(data.Answer) &&
      data.Answer.some(row => row.type === 16 && row.name?.toLowerCase() === dnsName + "." && row.data === '"' + pending.token + '"');
  } catch { return { text: "Resolver DNS belum dapat diperiksa. Coba lagi setelah DNS tersedia." }; }
  if (!verified) return { text: "TXT yang cocok belum ditemukan. Pastikan nama dan nilai sama dengan tantangan." };
  return storage.transaction(async txn => {
    const current = await txn.get(key);
    const state = await registry(txn);
    if (current?.token !== pending.token || current.until <= Date.now() || !state.names.includes(pending.brand)) {
      return { text: "Tantangan DNS atau daftar merek berubah. Mulai verifikasi baru." };
    }
    if (state.domains.some(item => item.host === host)) return { text: "Domain sudah tercatat." };
    if (state.domains.length >= 50) return { text: "Daftar perlindungan sudah mencapai 50 domain." };
    state.domains.push({ brand: pending.brand, host, proof, at: Date.now(), adminId, method: "dns-txt" });
    await txn.put(registryKey, state);
    await txn.delete(key);
    return { text: "Kontrol DNS terverifikasi dan domain ditambahkan ke perlindungan.", markup: brandMenu };
  });
}

export async function brandHold(env, adminId, urls) {
  if (env.BRAND_PROTECTION_ENABLED !== "true") return null;
  const object = env.TELEGRAM_UPDATES.idFromName("brand:protection:v1");
  const result = await env.TELEGRAM_UPDATES.get(object).fetch("https://updates/brand", {
    method: "POST", body: JSON.stringify({ adminId, command: "check", argument: urls })
  });
  if (!result.ok) throw new Error("Brand registry unavailable");
  return (await result.json()).text ?? null;
}
