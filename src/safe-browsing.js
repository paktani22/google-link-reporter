const threatTypes = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"];
export const advisory = "https://developers.google.com/safe-browsing/v4/advisory";
export const protectionNotice = "Pemeriksaan daftar Google Safe Browsing dapat melewatkan ancaman atau memberi peringatan keliru. " + advisory;
export const authorizationHold = "Google Safe Browsing: dijeda sampai izin penggunaan dan pembatasan key terverifikasi.";

export function safeBrowsingAuthorized(env) {
  return env.GOOGLE_SAFE_BROWSING_USE_AUTHORIZED === "true";
}

export function googleFinding(types) {
  return types.length ? "Google Safe Browsing: URL ini berpotensi berbahaya (" + types.join(", ") + "). " + protectionNotice :
    "Google Safe Browsing: Tidak ada kecocokan saat diperiksa. Hasil ini tidak menjamin keamanan URL.";
}

export async function checkGoogle(links, key, signal) {
  const endpoint = new URL("https://safebrowsing.googleapis.com/v4/threatMatches:find");
  endpoint.searchParams.set("key", key);
  const response = await fetch(endpoint.href, {
    method: "POST", redirect: "manual", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      client: { clientId: "google-link-reporter", clientVersion: "1.0" },
      threatInfo: { threatTypes, platformTypes: ["ANY_PLATFORM"], threatEntryTypes: ["URL"],
        threatEntries: links.map(url => ({ url })) }
    }), signal
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw Object.assign(new Error("Google Safe Browsing HTTP " + response.status), { http: response.status });
  }
  const data = await response.json();
  if (!data || typeof data !== "object" || Array.isArray(data) ||
      (data.matches !== undefined && (!Array.isArray(data.matches) ||
        data.matches.some(match => !threatTypes.includes(match?.threatType)))) ||
      (data.matches === undefined && Object.keys(data).length !== 0)) {
    throw new Error("Respons Google Safe Browsing tidak valid");
  }
  return data.matches ?? [];
}
