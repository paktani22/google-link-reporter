import { readFileSync } from "node:fs";

const provider = process.argv[2];
const inputMode = process.argv[3];
if (!["google", "urlscan"].includes(provider) || ![undefined, "--stdin", "--no-key"].includes(inputMode)) {
  console.error("Usage: node scripts/check-reputation-api.mjs google|urlscan [--stdin|--no-key]");
  process.exit(2);
}

const envName = provider === "google" ? "GOOGLE_SAFE_BROWSING_KEY" : "URLSCAN_API_KEY";
const key = inputMode === "--stdin" ? readFileSync(0, "utf8").trim()
  : inputMode === "--no-key" ? "" : process.env[envName]?.trim();
if (!key && inputMode !== "--no-key") {
  console.log(JSON.stringify({ provider, result: "credential-not-available" }));
  process.exit(2);
}

const hosts = ["https://www.iana.org/domains"];
const googleTypes = ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"];
const safeReasons = new Set(["API_KEY_INVALID", "API_KEY_SERVICE_BLOCKED", "API_KEY_HTTP_REFERRER_BLOCKED",
  "API_KEY_IP_ADDRESS_BLOCKED", "API_KEY_ANDROID_APP_BLOCKED", "API_KEY_IOS_APP_BLOCKED",
  "SERVICE_DISABLED", "RATE_LIMIT_EXCEEDED", "CONSUMER_INVALID", "BILLING_DISABLED"]);
const headers = key ? { "x-goog-api-key": key } : {};

async function google(version, targets) {
  const endpoint = new URL(version === 4 ? "/v4/threatMatches:find" : "/v5/urls:search",
    "https://safebrowsing.googleapis.com");
  if (version === 5) for (const url of targets) endpoint.searchParams.append("urls", url);
  const response = await fetch(endpoint, {
    method: version === 4 ? "POST" : "GET",
    headers: { ...headers, ...(version === 4 && { "Content-Type": "application/json" }) },
    ...(version === 4 && { body: JSON.stringify({
      client: { clientId: "google-link-reporter", clientVersion: "1.0" },
      threatInfo: { threatTypes: googleTypes, platformTypes: ["ANY_PLATFORM"], threatEntryTypes: ["URL"],
        threatEntries: targets.map(url => ({ url })) }
    }) }),
    redirect: "error", signal: AbortSignal.timeout(6000)
  });
  const payload = await response.json().catch(() => null);
  const details = payload?.error?.details;
  const reasons = Array.isArray(details) ? details.map(detail => detail?.reason).filter(reason => safeReasons.has(reason)) : [];
  const items = version === 4 ? payload?.matches : payload?.threats;
  const responseShape = Boolean(payload && !Array.isArray(payload) && typeof payload === "object" &&
    (items === undefined || Array.isArray(items)) && !payload.error &&
    (version === 4 ? Object.keys(payload).every(field => field === "matches")
      : typeof payload.cacheDuration === "string"));
  console.log(JSON.stringify({ provider, version, authenticatedProbe: Boolean(key), http: response.status,
    reasons: [...new Set(reasons)], validResult: response.ok && responseShape,
    ...(response.ok && responseShape && { matchCount: items?.length ?? 0 }) }));
}

async function urlscan() {
  const endpoint = new URL("/api/v1/search/", "https://urlscan.io");
  endpoint.search = new URLSearchParams({ q: "task.visibility:public AND page.domain:iana.org AND date:>now-7d", size: "1" });
  const response = await fetch(endpoint, { headers: key ? { "API-Key": key } : {}, redirect: "error",
    signal: AbortSignal.timeout(6000) });
  const data = await response.json().catch(() => null);
  const scope = response.headers.get("X-Rate-Limit-Scope");
  const quota = field => {
    const value = response.headers.get("X-Rate-Limit-" + field);
    return /^\d{1,12}$/.test(value ?? "") ? Number(value) : null;
  };
  console.log(JSON.stringify({ provider, authenticatedProbe: Boolean(key), http: response.status,
    validResult: response.ok && Array.isArray(data?.results),
    ...(response.ok && Array.isArray(data?.results) && { resultCount: data.results.length }),
    rate: { scope: /^[a-z-]{1,30}$/i.test(scope ?? "") ? scope : null, remaining: quota("Remaining"), limit: quota("Limit") } }));
}

try {
  if (provider === "google") {
    await google(4, hosts);
    await google(5, hosts);
  } else {
    await urlscan();
  }
} catch (error) {
  console.log(JSON.stringify({ provider, result: error.name === "TimeoutError" ? "timeout" : "transport-error" }));
  process.exitCode = 1;
}
