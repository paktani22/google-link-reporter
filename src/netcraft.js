const sandbox = "https://report.netcraft.com/api/v3/test";
const testUrl = "https://example.com/";
const recheckUrl = "https://example.com/netcraft-sandbox-retest";
const verificationUrl = "https://example.com/netcraft-sandbox-verify";
const configCheckUrl = "https://example.com/netcraft-sandbox-config-check";
const allowedUrls = new Set([testUrl, recheckUrl, verificationUrl, configCheckUrl]);
const hour = 60 * 60 * 1000;
const uuidPattern = /^[A-Za-z0-9_-]{16,128}$/;
const sampleUuid = "a".repeat(32);

export const netcraftHelp =
  "Sandbox admin: /report https://example.com, /reason <keterangan uji>, /confirm <kode>, /status, /cancel.";

export function netcraftCommand(text) {
  const match = /^\/(report|reason|confirm|status|cancel)(?:@GoogleLinkReporter2026_bot)?(?:\s+([\s\S]*))?$/i.exec(text);
  return match && { command: match[1].toLowerCase(), argument: match[2]?.trim() ?? "" };
}

export function isNetcraftAdmin(env, id) {
  return Number.isSafeInteger(id) && (env.NETCRAFT_ADMIN_IDS ?? "")
    .split(",").some(value => value.trim() === String(id));
}

async function callSandbox(path, body) {
  const signal = AbortSignal.timeout(15000);
  try {
    const response = await fetch(sandbox + path, {
      method: body ? "POST" : "GET",
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
      redirect: "manual",
      signal
    });
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      return { status: response.status, data: null };
    }
    return { status: response.status, data: await response.json().catch(() => null) };
  } catch (error) {
    console.error("Koneksi Netcraft Sandbox gagal", {
      operation: body ? "submit" : "status",
      timeout: signal.aborted,
      errorType: error instanceof TypeError ? "TypeError" : "request-error"
    });
    return { status: 0, data: null };
  }
}

export async function processNetcraft(storage, { adminId, command, argument }) {
  const key = "draft:" + adminId;
  const action = await storage.transaction(async txn => {
    const draft = await txn.get(key);
    if (command === "report") {
      if (!allowedUrls.has(argument)) return { text: "Gunakan /report https://example.com untuk Sandbox." };
      if (draft?.state === "draft" || (draft?.state === "sending" && draft.expires > Date.now())) {
        return { text: "Selesaikan draf yang ada atau gunakan /cancel." };
      }
      await txn.put(key, { state: "draft", url: argument });
      return { text: "Draf Sandbox dibuat untuk " + argument + ". Tambahkan keterangan dengan /reason <keterangan uji>." };
    }
    if (!draft) return { text: "Belum ada draf atau pengujian Sandbox." };
    if (command === "cancel") {
      if (draft.state !== "draft") return { text: "Hanya draf yang belum dikirim yang bisa dibatalkan." };
      await txn.delete(key);
      return { text: "Draf Sandbox dibatalkan." };
    }
    if (command === "status") {
      return draft.state === "accepted" ? { lookup: draft.uuid } :
        { text: { draft: "Status Sandbox: draf.", sending: "Status Sandbox: permintaan sedang dikirim atau belum terkonfirmasi.",
          failed: "Status Sandbox: pengujian gagal.", unknown: "Status Sandbox: hasil pengiriman belum terkonfirmasi." }[draft.state] };
    }
    if (draft.state !== "draft") return { text: "Permintaan ini sudah dicatat. Gunakan /status." };
    if (command === "reason") {
      if (!argument || argument.length > 1000) return { text: "Masukkan keterangan uji faktual sepanjang 1–1000 karakter." };
      const code = crypto.randomUUID();
      await txn.put(key, { ...draft, reason: argument, code });
      return { text: `Draf Sandbox\nURL: ${draft.url}\nKeterangan uji: ${argument}\n\n/confirm ${code}\n/cancel` };
    }
    if (!draft.reason || argument !== draft.code) return { text: "Gunakan kode /confirm dari ringkasan draf terbaru." };
    const now = Date.now();
    const guardKey = "submission:" + draft.url;
    const guard = await txn.get(guardKey);
    if ((draft.url === testUrl && await txn.get("nextSubmission")) || (guard && !guard.retryAfter)) {
      return { text: "Pengajuan sebelumnya belum terkonfirmasi. Pengiriman ulang URL ini diblokir sampai statusnya dapat dipastikan." };
    }
    if (guard?.retryAfter > now) return { text: "Permintaan Sandbox untuk URL ini baru saja dikirim. Gunakan /status atau coba lagi setelah satu jam." };
    await txn.put(guardKey, { code: draft.code });
    await txn.put(key, { state: "sending", code: draft.code, expires: now + hour });
    return { submit: draft, guardKey };
  });

  if (action.lookup) {
    const result = await callSandbox("/submission/" + action.lookup);
    const state = result.data?.pending === 1 ? "pending" : result.data?.state;
    const states = ["pending", "processing", "no threats", "suspicious", "malicious"];
    if (result.status === 200 && states.includes(state)) {
      const kind = action.lookup === sampleUuid ? "Status contoh Sandbox: " : "Status yang dilaporkan Sandbox: ";
      return { text: kind + state + ".\nUUID: " + action.lookup +
        "\nRespons Sandbox tidak memverifikasi pemrosesan URL secara individual." };
    }
    return { text: sandboxFailure(result.status, "Status Sandbox belum dapat diverifikasi") };
  }
  if (!action.submit) return action;

  const result = await callSandbox("/report/urls", {
    email: "telegram-sandbox@example.com",
    urls: [{ url: action.submit.url, reason: "Sandbox test only. No violation is alleged. " + action.submit.reason }]
  });
  const uuid = result.data?.uuid;
  const accepted = result.status === 200 && typeof uuid === "string" && uuidPattern.test(uuid);
  const redirected = result.status >= 300 && result.status < 400;
  const unknown = !accepted && (result.status === 0 || result.status >= 500 || result.status === 200 || redirected);
  await storage.transaction(async txn => {
    const current = await txn.get(key);
    if (current?.state === "sending" && current.code === action.submit.code) {
      await txn.put(key, { state: accepted ? "accepted" : unknown ? "unknown" : "failed", ...(accepted && { uuid }) });
    }
    const guard = await txn.get(action.guardKey);
    if (guard?.code === action.submit.code && !unknown) {
      await txn.put(action.guardKey, { ...guard, retryAfter: Date.now() + hour });
    }
  });
  if (!accepted) return { text: sandboxFailure(result.status, "Pengajuan Sandbox belum terkonfirmasi"), group: "NETCRAFT SANDBOX\nPengajuan uji " + action.submit.url + " belum terkonfirmasi." };
  const response = uuid === sampleUuid ? "Netcraft mengembalikan UUID contoh Sandbox." : "Netcraft mengembalikan UUID Sandbox.";
  return {
    text: response + "\nUUID: " + uuid + "\nGunakan /status untuk membaca respons Sandbox. Pemrosesan URL belum diverifikasi.",
    group: "NETCRAFT SANDBOX\n" + action.submit.url + "\n" + response + " Pemrosesan URL belum diverifikasi. Tidak ada laporan resmi."
  };
}

function sandboxFailure(status, description) {
  if (status === 429) return description + ". Netcraft membatasi laju permintaan (HTTP 429).";
  if (status >= 300 && status < 400) return description + ". Pengalihan Sandbox ditolak.";
  if (!status) return description + ". Waktu tunggu habis atau koneksi gagal.";
  return description + " (HTTP " + status + ").";
}
