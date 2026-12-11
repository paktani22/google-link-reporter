const key = "reporter-gmail:v1";
const emailPattern = /^[a-z0-9][a-z0-9.+_-]{0,63}@gmail\.com$/;
const keyboard = rows => ({ inline_keyboard: rows });
const button = (text, action) => ({ text, callback_data: "netcraft:gmail:" + action });
export const gmailMenu = keyboard([[button("📧 Daftar Gmail", "list")]]);

export function authorizedGmail(env, email) {
  return [env.NETCRAFT_PRODUCTION_REPORTER_EMAIL, ...(env.NETCRAFT_PRODUCTION_GMAIL_AUTHORIZED ?? "").split(",")]
    .some(value => email && value?.trim().toLowerCase() === email);
}

export async function gmailDirectory(storage, env) {
  const saved = await storage.get(key);
  const configured = (env.NETCRAFT_PRODUCTION_GMAIL_SEED ?? env.NETCRAFT_PRODUCTION_REPORTER_EMAIL ?? "").split(",");
  const addresses = [...new Set(configured.map(value => value.trim().toLowerCase()).filter(value => emailPattern.test(value)))].slice(0, 20);
  const entries = saved?.entries ?? addresses.map((email, index) => ({ id: String(index), email }));
  const directory = saved ?? { entries, selections: {}, nextId: entries.length, revision: 0 };
  const eligible = entries.filter(entry => authorizedGmail(env, entry.email));
  if (!eligible.some(entry => entry.id === directory.defaultId)) {
    directory.defaultId = eligible.find(entry => entry.email === env.NETCRAFT_PRODUCTION_REPORTER_EMAIL?.trim().toLowerCase())?.id ??
      eligible[0]?.id;
  }
  directory.selections = Object.fromEntries(Object.entries(directory.selections)
    .filter(([, id]) => eligible.some(entry => entry.id === id)));
  return directory;
}

export function selectedEmail(directory, adminId) {
  return directory.entries.find(entry => entry.id === (directory.selections[adminId] ?? directory.defaultId))?.email;
}

export async function manageGmail(txn, directory, adminId, action, argument, env) {
  const chosen = selectedEmail(directory, adminId);
  const entry = directory.entries.find(item => item.id === argument);
  const home = keyboard([
    [button("✅ Pilih Gmail", "pick"), button("🔄 Ganti Gmail", "pick")],
    [button("➕ Tambah Gmail", "add"), button("🗑 Hapus Gmail", "delete")],
    [button("⭐ Jadikan Default", "default"), button("🔙 Kembali", "back")]
  ]);
  if (action === "back") return { text: "Menu pelaporan.", markup: keyboard([[{ text: "Kembali ke menu utama", callback_data: "menu:home" }]]) };
  if (action === "add" && !argument) {
    return { text: "Gunakan /prod_gmail add alamat@gmail.com. Tambahkan hanya alamat yang diizinkan pemiliknya.", markup: gmailMenu };
  }
  if (action === "add") {
    const email = argument.toLowerCase();
    if (!emailPattern.test(email)) return { text: "Masukkan satu alamat Gmail yang valid.", markup: gmailMenu };
    if (directory.entries.some(item => item.email === email)) return { text: "Gmail sudah terdaftar.", markup: gmailMenu };
    if (directory.entries.length >= 20) return { text: "Daftar mencapai batas 20 Gmail.", markup: gmailMenu };
    const id = String(directory.nextId++);
    directory.entries.push({ id, email });
    if (authorizedGmail(env, email)) directory.defaultId ??= id;
  } else if (["pick", "delete", "default"].includes(action)) {
    if (!argument) {
      const options = action === "delete" ? directory.entries : directory.entries.filter(item => authorizedGmail(env, item.email));
      return { text: options.length ? "Pilih Gmail untuk tindakan ini." : "Tidak ada Gmail yang dapat digunakan untuk tindakan ini.",
        markup: keyboard([...options.map(item => [button(
          (item.email === chosen ? "✅ " : "") + item.email + (!authorizedGmail(env, item.email) ? " · Belum diizinkan" : ""), action + ":" + item.id
        )]), [button("🔙 Kembali", "list")]]) };
    }
    if (!entry) return { text: "Gmail sudah tidak tersedia. Buka daftar terbaru.", markup: gmailMenu };
    if (action !== "delete" && !authorizedGmail(env, entry.email)) {
      return { text: "Gmail ini belum diizinkan untuk Production. Verifikasi izin pemilik terlebih dahulu.", markup: gmailMenu };
    }
    if (action === "pick") directory.selections[adminId] = entry.id;
    if (action === "default") directory.defaultId = entry.id;
    if (action === "delete") {
      directory.entries = directory.entries.filter(item => item.id !== entry.id);
      if (directory.defaultId === entry.id) {
        directory.defaultId = directory.entries.find(item => authorizedGmail(env, item.email))?.id;
      }
      for (const id of Object.keys(directory.selections)) {
        if (directory.selections[id] === entry.id) delete directory.selections[id];
      }
    }
  } else if (action !== "list") {
    return { text: "Tindakan Gmail tidak dikenal.", markup: gmailMenu };
  }
  if (action !== "list" && action !== "pick") directory.revision = (directory.revision ?? 0) + 1;
  await txn.put(key, directory);
  const selected = selectedEmail(directory, adminId);
  return { text: "📧 Daftar Gmail\n" + (directory.entries.map(item =>
    (item.email === selected ? "✅ " : "") + (item.id === directory.defaultId ? "⭐ " : "") + item.email +
    (authorizedGmail(env, item.email) ? " · Diizinkan" : " · Belum diizinkan")
  ).join("\n") || "Daftar kosong."), markup: home, picked: action === "pick" };
}
