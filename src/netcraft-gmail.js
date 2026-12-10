const key = "reporter-gmail:v1";
const emailPattern = /^[a-z0-9][a-z0-9.+_-]{0,63}@gmail\.com$/;
const keyboard = rows => ({ inline_keyboard: rows });
const button = (text, action) => ({ text, callback_data: "netcraft:gmail:" + action });
export const gmailMenu = keyboard([[button("📧 Daftar Gmail", "list")]]);

export async function gmailDirectory(storage, env) {
  const saved = await storage.get(key);
  if (saved) return saved;
  const configured = (env.NETCRAFT_PRODUCTION_GMAIL_SEED ?? env.NETCRAFT_PRODUCTION_REPORTER_EMAIL ?? "").split(",");
  const addresses = [...new Set(configured.map(value => value.trim().toLowerCase()).filter(value => emailPattern.test(value)))].slice(0, 20);
  const entries = addresses.map((email, index) => ({ id: String(index), email }));
  return { entries, selections: {}, nextId: entries.length, revision: 0,
    defaultId: entries.find(entry => entry.email === env.NETCRAFT_PRODUCTION_REPORTER_EMAIL?.trim().toLowerCase())?.id ?? entries[0]?.id };
}

export function selectedEmail(directory, adminId) {
  return directory.entries.find(entry => entry.id === (directory.selections[adminId] ?? directory.defaultId))?.email;
}

export async function manageGmail(txn, directory, adminId, action, argument) {
  const chosen = selectedEmail(directory, adminId);
  const entry = directory.entries.find(item => item.id === argument);
  const home = keyboard([
    [button("✅ Pilih Gmail", "pick"), button("🔄 Ganti Gmail", "pick")],
    [button("➕ Tambah Gmail", "add"), button("🗑 Hapus Gmail", "delete")],
    [button("⭐ Jadikan Default", "default"), button("🔙 Kembali", "back")]
  ]);
  if (action === "back") return { text: "Menu Production.", markup: gmailMenu };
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
    directory.defaultId ??= id;
  } else if (["pick", "delete", "default"].includes(action)) {
    if (!argument) {
      return { text: directory.entries.length ? "Pilih Gmail untuk tindakan ini." : "Daftar Gmail kosong.",
        markup: keyboard([...directory.entries.map(item => [button(
          (item.email === chosen ? "✅ " : "") + item.email, action + ":" + item.id
        )]), [button("🔙 Kembali", "list")]]) };
    }
    if (!entry) return { text: "Gmail sudah tidak tersedia. Buka daftar terbaru.", markup: gmailMenu };
    if (action === "pick") directory.selections[adminId] = entry.id;
    if (action === "default") directory.defaultId = entry.id;
    if (action === "delete") {
      directory.entries = directory.entries.filter(item => item.id !== entry.id);
      if (directory.defaultId === entry.id) delete directory.defaultId;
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
    (item.email === selected ? "✅ " : "") + (item.id === directory.defaultId ? "⭐ " : "") + item.email
  ).join("\n") || "Daftar kosong."), markup: home, picked: action === "pick" };
}
