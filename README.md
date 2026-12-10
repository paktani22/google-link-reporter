# Google Link Reporter

Kirim `/start`, `/help`, atau satu hingga sepuluh URL HTTP(S) dalam chat pribadi dengan `@GoogleLinkReporter2026_bot`. Worker memeriksa Google Safe Browsing, status halaman, dan indikasi judi online, lalu mengirim ringkasan ke grup Telegram yang dikonfigurasi. Bot tidak mengirim laporan pelanggaran ke Google.

## Cloudflare Worker

Worker `google-link-reporter` menerima webhook di `https://google-link-reporter.zmendy56.workers.dev/`. `GET /` memeriksa apakah Worker tersedia. Telegram memakai `POST /` dengan header `X-Telegram-Bot-Api-Secret-Token`.

Pastikan Worker memiliki binding rahasia berikut.

- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_CHAT_ID`
- `GOOGLE_SAFE_BROWSING_KEY`
- `TELEGRAM_WEBHOOK_SECRET`, dengan nilai yang sama seperti `secret_token` saat memanggil `setWebhook`. Saat memperbarui webhook, pertahankan antrean Telegram dengan `drop_pending_updates: false`.

Binding SQLite Durable Object `TELEGRAM_UPDATES` mencatat ID update secara atomik sebelum pemrosesan. Klaim kedaluwarsa setelah 25 jam. Jika Telegram gagal mengonfirmasi pengiriman, Worker memberi tahu pengirim jika memungkinkan. Worker tidak mengirim ulang hasil yang status pengirimannya meragukan karena Telegram mungkin sudah menerima hasil pertama.

Kode polling lama berada di `bot.py`. Jalankan hanya jika bot sengaja dipindahkan ke mode polling. Flow produksi menggunakan Worker dan webhook.

## Verifikasi

1. Jalankan `node --check src/index.js` dan `npx wrangler deploy --dry-run`.
2. Pastikan Worker menghasilkan HTTP 200 untuk `GET /` dan HTTP 403 untuk `POST /` tanpa secret webhook.
3. Gunakan Telegram Bot API `getWebhookInfo` untuk memeriksa URL, jumlah update tertunda, dan error pengiriman. Jaga token tetap berada di pengelola rahasia.
4. Dari chat pribadi, kirim `/start`, `/help`, `https://example.com`, dan `https://localhost/`. Konfirmasi balasan dan satu laporan `example.com` di grup.

Pemulihan 10 Desember 2026 menggunakan versi `50f7eba1-202d-4850-be52-9afbaa678b88`. Pengujian Telegram mengonfirmasi kedua perintah, penolakan URL lokal, dan satu laporan `example.com` di grup dengan HTTP 200 serta tanpa kecocokan ancaman. Simulasi terpisah mencakup update duplikat, kegagalan Google Safe Browsing, dan penolakan pengiriman oleh Telegram.

## Rollback

Versi rollback setelah migrasi Durable Object adalah `1b87e114-c228-44e0-9d45-375b480f6f30`. Versi ini mempertahankan autentikasi webhook dan memakai pemeriksaan URL dari versi sebelum pemulihan. Perintah baru dan pencegahan duplikat perlu dipulihkan kembali melalui deployment versi perbaikan.

```sh
npx wrangler rollback 1b87e114-c228-44e0-9d45-375b480f6f30 --name google-link-reporter
```

Cloudflare membatasi rollback ke sebelum migrasi Durable Object. Pertahankan binding dan konfigurasi migrasi jika perlu membangun ulang versi rollback dari cadangan. Setelah rollback, periksa ulang HTTP dan webhook.
