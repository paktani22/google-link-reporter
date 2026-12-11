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

## Tahap 2 · Netcraft Sandbox

Kode Tahap 1 tersimpan sebagai commit `00ca290` dan tag `stage-1-recovery`. Jalankan `node test/netcraft.mjs` untuk menguji Tahap 2. `wrangler.toml` menetapkan `NETCRAFT_SANDBOX_ENABLED` agar build GitHub dan deploy manual sama-sama mengaktifkan Sandbox. Simpan `NETCRAFT_ADMIN_IDS` sebagai Cloudflare Secret berisi daftar ID pengguna Telegram numerik yang dipisahkan koma. Perintah Sandbox hanya berlaku di chat pribadi.

1. Buat draf dengan `/report https://example.com`.
2. Isi keterangan faktual dengan `/reason <keterangan uji>`. Bot menampilkan draf dan kode konfirmasi.
3. Jalankan `/confirm <kode>` untuk mengirim pengujian, atau `/cancel` untuk membatalkan draf.
4. Gunakan `/status` untuk membaca respons Sandbox. Bot memberi label **status contoh** untuk UUID yang seluruhnya berisi 32 huruf `a`. Respons Sandbox tidak membuktikan pemrosesan URL secara individual. UUID hanya ditampilkan di chat pribadi admin.

Klien hanya mengirim ke `POST /api/v3/test/report/urls` dan membaca `GET /api/v3/test/submission/{uuid}`. Uji dengan email contoh dan tanpa API key atau screenshot menghasilkan HTTP 200 untuk kedua operasi. Email dan daftar URL diwajibkan skema. Keterangan dan screenshot opsional. Netcraft mendokumentasikan maksimum 1.000 URL per pengajuan serta HTTP 429, sementara angka batas waktu dan tarif tidak tercantum dalam spesifikasi yang diperiksa. Lihat [OpenAPI resmi](https://report.netcraft.com/api/v3/api.json) dan [FAQ Netcraft](https://report.netcraft.com/faqs).

Netcraft mendokumentasikan phishing, malware, web shell, dan sejumlah jenis penipuan. Istilah *scambling* mencakup penipuan terkait perjudian. Dokumentasi yang diperiksa belum menetapkan kategori untuk aktivitas perjudian tanpa bukti penipuan atau ancaman siber. Bot mengirim uji sintetis tanpa tag ancaman. Lihat [penjelasan Netcraft mengenai scambling](https://www.netcraft.com/blog/2026-world-cup-scams-targeting-fans).

Durable Object mencegah konfirmasi ganda lintas admin untuk setiap URL uji. Pengajuan terkonfirmasi berjarak minimal satu jam. Jika koneksi putus, waktu tunggu 15 detik habis, atau jawaban API tidak memastikan hasil, bot menahan pengajuan ulang URL tersebut sampai statusnya dapat dipastikan.

Runtime Cloudflare proyek menolak `redirect: "error"` sebelum permintaan dikirim. Klien memakai `redirect: "manual"` dan menolak respons HTTP 3xx tanpa membuka alamat tujuan.

Deployment Tahap 2 yang disetujui memakai Worker versi `4d8c63da-be08-4d37-89c7-35087d066dfd`. Untuk kembali ke Tahap 1 yang sudah diverifikasi, gunakan `npx wrangler rollback 50f7eba1-202d-4850-be52-9afbaa678b88 --name google-link-reporter`.

Pada 10 Desember 2026, pengujian dari akun admin dengan `https://example.com/netcraft-sandbox-verify` mengonfirmasi UUID yang sama pada konfirmasi dan `/status`, status `processing`, dan tepat satu ringkasan di grup. Kedua URL dari percobaan sebelumnya tetap diblokir dari pengajuan ulang.

Pemeriksaan lanjutan menemukan bahwa Sandbox mengembalikan JSON identik untuk UUID contoh dan UUID sintetis pembanding. Daftar hasil Sandbox juga tidak memuat URL yang dikirim. Pengujian tersebut membuktikan koneksi dan alur bot saja.

### Referensi Production API

Netcraft Support mengonfirmasi lewat tiket SUPPORT-200145 pada 10 Desember 2026 bahwa endpoint pelaporan URL Production gratis, tidak memerlukan akun atau API key, dan boleh dipakai oleh integrasi Telegram. Email pelapor wajib. Batas resmi adalah 1.000 URL per pengajuan dan 50 pengajuan per jam, dihitung per batch. API dapat mengembalikan HTTP 429. Isi `source` hanya jika Netcraft menerbitkan UUID sumber. Laporkan URL spesifik dengan dasar dugaan phishing, penipuan, malware, atau aktivitas berbahaya lainnya. Aktivitas perjudian saja tidak memenuhi syarat. [OpenAPI Netcraft](https://report.netcraft.com/api/v3/api.json)

Untuk verifikasi individual di kemudian hari, gunakan UUID pengajuan dari respons production, baca `GET /api/v3/submission/{uuid}`, lalu cocokkan URL yang dilaporkan dengan catatan dan `url_state` dari `GET /api/v3/submission/{uuid}/urls`. Periksa pagination bila ada beberapa URL. Endpoint `POST /api/v3/submission/{uuid}/url_uuids` mendokumentasikan cara mendapatkan UUID untuk URL tertentu setelah pemrosesan. Simpan UUID pengajuan secara privat karena tautan hasil dapat dibuka oleh siapa pun yang memilikinya. [OpenAPI Netcraft](https://report.netcraft.com/api/v3/api.json) · [FAQ Netcraft](https://report.netcraft.com/faqs)

## Tahap 3A · Production satu pengajuan

Perintah Production di chat pribadi admin adalah `/prod_report <URL>`, `/prod_reason <alasan faktual>`, `/prod_confirm <kode>`, `/prod_cancel`, dan `/prod_status`. Untuk membuat draf multi-URL, tempel URL satu per baris dalam pesan `/prod_report` yang sama. Bot menolak baris tidak valid, menghapus duplikat, dan menampilkan semua URL unik beserta alasannya. Maksimum 1.000 URL unik mengikuti panduan Netcraft, dengan batas panjang pesan Telegram. Draf multi-URL hanya untuk peninjauan. Pengiriman resmi tetap terbatas satu URL dan satu percobaan. Admin dapat mengonfirmasi draf satu URL dengan tombol **Konfirmasi Production** atau kode. Sertakan fakta atau rujukan yang relevan dalam alasan. Netcraft menerima alasan sebagai `urls[0].reason` dan email pelapor dari konfigurasi Worker. Negara akses hanya boleh disertakan bila diketahui. Sandbox tetap memakai perintah tanpa awalan `prod_`.

Menu **📧 Daftar Gmail** muncul di `/start` dan `/help` untuk admin di chat pribadi. Menu dibuka juga dengan `/prod_gmail`. Daftar awal berasal dari Cloudflare Secret `NETCRAFT_PRODUCTION_GMAIL_SEED`; perubahan daftar, pilihan admin, dan default tersimpan di Durable Object. Setelah `/prod_reason`, pilih Gmail untuk meninjau draf lengkap. Daftar kontak tidak memberikan izin penggunaan sebagai pengirim. Pengiriman hanya menerima alamat Cloudflare Secret `NETCRAFT_PRODUCTION_REPORTER_EMAIL` atau alamat tambahan yang persetujuan pemiliknya telah diverifikasi dan dimasukkan ke Secret `NETCRAFT_PRODUCTION_GMAIL_AUTHORIZED`.

Flag `NETCRAFT_PRODUCTION_ENABLED` bernilai `false`. Persetujuan eksternal mengikat URL, alasan faktual, dan Gmail yang sama dengan ringkasan. Gunakan `approvalDigest({ url, reason, email })` untuk Secret `NETCRAFT_PRODUCTION_APPROVED_SHA256`. Perubahan pilihan membuat kode konfirmasi baru. Hash lama tanpa email tidak berlaku. Aktivasi flag untuk satu pengujian masih memerlukan persetujuan final atas draf dan bukti terkini.

Durable Object mengunci satu percobaan sebelum memanggil Netcraft. Penolakan, timeout, dan respons yang meragukan menahan percobaan berikutnya. Chat pribadi admin menampilkan UUID, tombol status API, dan tautan hasil browser `https://report.netcraft.com/submission/{uuid}`. Grup menerima ringkasan tanpa UUID atau email. Penerimaan HTTP dan UUID dilaporkan terpisah dari kecocokan URL, klasifikasi URL, dan tindakan Netcraft.

Jalur operasional disiapkan dengan `NETCRAFT_OPERATIONAL_ENABLED=false`. Setelah admin meninjau sumber bukti independen dan memberi persetujuan eksplisit, konfigurasi `NETCRAFT_OPERATIONAL_APPROVAL` menerima JSON berisi `digest`, `evidenceUrl` HTTPS, dan `expiresAt` ISO UTC. Jendela persetujuan maksimal satu jam. Pemeriksaan format sumber tidak menggantikan penilaian bukti. Pengiriman tetap memerlukan flag Production, Gmail berizin, dan konfirmasi Telegram. Reservasi lintas admin dan Gmail berlaku per URL. Worker membatasi 50 percobaan dalam satu jam bergulir, mematuhi `Retry-After`, dan menyimpan hasil agar `/prod_status <UUID>` tetap bisa dibaca pemiliknya ketika pengiriman dikunci lagi. Draf multi-URL tetap hanya untuk peninjauan.

Jalankan `node test/netcraft-production.mjs` dan `node test/netcraft.mjs`. Pengujian lokal memakai respons tiruan. Checkpoint rollback sebelum Tahap 3A adalah Git `stage-2-sandbox-config-verified` dan Cloudflare `227d0015-791e-44de-a802-881d36f95220`.
## CRDF Threat Center

Gunakan `/menu` di chat pribadi admin untuk memilih layanan. `/crdf_status` membaca status resmi, `/crdf_history` menampilkan riwayat, dan `/crdf_quota` membaca kuota resmi. Tempel satu URL per baris setelah `/crdf_report` dan gunakan `/crdf_add` untuk menambah URL dalam pesan tambahan, hingga 250 URL unik. Gunakan `/crdf_cancel` untuk membatalkan. CRDF v2 menerima daftar URL saja. Daftar Gmail tetap khusus alur Netcraft.

Worker memakai Secret `CRDF_API_KEY`. Secret `CRDF_VERIFIED_TEST_RECEIPT` menyimpan referensi dan URL uji yang sudah diterima untuk pembacaan status serta pencegahan pengiriman ulang. `CRDF_PRODUCTION_ENABLED` tetap `false`. Pengiriman berikutnya memerlukan persetujuan khusus atas daftar URL yang sama, digest `crdfApprovalDigest(urls)` di Secret `CRDF_APPROVED_SHA256`, dan konfirmasi admin. Percobaan dicadangkan per URL sebelum satu POST. Batas lokal dua permintaan per menit dan 200 per hari melindungi key bersama. Saat penyedia mengembalikan `Retry-After`, permintaan berikutnya menunggu. Respons tidak pasti tidak memicu retry POST. Gunakan `node test/crdf.mjs` untuk regresi lokal.
## Spamhaus Submission Portal

Spamhaus menerima satu URL per pengajuan. Dari chat pribadi admin, gunakan `/spamhaus_report <URL>`, `/spamhaus_reason <alasan faktual>`, tombol konfirmasi, `/spamhaus_cancel`, dan `/spamhaus_status`. Bot memakai kategori `phish` yang diverifikasi dari API. Gmail pelapor tidak dikirim karena field itu tidak ada pada payload URL.

Status membaca halaman pertama daftar resmi dan mencocokkan ID serta URL. Hasil yang tidak ditemukan di halaman tersebut belum terverifikasi. Daftar resmi mencakup 30 hari. Key dan bukti pengajuan awal berasal dari Secret `SPAMHAUS_API_KEY` dan `SPAMHAUS_VERIFIED_TEST_RECEIPT`. Pengiriman terkunci secara default. `SPAMHAUS_APPROVAL` harus berisi `digest` yang dihasilkan `spamhausApprovalDigest(url, reason)`, `evidenceUrl` HTTPS, dan `expiresAt` maksimal satu jam. Lakukan tinjauan manual bukti sebelum menerbitkan approval. Percobaan dicadangkan per URL, tanpa retry otomatis. Worker menghormati `Retry-After`; jeda satu jam bila header tidak tersedia adalah kebijakan lokal, bukan kuota penyedia.
