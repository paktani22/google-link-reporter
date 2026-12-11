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

## Penggunaan operasional melalui Telegram

Buka chat pribadi bot dengan akun admin, lalu gunakan `/start` atau `/menu`. Pilih layanan, buat draf, dan tinjau bukti untuk setiap URL. Setiap pengiriman membutuhkan konfirmasi baru. Setelah memasukkan sumber HTTPS publik yang terpisah dari target, pastikan sumber tersebut benar-benar mendukung alasan pelaporan. Bot memeriksa format dan host sumber. Isi, relevansi, serta kebaruan bukti dinilai oleh admin. Bukti draf kedaluwarsa setelah satu jam. Perbarui bukti untuk mendapatkan tombol baru. Jika URL, alasan, atau Gmail berubah, tinjau ringkasan terbaru dan gunakan konfirmasi baru.

| Layanan | Buat dan konfirmasi | Status dan riwayat |
| --- | --- | --- |
| Netcraft | `/prod_report <URL>`, balas permintaan alasan, pilih Gmail berizin, lalu `/prod_evidence <URL HTTPS>`. Tinjau dan tekan **Konfirmasi Production** atau batalkan dengan `/prod_cancel`. | `/prod_status [UUID]`, `/prod_history`, serta tombol hasil browser dan status API. |
| CRDF | `/crdf_report <URL>`, satu URL per baris. Gunakan `/crdf_add` untuk menambah URL. Sertakan `/crdf_evidence <URL HTTPS>` yang mendukung seluruh daftar. Tinjau dan tekan **Konfirmasi CRDF** atau batalkan dengan `/crdf_cancel`. | `/crdf_status [referensi] [halaman]` menunjukkan status per URL. `/crdf_history` dan `/crdf_quota` menampilkan riwayat dan kuota. |
| Spamhaus | `/spamhaus_report <URL>`, `/spamhaus_reason <alasan faktual>`, lalu `/spamhaus_evidence <URL HTTPS>`. Tinjau dan tekan **Konfirmasi Spamhaus** atau batalkan dengan `/spamhaus_cancel`. | `/spamhaus_status [ID]` membaca pengajuan terbaru atau ID pilihan dari halaman resmi terbaru. `/spamhaus_history` membaca riwayat URL hingga 30 hari. |

Gmail hanya digunakan untuk Netcraft. Buka **Daftar Gmail** atau `/prod_gmail` untuk mengelola pilihan. Alamat pengirim harus sudah diizinkan melalui konfigurasi akun. CRDF menerima daftar URL dan Spamhaus menerima satu URL phishing serta alasannya. Bukti tersimpan sebagai bagian dari catatan percobaan admin. Bila rujukan perlu diteruskan ke Netcraft atau Spamhaus, sertakan rujukan dalam alasan faktual.

Netcraft dibatasi satu URL per pengiriman dan 50 percobaan per jam bergulir. CRDF mendukung sampai 250 URL unik dan menerapkan batas lokal dua permintaan per menit serta 200 per hari. Bulk CRDF diuji secara lokal dan belum diverifikasi LIVE. Spamhaus menerima satu URL per pengiriman dan menghormati `Retry-After`. Kuota numerik Spamhaus belum dikonfirmasi. Ketiga layanan mencadangkan URL sebelum POST dan menahan percobaan ulang jika penerimaan tidak pasti. Status penerimaan dan klasifikasi atau listing ditampilkan terpisah.

Mode operasional menggunakan `TELEGRAM_DRAFT_APPROVAL_ENABLED` dan flag Production per layanan. Jika perlu menghentikan pengiriman, nonaktifkan flag Production layanan terkait. Versi rollback sebelum aktivasi adalah Worker `978a0836-d1db-47be-95b3-42f9307c9655`. Rollback kode tidak menghapus catatan Durable Object atau membuka blokir percobaan lama. Jalankan seluruh file `test/*.mjs` dengan Node.js. Suite menggunakan respons API tiruan.

### Alasan, izin Gmail, dan perlindungan domain

Setelah `/prod_report`, kirim alasan sebagai teks biasa ketika draf menunggu alasan, balas langsung pada pesan draf terbaru, atau gunakan `/prod_reason`. Kiriman yang hanya berisi URL mengikuti pemeriksaan URL biasa. Untuk mengubah alasan yang sudah terisi, balas pesan draf terbaru atau gunakan `/prod_reason`. Bot memperbarui konfirmasi ketika isi draf berubah.

Daftar Gmail membedakan alamat terdaftar dari alamat yang dapat mengirim. Setelah pemilik memberi izin, operator menambahkan alamat ke Secret `NETCRAFT_PRODUCTION_GMAIL_AUTHORIZED` melalui Cloudflare. Daftar ini terpisah dari penyimpanan kontak Telegram. Pemilihan dan default hanya tersedia untuk alamat berizin.

Dari `/menu`, buka **Daftar Nama Situs** atau **Perlindungan Domain Resmi**. Daftar awal berisi DEWA88, KAYABET99, DEWALANGIT, INDOTOTO, DEWATOTO, MJTOTO, dan RAJA88. Untuk mengisi daftar domain resmi, verifikasi kepemilikan melalui bukti yang dapat diperiksa sebelum menjalankan `/brand_allow <nama> <domain> <URL bukti HTTPS>`. Daftar domain resmi mulai kosong. Admin dapat mencatat satu hasil peninjauan kepemilikan nonresmi dengan `/brand_review <URL target> <URL bukti HTTPS>`. Peninjauan berlaku satu jam dan tetap memerlukan bukti ancaman terpisah sebelum pengiriman.

Ketiga penyedia menahan draf dan konfirmasi untuk domain resmi serta subdomainnya. Nama yang ditemukan pada hostname tanpa tinjauan kepemilikan juga ditahan. Pemeriksaan ini memakai kemiripan literal untuk menentukan kebutuhan tinjauan. Penilaian kepemilikan dan klasifikasi phishing memerlukan bukti independen. Pemeriksaan keamanan URL biasa tetap tersedia.

### Analisis pasif dan draf dari arsip

- Tambahkan API key URLScan yang sudah diizinkan ke Secret `URLSCAN_API_KEY`. Menu analisis menampilkan kendala autentikasi atau kuota bila pencarian belum bisa berjalan.
- Gunakan **Cari & Analisis Situs** atau **Phishing Terdeteksi** untuk mencari arsip publik tujuh hari terakhir untuk nama aktif. **Cek URL** memakai `/threat_check <URL>`. Google Safe Browsing memberi pemeriksaan reputasi URL, termasuk saat key URLScan belum tersedia. Bot hanya membaca arsip URLScan, tanpa memulai scan baru atau membuka halaman target.
- **Hasil Analisis** menyimpan hingga 60 URL unik. Per pemeriksaan, ringkasan menunjukkan nama yang dicari, HTTP sumber, dan jumlah URL yang berhasil diperiksa. Detail menampilkan URL awal dan akhir arsip bila berbeda, putusan, sumber, tautan ke screenshot yang tersedia, serta status peninjauan kepemilikan.
- Draf otomatis membutuhkan putusan spesifik URLScan yang masih baru dan tinjauan nonresmi dengan `/brand_review`. Pilih layanan dari detail kandidat. Draf aktif tidak ditimpa. Netcraft meminta pemilihan Gmail berizin. CRDF menerima URL saja dan Spamhaus hanya ditawarkan untuk phishing. Pengiriman tetap melalui tombol konfirmasi penyedia.
- Untuk verifikasi kontrol DNS, jalankan `/brand_challenge <nama> <domain>`, pasang nilai TXT yang ditampilkan, lalu jalankan `/brand_verify <domain>`. Bot memeriksa nama serta nilai TXT yang persis sama. Admin tetap menilai hubungan domain tersebut dengan merek.

### Izin Google Safe Browsing dan informasi kuota

Google Safe Browsing dijeda melalui `GOOGLE_SAFE_BROWSING_USE_AUTHORIZED=false`. Aktifkan hanya setelah penggunaan nonkomersial sesuai ketentuan atau izin terpisah terbukti dan pembatasan key yang digunakan Worker diperiksa di Google Cloud. Pembatasan API key harus mencakup hanya API yang diperlukan. Catat pembatasan aplikasi yang sesuai dengan lingkungan Worker. Pemeriksaan domain dan HTTP umum tetap tersedia. [Ketentuan Safe Browsing](https://developers.google.com/safe-browsing/terms) · [Metadata API key](https://docs.cloud.google.com/api-keys/docs/get-info-api-keys)

`/prod_quota` menunjukkan batas Netcraft yang dikonfirmasi dan jumlah percobaan dari Worker. `/crdf_quota` membaca jendela pemakaian resmi akun. `/spamhaus_usage` membaca aktivitas 30 hari dan memberi tahu bahwa kuota pengiriman belum dikonfirmasi. Untuk Google, cek kuota project di Cloud Console dengan akses project yang sesuai.

### Backup dan pemulihan

Untuk workbook Tracker yang sudah ada, gunakan riwayat versi Sheets sebagai titik pemulihan. Ekspor baca-saja untuk audit bisa menggunakan `spreadsheets.get` dengan rentang terbatas dan field `userEnteredValue`, `userEnteredFormat`, `note` dan `dataValidation`. Sertakan metadata tab dan grafik jika diperlukan. Simpan ekspor serta checksum di penyimpanan privat di luar repo. Pemulihan rentang menggunakan `updateCells` dengan field mask eksplisit. Penulisan ke produksi memerlukan verifikasi rentang dan titik pemulihan.

Durable Object SQLite menggunakan pemulihan waktu tertentu Cloudflare dalam jendela maksimal 30 hari. Sebelum pemulihan operasional, jeda pengiriman, catat bookmark, lalu cocokkan UUID atau referensi penyedia setelah pemulihan sebelum pengiriman dilanjutkan. Rekonsiliasi ini melindungi dari pengiriman ulang laporan yang telah diterima penyedia. [Cloudflare SQLite storage dan PITR](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)

`node scripts/restore-drill.mjs` menguji replay payload Sheets dengan data simulasi dan pemulihan SQLite Durable Object di Miniflare. Setel `GLR_MINIFLARE_MODULE` ke lokasi modul Miniflare lokal. Drill tidak menghubungi workbook atau Worker produksi.

### Verifikasi eksternal yang terisolasi

Jalankan `node scripts/check-reputation-api.mjs google` untuk membandingkan Lookup v4 dan URL Search v5 memakai situs rujukan IANA. Jalankan `node scripts/check-reputation-api.mjs urlscan` untuk menguji pembacaan arsip publik IANA. Skrip membaca key dari variabel proses atau stdin dengan `--stdin`. Keluaran hanya status HTTP, alasan terpilih, jumlah kecocokan, dan header kuota numerik. Mode `--no-key` hanya menguji respons tanpa kredensial. Skrip tidak membutuhkan Wrangler, webhook Telegram, atau konfigurasi ketiga penyedia laporan.

Sebelum mengaktifkan URLScan, periksa akses API dan kuota dari akun. Ketentuan URLScan membatasi penggunaan komersial dan pengumpulan sistematis untuk membangun basis data. Cocokkan penggunaan serta penyimpanan hasil dengan izin akun dan minta persetujuan tertulis URLScan bila diwajibkan. Kode pencarian dan draf berbasis arsip memerlukan `URLSCAN_ARCHIVE_USE_APPROVED=true` serta `URLSCAN_API_KEY`. Pemasangan key pada versi yang memuat pengaman ini tidak mengaktifkan pencarian sendiri. Penyiapan tetap dibatasi pada pencarian arsip publik. [Ketentuan URLScan](https://urlscan.io/terms/) · [Batas API](https://docs.urlscan.io/pages/api-rate-limits)

Untuk kontrol DNS, pemilik memasang catatan TXT di nama yang ditampilkan bot. Di panel yang menambahkan nama zona secara otomatis, gunakan label relatif. Jika memverifikasi domain utama, labelnya `_google-link-reporter`. Jika memverifikasi subdomain, tambahkan nama subdomain pada label. Catatan TXT harus terbaca pada nama yang persis sama seperti keluaran bot sebelum menjalankan `/brand_verify`. Tantangan berlaku 24 jam dan hanya dapat diselesaikan oleh admin yang membuatnya. Catatan TXT hanya membuktikan kontrol DNS. Admin memastikan kaitan domain dengan merek sebelum registrasi.
