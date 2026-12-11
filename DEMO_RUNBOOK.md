# PALANG.IN: Demo Runbook (Laptop & Live Wi-Fi HP TP-Link AC1200)
> **"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."**

Panduan praktis eksekusi demo 100% lokal (Intel OpenVINO INT8 + SQLite WAL + Streamlit 2 Mode Tugas, 7 Tab Terstruktur), tanpa mengakses situs perjudian nyata dan menjaga `ALLOW_LIVE_SANDBOX=false`.

---

## 1. Checklist 2 Menit Sebelum Rekam / Demo

### A. Persiapan Umum (Berlaku untuk Mode 1 Laptop & Mode HP)
1. Buka PowerShell / terminal di root proyek (`palang.in` hasil `git clone`), pastikan hanya 1 instance PALANG.IN yang berjalan.
2. Jalankan pemeriksaan prasyarat cepat (< 5 detik):
   ```powershell
   python scripts\demo_preflight.py
   ```
   Pastikan ringkasan akhir menunjukkan **`FAIL=0`** dan **`READY=True`**, lalu catat nilai **`LAN_IP`** (contoh: `192.168.0.105` atau `192.168.18.217`).
3. **(Hanya untuk Mode Live HP Port 53)** Sekali saja pada PC Windows, klik kanan `scripts\setup_firewall_port53.bat` → **Run as administrator** untuk membuka *Inbound Port 53 UDP & TCP* pada profil `Public` & `Private`.
4. Luncurkan seluruh layanan:
   - **Mode Live HP (Port 53):** Klik kanan `scripts\start_demo.bat` → **Run as administrator**.
   - **Mode 1 Laptop (Tanpa Admin):** Jalankan ganda `scripts\start_demo.bat` (otomatis memakai DNS fallback `--port 5353`) atau cukup buka `scripts\run_dashboard.bat` dan gunakan **Demo Quick Tester**.
5. Buka `http://localhost:8501`, buka sidebar **Mode Tugas → `Intelijen & Investigasi` → tab `Benchmark, Kurasi & Demo` → expander `Demo Quick Tester & Reset Log` → `Reset Log Demo`** agar tabel log bersih sebelum mulai merekam, lalu kembalikan **Mode Tugas** ke **`Operasional Harian`**.

---

## 2. Panduan Konfigurasi Router **TP-Link AC1200** (Demo Live HP)

> Gunakan komputer/laptop yang terhubung ke router **TP-Link AC1200** melalui kabel LAN atau Wi-Fi yang sama dengan HP demo.

1. **Login Admin Router:**
   Buka browser di laptop dan masuk ke **`http://tplinkwifi.net`** atau **`http://192.168.0.1`**.
2. **Kunci IP Laptop (Address Reservation) & Atur Primary DNS:**
   - Masuk ke menu **`Advanced` → `Network` → `DHCP Server`**.
   - Pada bagian **Address Reservation**, klik **Add** → pilih/masukkan **MAC Address laptop server** dan **Reserved IP Address** sesuai `LAN_IP` dari `demo_preflight.py` (misalnya `192.168.0.105`) → **Save**.
   - Masih di **DHCP Server**, isi:
     - **Primary DNS**: `<IP_LAN_LAPTOP>` (misalnya `192.168.0.105`)
     - **Secondary DNS**: **kosongkan** atau isi **`0.0.0.0`** *(wajib! Jangan diisi `8.8.8.8` / `1.1.1.1` agar HP tidak bocor ke DNS cadangan)*.
   - Klik **Save**.
3. **Nonaktifkan IPv6 Selama Demo (Wajib agar DNS IPv6 ISP Tidak Bocor):**
   - Masuk ke menu **`Advanced` → `IPv6`**.
   - Pastikan sakelar **IPv6** dalam kondisi **`Off` / Disabled** → **Save**.
4. **Refresh Sewa DHCP di HP:**
   Matikan lalu nyalakan kembali Wi-Fi di HP agar HP menerima **Primary DNS = IP LAN laptop**.

### Mengembalikan Pengaturan TP-Link AC1200 ke Normal Setelah Demo
1. Buka `http://tplinkwifi.net` → **`Advanced` → `Network` → `DHCP Server`**:
   - Kosongkan / kembalikan **Primary DNS** dan **Secondary DNS** ke bawaan router (`0.0.0.0` / otomatis ISP atau `1.1.1.1`) → **Save**.
   - *(Opsional)* Hapus entri *Address Reservation* jika tidak lagi diperlukan.
2. Kembalikan **`Advanced` → `IPv6`** ke posisi semula jika sebelumnya aktif.
3. Tutup jendela DNS Server (`Ctrl+C`) dan Dashboard, lalu *reconnect* Wi-Fi HP & laptop.

---

## 3. Pengaturan HP Demo (Android & iOS)

Agar HP benar-benar mengirim DNS ke laptop Port 53 (tidak memintas lewat seluler atau DoH/DoT):
1. **Matikan Data Seluler / Hindari Pindah ke 4G–5G:**
   - Aktifkan **Airplane Mode (Mode Pesawat)** → lalu nyalakan **Wi-Fi ON** ke jaringan TP-Link AC1200. *(Ini paling ampuh mencegah Android/iOS diam-diam berpindah ke data seluler ketika situs judol diblokir).*
2. **Android (Private DNS & Chrome):**
   - **Settings → Network & internet / Connections → More connection settings → Private DNS**: pilih **Automatic** (jangan pilih *Private DNS provider hostname* seperti `dns.google` / `one.one.one.one`).
   - Di **Chrome HP**: Settings → **Privacy and security → Use secure DNS** → **Use current service provider** (bukan *Cloudflare*/*Google*).
3. **iPhone / iPad (iOS):**
   - Matikan **iCloud Private Relay** (jika memakai iCloud+).
   - Pastikan Wi-Fi pada router TP-Link AC1200 menampilkan IP laptop di bagian **Configure DNS → Automatic**.
   - *(Catatan: PALANG.IN juga membalas `NXDOMAIN` TTL `5s` untuk domain canary `use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com` agar Firefox/Safari otomatis tunduk ke DNS lokal).*

---

## 4. Urutan Alur Presentasi (2 Mode Tugas, 7 Tab) & Skenario Uji Aman

### Mode 1: `Operasional Harian` (3 Tab)

1. **Tab 1 - `Live Firewall & Log`:**
   - Tunjukkan status sidebar **Palang Aktif** (`0.0.0.0:53` UDP+TCP) dan strip `5` KPI utama (`Total Query`, `Dipalang`, `Cache Hit`, `*.pages.dev`, `Whitelist`).
   - Gunakan form **Uji Domain Cepat (OpenVINO INT8 Lokal)** atau akses langsung dari HP dengan **domain simulasi aman** berikut untuk menampilkan **Penggaris Ambang Keputusan** (`0.70` Eskalasi Sandbox / `0.89` DNS Standar / `0.97` Guardrail Institusi):
     1. **`amazon.com`** → **`ALLOWED`** (diteruskan normal ke `1.1.1.1`).
     2. **`cryptaa.pages.dev`** → **`ALLOWED`** (membuktikan *zero-day* AI membedakan `*.pages.dev` sah).
     3. **`kemkes.go.id`** → **`ALLOWED`** (dilindungi guardrail ketat **`0.97`** pada `*.go.id`).
     4. **`slotgacor88-demo.pages.dev`** → **`BLOCKED`** oleh OpenVINO INT8 (`0.0.0.0`, TTL `5s`, kartu blokir `"Akses Dipalang oleh PALANG.IN"`).
   - **Demo Whitelist 1-Klik (Human-in-the-Loop):** Klik **`Whitelist 1-klik Domain`** pada hasil uji (atau panel **Pemulihan Cepat Domain Terblokir** di atas tabel log), lalu uji ulang domain yang sama, sehingga blokir otomatis terbuka dalam **<= 5 detik tanpa restart DNS server** berkat sinkronisasi whitelist SQLite lintas proses dan block TTL pendek `5s`.
   - Tunjukkan pula expander **Catat Domain Judol Terverifikasi (Antrean Kurasi HITL)** (opsional pengajuan cepat `PENDING_REVIEW` tanpa PII), kolom **`client_ip`** pada tabel log (menampilkan IP LAN HP saat demo live), serta expander **Top 10 Domain Terblokir** (domain yang sudah di-whitelist otomatis disembunyikan + tombol **Hapus Riwayat Blokir** per-domain).
2. **Tab 2 - `Whitelist (Human-in-the-Loop)`:**
   - Tunjukkan 21 *seed whitelist* (`jimdofree.com` dan host bersama dijaga *exact-only* agar subdomain judol tetap terblokir), form 1-baris tambah whitelist, filter sumber aturan (`Seed Sistem` / `1-Klik` / `Manual`), fitur **Urungkan Penghapusan**, dan tombol hapus massal non-seed.
3. **Tab 3 - `Panduan Router DNS`:**
   - Tunjukkan kartu **Diagnostik Jaringan & Status Server Langsung** (deteksi IPv4 LAN otomatis, peringatan multi-adaptor/perubahan IP), ringkasan pengaturan TP-Link AC1200, dan perintah verifikasi `nslookup`.

### Mode 2: `Intelijen & Investigasi` (4 Tab)

*(Alihkan **Mode Tugas** pada sidebar dari `Operasional Harian` ke **`Intelijen & Investigasi`**.)*

4. **Tab 1 - `Radar, Sandbox & Visual AI`:**
   - Jelajahi 3 modul melalui pemilih radio: **`CertStream Radar`** (replay sertifikat, antrean `*.pages.dev` + tombol jembatan lintas-tab ke Sandbox/Kurasi), **`Playwright Sandbox`** (`ALLOW_LIVE_SANDBOX=false`, rantai redirect AMP/CTA, `html_sha256`, `favicon_mmh3`, deteksi domain *stealth* `walk-the-talk.pages.dev` + tombol jembatan ke Kurasi/Takedown), dan **`Visual AI (OpenVINO)`** (heatmap *cosine similarity*, penggaris ambang visual **`0.85`**, dan komparator screenshot *side-by-side* untuk halaman polimorfik).
5. **Tab 2 - `Syndicate Chokepoints`:**
   - Tunjukkan efek **Graph Denoising** (menyaring `ln.run`, `#`, `your-verification-code`, `gambleaware.org` → memangkas *Largest Connected Component* **`-76.81%`**), simulasi subgraf poisoned pivot, ranking **Top 100 Chokepoints** (`tracker_id`, `livechat_id`, IP non-Cloudflare, klaster `*.pages.dev`), serta pembuatan draf takedown (`PENDING_REVIEW`).
6. **Tab 3 - `Takedown Drafts`:**
   - Tunjukkan kartu **Ringkasan Guardrail & Kelayakan Bukti** di bagian atas (Zero PII, Guardrail Institusi `0.97`, validasi SHA-256, status penerima) beserta tombol **`Setujui Draf (Approve)`** / **`Tolak Draf (Reject)`** tepat di atas expander rincian bukti ter-defang (`hxxps://`), lalu pengiriman/ekspor `.eml`/`.md`/`.json` yang terkunci hingga berstatus `APPROVED`.
7. **Tab 4 - `Benchmark, Kurasi & Demo`:**
   - Tunjukkan perbandingan **Intel OpenVINO INT8 vs PyTorch CPU** (latensi `0.2288 ms` / **4.34x** lebih cepat, throughput sync **6.23x**, penghematan ukuran **-71.3%**, serta F1/FPR subset `*.pages.dev`), expander **Audit Kelemahan & Data Drift Eksternal (`weakness_audit.json`)**, expander **Kurasi Feedback Offline (Human-in-the-Loop)** (`auto_retrain=false`, guardrail institusi `0.97`), dan expander **Demo Quick Tester & Reset Log** (preset uji 1-klik `amazon.com`, `cryptaa.pages.dev`, `slotgacor88-demo.pages.dev`, `kemkes.go.id` serta tombol **`Reset Log Demo`**).

*(Setelah selesai rekam 1 take dan ingin mengulang bersih: tetap di **Mode `Intelijen & Investigasi` → tab `Benchmark, Kurasi & Demo` → expander `Demo Quick Tester & Reset Log` → `Reset Log Demo`** lalu kembali ke **Mode `Operasional Harian`**).*

---

## 5. Langkah Darurat (*Fallback* Anti-Gagal)

- **Port 53 bentrok / gagal dibuka (`Address already in use` atau `PermissionError`):**
  1. Pastikan layanan DNS/VPN lain (Cloudflare WARP, AdGuard, Docker DNS, Tailscale, ICS Windows) tidak sedang memakai Port 53:
     ```powershell
     netstat -ano | findstr :53
     ```
  2. Jika tetap terpakai atau laptop demo tidak memiliki hak Admin, gunakan mode 1 laptop:
     - Jalankan `scripts\run_dns.bat --port 5353`, uji resolusi dengan `nslookup slotgacor88-demo.pages.dev 127.0.0.1` via Python/test, dan tunjukkan seluruh skenario interaktif lewat **Uji Domain Cepat** (Mode `Operasional Harian`) serta **Demo Quick Tester & Reset Log** (Mode `Intelijen & Investigasi → Benchmark, Kurasi & Demo`) di Dashboard, dan semuanya tetap memakai OpenVINO INT8 nyata!
- **Trafik HP tidak muncul di tabel log Dashboard:**
  1. Pastikan `scripts\setup_firewall_port53.bat` sudah dijalankan sebagai Administrator (mengizinkan UDP+TCP Port 53 pada profil `Public` & `Private`).
  2. Verifikasi **Airplane Mode + Wi-Fi ON** di HP, **Private DNS = Automatic**, dan router TP-Link AC1200 memiliki **IPv6 = Off** & **Secondary DNS = kosong/`0.0.0.0`**.
  3. Klik **Muat Ulang Data** atau centang **Auto-refresh** di sidebar Dashboard.
- **Browser di HP masih membuka/gagal memuat domain tepat setelah di-Whitelist 1-klik:**
  - Tunggu <= **5 detik** (sesuai `block_ttl_sec: 5`), atau tutup/buka tab penyamaran baru (*Incognito*) untuk menyegarkan cache DNS internal browser HP.
- **SQLite terlihat lambat / pernah terkunci:**
  - Pastikan hanya 1 proses DNS server yang berjalan; seluruh modul DNS & Dashboard sudah memakai **SQLite WAL mode** dengan `timeout=5.0` & `busy_timeout=5000`.
- **IP LAN laptop berubah setelah reconnect Wi-Fi / multi-adapter:**
  - Jalankan `python scripts/demo_preflight.py` atau cek tab **`Panduan Router DNS`** di Mode **`Operasional Harian`** (menampilkan kartu *Diagnostik Jaringan & Status Server Langsung* beserta peringatan otomatis bila terdeteksi >1 adapter IPv4 atau perubahan IP; DNS server juga mencetak peringatan di konsol saat heartbeat). Pastikan router TP-Link AC1200 memakai **Address Reservation** agar IP laptop tetap stabil.
- **Internet / Upstream DNS `1.1.1.1` mendadak lambat atau putus sementara:**
  - Resolver otomatis melakukan *failover* ke `8.8.8.8` lalu memakai bounded **stale DNS cache failover** (`stale_reply_ttl_sec: 15`, maksimal `300s` sejak kedaluwarsa) khusus untuk domain aman/whitelist (domain **BLOCKED** tidak pernah dilayani sebagai stale aman).
- **Kurasi Feedback & Proteksi Domain Institusi (`0.97`):**
  - Gunakan expander **`Kurasi Feedback Offline (Human-in-the-Loop)`** di Mode **`Intelijen & Investigasi` → tab `Benchmark, Kurasi & Demo`** (`auto_retrain=false`). Domain institusi (`*.go.id`, `*.ac.id`, `*.sch.id`, `*.mil.id`) yang mengalami *defacement/subpath* judol otomatis diarahkan ke kategori `institutional_defaced_subpath` dan dikeluarkan dari ekspor label judol penuh agar guardrail `0.97` tetap melindungi layanan publik resmi.
