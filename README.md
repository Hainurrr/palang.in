# P A L [A] N G . [I] N
> **"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."**

**Ringkasnya (Non-Teknis):** PALANG.IN bekerja seperti *satpam pintar lokal* di router Wi-Fi rumah, kos, atau sekolah (biaya `Rp 0`, tanpa instal aplikasi di tiap HP). Sistem mengenali dan memblokir alamat situs judi *online* baru di bawah 1 milidetik langsung di komputer lokal memakai **Intel OpenVINO** tanpa mengirim riwayat internet ke cloud, memeriksa halaman penyamaran (*stealth*) secara aman di sandbox, lalu menyusun draf laporan resmi ke saluran sah yang wajib disetujui manusia.

**PALANG.IN** adalah platform pertahanan siber *end-to-end*, intelijen infrastruktur, dan disrupsi ekosistem judi *online* (*judol*) yang memadukan:
1. **Local AI-DNS Firewall** (Port 53 + Character-level 1D-CNN **Intel OpenVINO INT8** di CPU lokal),
2. **Graph-Denoising Chokepoint Mapper** (penghapusan *poisoned pivots* & pemeringkatan Top 100 *tracker_id*, *livechat_id*, IP origin non-Cloudflare, dan klaster `*.pages.dev`),
3. **Autonomous Takedown Agent** berbasis kendali ketat *human-in-the-loop* (HITL), serta
4. **CertStream SSL Radar, Playwright Sandbox Terisolasi, dan Visual Embedding OpenVINO** untuk menembus halaman HTML polimorfik (95,6% `html_sha256` unik) dan domain *stealth* (6,1%).

---

## Arsitektur & Status Implementasi (100% Lengkap, Fase 1 s.d. Fase 4)

- **Fase 1 (Selesai):** Kurasi dataset negatif (`tranco_top100k.csv`, `legitimate_pages_dev.csv`), *anti-leakage split*, pelatihan Character-level 1D-CNN, konversi ONNX & Intel OpenVINO IR (`FP32` / `FP16` / `INT8`), dan benchmark CPU (`openvino_int8`: latensi `0.2288 ms` / speedup `4.34x`, *sync throughput* `28,885.0 dom/s` / `6.23x`, *async throughput* `33,363.8 dom/s`, ukuran `325.9 KB` atau `71.3%` lebih kecil dari PyTorch).
- **Fase 2 (Selesai):** Local AI-DNS Firewall (`dnslib` + SQLite WAL `data/db/palang_in.db` + *response TTL cache* + cache LRU + guard *suffix* terlindungi `>= 0.97` untuk `*.go.id` / `*.ac.id` / `*.mil.id` / `*.sch.id`) dan Admin Dashboard (`streamlit` + `plotly`).
- **Fase 3 (Selesai):** Graph-Denoising Chokepoint Mapper (`networkx`), penyaringan *poisoned pivots* (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`, yang mereduksi *Largest Connected Component* `46,414 -> 10,763` / `-76.81%`, menaikkan klaster bersih menjadi `59,270`), ranking Top 100 Chokepoints (Top 100 `tracker_id` mencakup `55.71%` domain terlacak), dan Autonomous Takedown Agent (*human-in-the-loop* ketat + audit log).
- **Fase 4 (Selesai, 100%):** Radar sertifikat SSL `CertStream` (*live WebSocket* via `websocket-client` + mode *offline replay*), `Playwright` Sandbox terisolasi (`timeout 15s`, `max 10 redirect`, SSRF guard, ekstraksi rantai AMP/CTA, `html_sha256`, `favicon_mmh3`, sinyal *stealth*), model **Visual Embedding Intel OpenVINO IR (`FP16`/`FP32`)** untuk deteksi klaster polimorfik berbasis *cosine similarity*, integrasi tab **`"Radar, Sandbox & Visual AI"`** ke Dashboard (7 tab total), serta suite `pytest` + `AppTest` lengkap.

---

## Struktur Proyek

```text
palang.in/
├── config/settings.yaml                   # Konfigurasi terpusat seluruh Fase 1-4
├── requirements.txt                       # Dependensi inti + Dashboard
├── requirements-full.txt                  # Dependensi lengkap Fase 1-4 (kompatibel Python 3.14)
├── .env.example                           # Template environment variables (SMTP/Webhook/Sandbox/DNS)
├── scripts/                               # run_dns/dashboard, start_demo.bat, setup_firewall_port53.bat, demo_preflight.py, retrain_from_curated.py
├── models/openvino/                       # Model OpenVINO IR siap pakai (CharCNN INT8, Visual FP16, & MobileNetV3-Small FP32/FP16/INT8)
├── data/processed/                        # Artefak ringkasan Fase 1, 3, 4 siap pakai untuk demo
├── src/
│   ├── data_prep/                         # fetch_negatives.py, build_dataset.py
│   ├── ai_models/                         # openvino_env.py, char_cnn.py, train_zero_day.py,
│   │                                      # export_openvino.py, benchmark_openvino.py, visual_embedding.py
│   ├── dns_firewall/                      # db.py, classifier_client.py, dns_server.py
│   ├── graph_intel/                       # graph_denoiser.py, chokepoint_mapper.py
│   ├── takedown_agent/                    # evidence_builder.py, draft_emailer.py
│   ├── radar_sandbox/                     # certstream_listener.py, playwright_sandbox.py, enrichment_queue.py
│   └── dashboard/                         # app.py (router), shared.py, helpers.py, i18n.py (ID/EN), tabs/ (7 tab), style.css, static/fonts
└── tests/                                 # Suite 88 pytest + headless Streamlit AppTest (ID & EN)
```

---

## Panduan Instalasi & Uji Coba (Fresh Clone)

### Prasyarat & Artefak Siap Pakai
- **Kebutuhan sistem:** Git dan Python `3.10+` (terverifikasi di Python `3.14.3` Windows 11 + Intel OpenVINO Toolkit standalone `2026.4.0`).
- **Langsung bisa dijalankan tanpa training ulang:** Model OpenVINO IR (`models/openvino/int8/char_cnn.{xml,bin}` & `models/openvino/visual/fp16/visual_embedder.{xml,bin}`), font lokal (`src/dashboard/static/fonts/`), serta artefak Fase 3-4 (`data/processed/`) sudah tersedia di repositori. Database SQLite `data/db/palang_in.db` juga dibuat dan di-seed otomatis (`48` entri whitelist) saat server atau dashboard dijalankan pertama kali.

### 1. Clone Repositori
```bash
git clone https://github.com/Hainurrr/palang.in.git
cd palang.in
```

### 2. Buat & Aktifkan Virtual Environment
```powershell
python -m venv .venv
```

- **Windows PowerShell:**
  ```powershell
  .venv\Scripts\Activate.ps1
  # Jika diblokir ExecutionPolicy:
  # Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass; .venv\Scripts\Activate.ps1
  ```
- **Windows CMD:**
  ```bat
  .venv\Scripts\activate.bat
  ```
- **Linux / macOS:**
  ```bash
  source .venv/bin/activate
  ```

### 3. Instal Dependensi & Siapkan `.env`
Opsional pembaruan `pip`:
```bash
python -m pip install --upgrade pip
```

**Jalur Standar (memakai paket `openvino` dari PyPI, paling mudah di Windows/Linux x86_64):**
```bash
# Inti + Dashboard (sudah termasuk torch, pillow, beautifulsoup4 untuk app.py)
pip install -r requirements.txt

# Atau lengkap Fase 1-4 (menambah websocket-client, playwright, torchvision):
pip install -r requirements-full.txt
```

**Jalur Intel OpenVINO Toolkit Standalone (mis. Python 3.14 bila sudah menginstal Toolkit resmi Intel secara terpisah):**
Agar `pip` tidak menimpa atau gagal memasang wheel `openvino`, instal dependensi tanpa baris `openvino` (ganti `requirements.txt` ke `requirements-full.txt` bila ingin instal penuh):
- **Windows PowerShell:**
  ```powershell
  Get-Content requirements.txt | Where-Object { $_ -notmatch '^\s*openvino' } | Set-Content "$env:TEMP\palang-req.txt"
  pip install -r "$env:TEMP\palang-req.txt"
  ```
- **Linux / macOS:**
  ```bash
  grep -v '^openvino' requirements.txt > /tmp/palang-req.txt && pip install -r /tmp/palang-req.txt
  ```

Lalu salin templat konfigurasi lingkungan `.env.example` menjadi `.env`:
- **Windows PowerShell:** `Copy-Item .env.example .env`
- **Windows CMD:** `copy .env.example .env`
- **Linux / macOS:** `cp .env.example .env`

### 4. Quick Start (Verifikasi & Jalankan Demo)
1. **Cek prasyarat (< 5 detik):**
   ```bash
   python scripts/demo_preflight.py
   ```
   Pastikan ringkasan mencetak `FAIL=0` dan `READY=True`.
2. **Jalankan DNS Firewall + Admin Dashboard:**
   - **Windows (1-klik otomatis):** Jalankan `scripts\start_demo.bat` (otomatis memakai fallback `--port 5353` tanpa hak Admin; untuk demo *live* Wi-Fi HP di Port `53`, jalankan sekali `scripts\setup_firewall_port53.bat` lalu jalankan `scripts\start_demo.bat` dengan klik kanan **Run as administrator**).
   - **Linux / macOS (atau 2 terminal manual):**
     ```bash
     chmod +x scripts/*.sh
     # Terminal 1: Local AI-DNS Firewall (uji non-root Port 5353, atau sudo bash scripts/run_dns.sh untuk Port 53):
     python -m src.dns_firewall.dns_server --port 5353

     # Terminal 2: Admin Dashboard (http://localhost:8501):
     bash scripts/run_dashboard.sh
     ```

### 5. Catatan Penting Kompatibilitas Environment
- **Python 3.14:**
  - Paket `websocket-client` (`>=1.9.0`) dipakai sebagai transport WebSocket utama *CertStream* agar aman di Python 3.14 tanpa bergantung pada pembungkus lama `certstream` / `termcolor`.
  - Perhitungan `favicon_mmh3` (konvensi Shodan signed 32-bit MurmurHash3 atas *base64* RFC-2045) tersedia murni dalam Python (`murmurhash3_x86_32`), dan otomatis memakai `mmh3` bila terinstal.
  - Untuk mengaktifkan browser *headless* Chromium pada `Playwright`, jalankan `playwright install chromium` (atau arahkan `PLAYWRIGHT_BROWSERS_PATH` ke direktori `ms-playwright`).
- **Intel OpenVINO Toolkit Standalone (Windows/Linux):**
  - Jika sistem sudah memakai instalasi Intel OpenVINO Toolkit standalone (misalnya `2026.4.0`), modul [src/ai_models/openvino_env.py](src/ai_models/openvino_env.py) otomatis mengonfigurasi `INTEL_OPENVINO_DIR`, `OPENVINO_LIB_PATHS`, DLL search path, serta menonaktifkan telemetri (`OPENVINO_TELEMETRY_ENABLE=0`).

---

## Menjalankan Pipeline Lengkap (Fase 1-4)

### Fase 1: Dataset Negatif, CharCNN 1D, OpenVINO IR & Benchmark
```bash
python -m src.data_prep.fetch_negatives
python -m src.data_prep.build_dataset
python -m src.ai_models.train_zero_day
python -m src.ai_models.export_openvino
python -m src.ai_models.benchmark_openvino
```

### Fase 2: Local AI-DNS Firewall & Admin Dashboard
Konfigurasi aktif di `config/settings.yaml`: backend `openvino_int8`, threshold terkalibrasi `0.89`, threshold khusus `0.97` untuk suffix terlindungi (`*.go.id`, `*.ac.id`, `*.mil.id`, `*.sch.id`), *DNS response TTL cache* + cache LRU (`4096` entri / TTL `300s`), serta `48` *seed whitelist* (`32` domain induk tepercaya lintas CDN, *e-commerce*, perbankan, dan fintech dengan `match_subdomains=True`, entri dasar/*false positive* Fase 1 lain, serta tetap `exact only` untuk platform *shared cloud/builder* seperti `jimdofree.com`).

```bash
# 0. Preflight kesiapan model, artefak, LAN IP, dan guardrail (< 5 detik)
python scripts/demo_preflight.py

# 1. Buka Windows Firewall Inbound Port 53 UDP & TCP (Windows, sekali saja, Run as Administrator)
scripts\setup_firewall_port53.bat

# 2. Launcher demo 1-klik (menjalankan preflight, DNS server, & Admin Dashboard sekaligus)
scripts\start_demo.bat

# Atau jalankan komponen satu per satu:
scripts\run_dns.bat          # Windows (Run as Administrator untuk Port 53)
sudo bash scripts/run_dns.sh # Linux/macOS

# Simulasi lokal non-root tanpa Port 53 (aman untuk pengembangan & demo 1 laptop)
python -m src.dns_firewall.dns_server --port 5353

# Jalankan PALANG.IN Admin Dashboard (http://localhost:8501)
scripts\run_dashboard.bat    # atau: bash scripts/run_dashboard.sh
```

Lihat [DEMO_RUNBOOK.md](DEMO_RUNBOOK.md) untuk panduan langkah demi langkah demo 1 laptop dan demo *live* Wi-Fi router (TP-Link AC1200 + HP).

#### Panduan Mengarahkan *Primary DNS* pada Router Lokal
1. Pastikan mesin server PALANG.IN terhubung ke LAN/Wi-Fi dengan IP statis (misalnya `192.168.1.50`) dan `run_dns.bat`/`run_dns.sh` berjalan di Port 53.
2. Masuk ke panel admin router Wi-Fi milik sendiri (`192.168.1.1` / `192.168.0.1`) -> **LAN / DHCP Server**.
3. Isi **Primary DNS** = `<IP_SERVER_PALANG>` dan kosongkan (atau samakan) Secondary DNS agar klien tidak memintas filter.
4. Uji dari klien jaringan:
   - `nslookup google.com <IP_SERVER_PALANG>` -> diteruskan normal via upstream `1.1.1.1` / `8.8.8.8`.
   - `nslookup slotgacor88-demo.pages.dev <IP_SERVER_PALANG>` -> dijawab `0.0.0.0` dan tercatat di tab *Live Firewall & Log* dengan pesan `"Akses Dipalang oleh PALANG.IN"`.

### Fase 3: Graph-Denoising Chokepoint Mapper & Takedown Agent
```bash
python -m src.graph_intel.graph_denoiser
python -m src.graph_intel.chokepoint_mapper
python -m src.takedown_agent.draft_emailer --generate-samples
```

### Fase 4: CertStream Radar, Playwright Sandbox & Visual Embedding OpenVINO
```bash
# 1. Mode Offline Replay CertStream (aman untuk demo/CI, mengambil sampel held-out test)
python -m src.radar_sandbox.certstream_listener --mode replay --limit 60
# Opsional mode Live WebSocket berbatas durasi:
# python -m src.radar_sandbox.certstream_listener --mode live --duration 15 --max-events 100

# 2. Jalankan Playwright Sandbox Mode Mock (menghasilkan 8 screenshot & laporan terisolasi)
python -m src.radar_sandbox.playwright_sandbox --mode mock
# Opsional uji halaman spesifik (wajib eksplisit --allow-live + tunduk pada SSRF & redirect guard):
# python -m src.radar_sandbox.playwright_sandbox --mode live --url https://example.com --allow-live

# 3. Ekspor Visual Embedder ke ONNX/OpenVINO IR (FP32/FP16) & deteksi klaster polimorfik
python -m src.ai_models.visual_embedding --export --analyze-sandbox
```

### Kontrol 1-Klik di Dashboard (Tanpa Mengetik Command)
Selain melalui CLI, hampir seluruh alur di atas dapat langsung dijalankan dari Dashboard (`http://localhost:8501`):
- **Sidebar & Mode Bahasa:** Tombol tunggal **`Bahasa: ID -> EN`** untuk mengganti seluruh antarmuka Indonesia/Inggris, ikon `?` di kartu KPI, serta **`? Glosarium Istilah`**.
- **`Operasional Harian`:** Pemulihan **Whitelist 1-klik**, **`Cek & Uji Domain Manual`**, manajemen Blocklist manusia, dan toggle **`Detail teknis`** pada tabel log DNS.
- **`Intelijen & Investigasi` -> `Radar, Sandbox & Visual AI`:** Tombol **`Jalankan CertStream Live (15s)`** (otomatis menjaga data lama bila server publik sedang 0 event), panel **`Inspeksi URL Live & Antrean Enrichment HTML`** (aktif jika `ALLOW_LIVE_SANDBOX=true` di `.env`, menerima domain maupun URL `https://...`), dan tombol **`Re-analisis Embedding Visual OpenVINO`**.
- **`Syndicate Chokepoints` & `Benchmark, Kurasi & Demo`:** Tombol **`Jalankan Ulang Graph-Denoising & Chokepoints`**, **`Jalankan Ulang Audit Kelemahan`**, serta **`Simulasi Retrain Terkurasi (Dry-Run)`**.
- **Catatan Arsitektur Lapisan 2:** Di prototipe ini, Lapisan 1 (AI DNS) berjalan otomatis 24 jam di Port 53, sedangkan Lapisan 2 (`Playwright Sandbox`, `Visual AI`, dan `EnrichmentQueue`) sengaja dipicu oleh operator/analis (bukan otomatis di setiap kueri DNS `ALLOWED`) demi menjaga penggunaan RAM/CPU dan prinsip *Responsible AI*.

---

## Ringkasan Metrik Terverifikasi

| Komponen | Metrik Utama | Hasil Terukur |
|---|---|---|
| **Fase 1: CharCNN OpenVINO INT8** | Test Accuracy / F1 / Recall (`threshold 0.89`) | `97.81%` Acc · `97.69%` F1 · `96.20%` Recall · `0.69%` FPR |
| **Fase 1: Subset `*.pages.dev`** | F1 / Precision / Recall / FPR (`4,547` sampel) | `99.44%` F1 · `99.93%` Prec · `98.96%` Recall · `2.22%` FPR |
| **Fase 1: Kecepatan & Ukuran CPU** | Batch-1 Latency · Sync/Async Throughput · Ukuran | `0.2288 ms` (**4.34x**) · `28,885` / `33,363.8` dom/s (**6.23x**) · `325.9 KB` (**-71.3%**) |
| **Fase 3: Graph Denoising** | Reduksi *Giant Cluster* (LCC) · Klaster Bersih | `46,414 -> 10,763` (**-76.81%**) · `59,270` klaster · `5,410` edge beracun dihapus |
| **Fase 3: Top 100 Chokepoints** | Cakupan Top 100 `tracker_id` | **`55.71%`** (`12,952` dari `23,247` domain terlacak) · `32,136` IP Cloudflare tersaring |
| **Fase 4: CertStream Replay** | 60 domain unik (`46` sertifikat, `3` duplikat disaring) | `0.3094 ms`/domain · `30` diblokir · `33` `*.pages.dev` · `32` masuk antrean sandbox |
| **Fase 4: Visual AI OpenVINO FP16** | Latensi CPU · Paritas Kosinus · Pemisahan Polimorfik | `0.6674 ms`/gambar (`75.25 KB`, parity `1.0`) · min klon sama `0.9925` vs sah maks `-0.1155` |

---

## Pengujian Lokal Otomatis

Jalankan seluruh suite pengujian (**88 test** `pytest` unit, integrasi model/DNS/graf/sandbox/visual/takedown/retrain/enrichment, serta *headless* Streamlit `AppTest` untuk mode **Operasional Harian** dan **Intelijen & Investigasi** dalam bahasa **ID** dan **EN**):

```bash
python -m pytest tests/ -v
```

Untuk menguji sintaks seluruh modul inti secara cepat:
```bash
python -m py_compile src/radar_sandbox/certstream_listener.py src/radar_sandbox/playwright_sandbox.py src/ai_models/visual_embedding.py src/dashboard/app.py
```

---

## Atribusi Dataset & Tools Pihak Ketiga

Setiap dataset, pustaka, dan perangkat pihak ketiga di bawah ini digunakan sesuai lisensi dan ketentuan masing-masing pemiliknya:

- **AI & Optimasi Inferensi:** Intel OpenVINO Toolkit & NNCF (ekspor IR FP16/INT8 dan inferensi CPU lokal), PyTorch & TorchVision, serta ONNX / `onnxscript`.
- **DNS Firewall & Jaringan:** `dnslib`, SQLite (mode WAL bawaan Python), `psutil`, dan *upstream DNS resolver* publik (`1.1.1.1` / `8.8.8.8`).
- **Dashboard & Visualisasi:** Streamlit (`>=1.68.0`) dan Plotly.
- **Intelijen Graf & Pipeline Data:** NetworkX, scikit-learn, pandas, NumPy, PyYAML, `python-dotenv`, `requests`, dan `tqdm`.
- **Radar, Sandbox & Pemrosesan Media (Fase 4):** Playwright & Chromium headless, `websocket-client` (umpan CertStream SSL CT logs dari `certstream.calidog.io`), Pillow (`PIL`), dan BeautifulSoup4.
- **Dataset Domain & Indikator Judol Utama:** `93.553` domain positif beserta indikator terkait yang diperoleh dari komunitas/grup WhatsApp dan dibagikan oleh **Iqbal Bahtiar**.
- **Dataset Negatif (*Benign*):** **Tranco List** (`tranco-list.eu`, *top sites ranking* untuk sampel domain sah).
- **Dataset Evaluasi Eksternal (*Hold-Out Zero-Day*):** **Dorkly-Database** yang berasal dari **Devin Nathaniel** melalui Hugging Face (https://huggingface.co/buckets/XiAnzheng/Dorkly-Database, katalog web `dorkly.netlify.app`), disimpan di `data/external/` dan dikecualikan dari Git via `.gitignore`.

---

## Batasan Jujur & *Responsible AI*

1. **Cakupan DNS Router Lokal (Pertahanan Berlapis):** Pemblokiran di Port 53 melindungi perangkat yang memakai DNS router LAN/Wi-Fi. Perangkat yang mengaktifkan VPN, DNS terenkripsi tingkat peramban/OS (DoH/DoT/Private DNS), atau berpindah ke jaringan seluler operator tidak melewati resolver lokal, sehingga PALANG.IN dirancang sebagai lapisan lokal pelengkap, bukan pengganti penegakan hukum/ISP.
2. **Sifat Probabilistik Klasifikasi Nama Domain & Penanganan *False Positive*:** Model berbasis karakter (`CharCNN`) efektif mendeteksi domain *zero-day* maupun pola `*.pages.dev` sebelum halaman dibuka, namun berpotensi memberi skor tinggi pada nama sah yang langka atau menyerupai pola leksikal tertentu. PALANG.IN memitigasi risiko ini melalui kalibrasi ambang (`0.89`), perlindungan ambang lebih ketat (`0.97`) untuk `*.go.id` / `*.ac.id` / `*.mil.id` / `*.sch.id`, penjagaan *exact-match* pada platform *shared builder*, dan tombol **Whitelist 1-klik (*human-in-the-loop*)** di dashboard.
3. **Batas Deteksi Konten Polimorfik & Domain *Stealth*:** Situs berkedok nama wajar (6,1% kelas *stealth*) atau *markup* HTML yang terus diacak (95,6% `html_sha256` unik) tidak selalu terbaca dari string DNS semata. Kombinasi Sandbox + Visual Embedding OpenVINO membantu mendeteksi kemiripan visual dan rantai redirect AMP/CTA, namun tetap dapat dibatasi oleh *cloaking* berbasis geolocation/User-Agent agresif maupun gerbang anti-bot CAPTCHA.
4. **Privasi 100% Lokal:** Inferensi DNS, pencatatan log kueri SQLite, dan perhitungan embedding visual berjalan sepenuhnya di perangkat lokal tanpa mengirim riwayat penjelajahan ke layanan cloud eksternal.
5. **Keamanan Sandbox, Batas Hukum & Kendali Manusia pada *Takedown*:** PALANG.IN hanya dipasang pada jaringan Wi-Fi pribadi berizin (tanpa TLS MITM/Root CA). `CertStream` hanya membaca log publik *Certificate Transparency*, sedangkan eksekusi peramban live pada sandbox **nonaktif secara bawaan** (`ALLOW_LIVE_SANDBOX=false`), bekerja pasif tanpa melewati login/eksploitasi, dilindungi blokir SSRF IP privat/loopback, penolakan skema non-HTTP, penghentian unduhan, batas waktu `15.000 ms`, dan batas `10` *redirect*. Autonomous Takedown Agent bukan aparat penegak hukum dan tidak melakukan penindakan sepihak maupun pengiriman otomatis; modul ini hanya menyusun draf pengaduan resmi ke saluran sah (Komdigi/Aduan Konten, Cloudflare Abuse, registrar) yang wajib ditinjau dan disetujui manusia (`require_human_approval: true`). Mode *offline replay* & *mock* tersedia penuh agar demonstrasi, riset, dan CI berjalan aman tanpa mengakses situs perjudian langsung.

---

## Tim Pengembang

**Tim Budag07** - Telkom University (S1 Sistem Informasi)

- **Hainur Fadillah** (Ketua Tim, Product, UI/UX & QA Lead)
- **Muhammad Firzatullah Ramadhan** (AI & Data Lead)
- **Mayhesa Rachmadiharja** (Network & Systems Engineer)
- **Achmad Dhafi Fadilah** (Graph Intelligence & Security Analyst)
