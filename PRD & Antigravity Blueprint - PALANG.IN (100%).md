# PRODUCT REQUIREMENTS DOCUMENT (PRD) & ANTIGRAVITY EXECUTION BLUEPRINT

## PALANG.IN — "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."

### End-to-End Local AI-DNS Firewall, Graph-Denoising Chokepoint Mapper & Autonomous Takedown Agent (100% Architecture)

**Versi:** 2.0 (Full 100% Implementation Scope — Brand Identity PALANG.IN)  
**Target Program:** Intel AI Talent (Intel AI for Future Workforce / Sustainable Living Lab \- SL2) — Target Showcase Jakarta & AI Global Impact Festival 2027  
**Kepemilikan & Mode Eksekusi:** Dibangun secara menyeluruh oleh pembuat utama (100% implementasi sistem) dengan pembagian peran pendukung kepada anggota tim lain (maksimal 3 mahasiswa), dibantu AI Coding Agent (Antigravity) serta pengujian pada router lokal milik sendiri  
**Bahasa Utama:** Bahasa Indonesia (kode & komentar teknis: Bahasa Inggris / Bahasa Indonesia)

---

## 1\. Ringkasan Eksekutif & Narasi Produk (Executive Summary)

**"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."**

**PALANG.IN** adalah sistem pertahanan siber *end-to-end*, intelijen ancaman, dan disrupsi ekosistem judi *online* (*judol*) yang memblokir akses di tingkat *edge* (**Local AI-DNS Firewall**) sekaligus memetakan dan melemahkan infrastruktur bandar di hulu (**Graph-Denoising Chokepoint Mapper & Autonomous Takedown Agent**). Seluruh sistem dirancang berjalan hingga **100% utuh** dengan pemrosesan lokal yang transparan dan bertanggung jawab.

### Filosofi Nama, Visual & Tone Komunikasi

- **Asal Kata & Makna:** Berasal dari kata bahasa Sunda/Indonesia *"palang"* (penghalang atau palang pintu pengaman) dipadukan dengan **`.IN`** (Infrastruktur Internet Indonesia). Seperti palang pintu yang menahan kendaraan berbahaya sebelum masuk ke area vital, **PALANG.IN** menghentikan akses domain berisiko di tepi jaringan lokal sebelum halaman sempat terbuka.  
- **Elemen Tersembunyi `A` dan `I`:** Pada struktur tipografi `P A L [A] N G . [I] N`, huruf **A** kedua dan huruf **I** pada `.IN` berfungsi sebagai simbol tersembunyi **Artificial Intelligence (AI)** yang bekerja senyap di balik layar—mengoptimalkan inferensi lokal, menyaring *noise* graf sindikat, dan merangkai bukti penindakan.  
- **Tone Komunikasi:** Tegas, teknis, cerdas, dan protektif, namun tetap membumi dengan sentuhan kearifan lokal Indonesia/Sunda—jelas bagi admin jaringan maupun analis keamanan tanpa kehilangan ketajaman rekayasa.

### Konteks Ancaman & Mengapa Pendekatan Lama Gagal

Daftar blokir statis tertinggal terhadap kemunculan **\~20.748 domain judol baru (*zero-day*) per hari**, dominasi **31,4%** domain pada `pages.dev`, penggunaan Cloudflare pada **90,2%** domain, **95,6%** keunikan `html_sha256` akibat HTML polimorfik, **6,1%** domain berkedok nama normal (*stealth*), serta pemusatan kendali di mana **100 `tracker_id` teratas menguasai \~56%** jaringan terlacak.

### Keunggulan Inti Arsitektur 100% PALANG.IN

1. **Local AI-DNS Firewall (`dnslib` \+ `sqlite3` \+ Intel OpenVINO):** Berjalan di Port 53 pada perangkat lokal/mini-PC/laptop yang ditunjuk sebagai DNS di *router* Wi-Fi milik sendiri. Seluruh perangkat di jaringan terlindungi otomatis (*zero-click*) sebelum halaman terbuka tanpa perlu memasang ekstensi/aplikasi pada perangkat klien, menjalankan inferensi 100% lokal di CPU via **Intel OpenVINO IR** (`FP16`/`INT8`) tanpa mengirim riwayat *browsing* ke server eksternal, serta membedakan subdomain `pages.dev` judol vs `pages.dev` sah.  
2. **24/7 Radar & Sandbox Collector (`certstream` \+ `playwright`):** Memantau penerbitan sertifikat SSL baru secara *real-time* untuk menangkap domain baru sejak awal kemunculannya, lalu membuka URL mencurigakan di *sandbox* terisolasi guna mengekstrak rantai *redirect* (AMP/CTA), *screenshot*, dan indikator teknis (`favicon_mmh3`, `tracker_id`, `livechat_id`, `html_sha256`, IP/ASN).  
3. **Multi-Layer AI & Graph-Denoising Chokepoint Mapper (`networkx` / `neo4j` \+ OpenVINO):**  
   - **Lapis Leksikal (*Zero-Day Domain Classifier*):** *Character-level 1D-CNN* yang dilatih pada dataset domain judol \+ dataset negatif (Tranco Top 1M \+ subdomain `pages.dev` sah yang dikumpulkan/disaring secara otomatis oleh Antigravity) dan dioptimasi ke **Intel OpenVINO IR**.  
   - **Lapis Visual (*Polymorphic Visual Embedding*):** Model *vision/embedding* ringan di **OpenVINO** untuk mendeteksi kemiripan visual tampilan halaman guna mengatasi 95,6% `html_sha256` unik.  
   - **Lapis *Stealth*:** Mendeteksi 6,1% domain berkedok normal melalui analisis sinyal *redirect* AMP/CTA, *tracker*, dan konten hasil *render*.  
   - **Graph-Denoising Chokepoint Mapper:** Menyaring *poisoned pivots* (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`) agar klaster tidak *collapse* (mencegah *super-cluster* raksasa seperti `SYN-1F96161981`), lalu meranking **Top Chokepoints** (`tracker_id`, `livechat_id`, IP non-Cloudflare, klaster `pages.dev`).  
4. **Admin Dashboard & Autonomous Takedown Agent (`streamlit` \+ `plotly` \+ *Human-in-the-Loop*):** Menyediakan *live DNS block log*, tombol **Whitelist 1-klik**, *benchmark* latensi/memori OpenVINO vs non-OpenVINO, peta *chokepoint* bandar/sindikat, serta **Autonomous Takedown Agent** (berkendali *human-in-the-loop*) yang merangkai bukti (`screenshot_url`, `html_sha256`, ringkasan klaster) menjadi draf laporan *abuse* untuk ditinjau manusia sebelum dikirim (`smtplib` / Gmail Draft / Zapier Webhook) dengan *offline fallback*.

---

## 2\. Pernyataan Masalah, Konteks Lapangan & Validasi Keputusan

### 2.1 Masalah Nyata

- **Reaktivitas Daftar Statis:** Daftar blokir statis tertinggal terhadap kemunculan \~20.748 domain baru per hari.  
- **Dilema *Shared Cloud* (`pages.dev`):** Pemblokiran kasar pada `*.pages.dev` mematikan situs sah (portofolio mahasiswa, dokumentasi, proyek belajar), sedangkan tidak memblokirnya membiarkan 31,4% ekosistem judol lolos.  
- **Polimorfisme & *Stealth*:** Keunikan `html_sha256` mencapai 95,6% dan terdapat 6,1% domain berkedok nama normal yang mengecoh filter leksikal sederhana.  
- **Kontaminasi Graf Sindikat:** Kehadiran *poisoned pivots* (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`) menyebabkan *graph collapse* sehingga titik cekik (*chokepoint*) utama sulit diprioritaskan.  
- **Hambatan Perilaku Pengguna:** Ekstensi *browser* mudah dinonaktifkan atau dihindari oleh pengguna yang tidak ingin diproteksi; oleh karena itu penegakan utama diletakkan di level jaringan Wi-Fi (*router* lokal) dengan *end-user* operator/admin jaringan dan penerima manfaat seluruh perangkat di Wi-Fi.

### 2.2 Kepemilikan Pembuat Utama, Pembagian Peran Tim & Operasional 100%

- **Implementasi 100% oleh Pembuat Utama:** Seluruh perancangan arsitektur, *pipeline* data, model AI & konversi OpenVINO, *Local AI-DNS Firewall*, *Graph-Denoising Chokepoint Mapper*, *Autonomous Takedown Agent*, serta *Streamlit Dashboard* dibangun dan diintegrasikan secara penuh oleh pembuat utama (100% implementasi sistem).  
- **Pembagian Peran Anggota Tim Pendukung (Maksimal 3 Mahasiswa):** Anggota tim lain diberi peran pendukung yang jelas dan terukur—seperti pengujian skenario/validasi *false positive* & *false negative*, dokumentasi/laporan/materi presentasi, serta dukungan uji coba lapangan/mitra/evaluasi dampak—sementara kepemilikan inti sistem dan keputusan teknis utama tetap berada pada pembuat utama.  
- **Kepemilikan *Router* Lokal:** Pengujian jaringan dilakukan pada *router* milik sendiri dengan mengarahkan *Primary DNS* ke IP lokal mesin *server* PALANG.IN.  
- **Delegasi Pengumpulan & Instalasi ke Antigravity:** Pengumpulan/penyaringan sampel subdomain `pages.dev` sah (`legitimate_pages_dev.csv`), pengunduhan/penyaringan Tranco, serta penyiapan/instalasi dependensi `certstream` dan `playwright` didelegasikan melalui skrip/perintah yang dijalankan oleh Antigravity, dengan validasi hasil agar bebas *noise* atau domain judol yang tidak sengaja masuk.  
- **Penggunaan *AI Coding Agent* (Antigravity):** Agen dipakai untuk mempercepat pembuatan modul, pengumpulan data terotomasi, pengujian, skrip konversi OpenVINO, dan antarmuka *dashboard*, namun setiap perubahan kritis wajib diverifikasi melalui *unit test*, *smoke test*, dan tinjauan langsung pembuat utama.

### 2.3 Mitigasi Berlapis & Batasan Teknis Jujur (*Responsible AI*)

- **Batasan Protokol DNS & Jaringan serta Pertahanan Berlapis (*Defense in Depth*):** DNS *query* hanya membaca nama domain (`fqdn`). Klien di luar *router* (data seluler, VPN, atau DoH/Private DNS yang memintas DNS lokal) dapat memintas filter DNS standar di *router*. Untuk memaksimalkan mitigasi celah ini:  
  1. Pada jaringan terkelola yang mendukung kebijakan *router*/firewall, admin dapat menerapkan pembatasan *outbound* DNS atau memblokir jalur pintas umum bila diperlukan.  
  2. Di hulu ekosistem, **Graph-Denoising Chokepoint Mapper \+ Autonomous Takedown Agent** menargetkan titik infrastruktur bandar/sindikat (seperti klaster `pages.dev` dan `tracker_id` utama) sehingga disrupsi tidak hanya bergantung pada akses satu perangkat di *router*.  
- **Batas Prediksi String Domain vs Deteksi Multi-Lapis (*Stealth* & Polimorfisme):** Model *Character-level 1D-CNN* memiliki batas intrinsik jika sebuah domain *stealth* memakai nama murni wajar; karena itu, deteksi *stealth* diperkuat lewat rantai *redirect* AMP/CTA, *tracker*, dan analisis konten hasil *render*, sementara *visual embedding* di OpenVINO membantu menghadapi 95,6% `html_sha256` unik akibat HTML polimorfik. Seluruh lapisan ini tetap memiliki batas probabilistik (bukan jaminan 100% bebas *false positive* atau *false negative*).  
- **Prinsip *Human-in-the-Loop*, *Fallback* & Privasi:** Seluruh *query* DNS dan inferensi berjalan lokal; *whitelist* 1-klik tersedia untuk memulihkan *false positive* secara instan; *Autonomous Takedown Agent* selalu berhenti pada tahap **draf siap tinjau** sebelum pengiriman eksternal dan menyediakan pratinjau lokal saat *offline*.

---

## 3\. Branding & UI/UX Guidelines (`PALANG.IN`)

Bagian ini menjadi acuan identitas visual dan mikro-kopi untuk *Streamlit Dashboard*, halaman/notifikasi blokir, draf pelaporan, dan aset presentasi (aset gambar logo akan disediakan oleh pembuat utama).

### 3.1 Tipografi Logo & Aksen Warna Kontras

- **Bentuk Logo Teks:** `P A L [A] N G . [I] N` (atau `PALANG.IN` dengan penegasan visual pada huruf **A** kedua dan **I** pada `.IN`).  
- **Aturan Aksen Warna Kontras:** Huruf **A** kedua pada `PAL[A]NG` dan huruf **I** pada `.[I]N` diberi warna aksen kontras (misalnya *amber/coral/cyan* terang yang kontras terhadap warna dasar gelap *slate/charcoal* atau latar terang bersih) untuk menonjolkan simbol AI tersembunyi di balik nama *"palang"* dan infrastruktur `.IN`.  
- **Konsistensi Tipografi:** Gunakan *sans-serif* tegas dengan jarak antar-huruf terukur untuk *wordmark* utama, dipadukan *monospace* untuk nama domain, skor risiko, `html_sha256`, `tracker_id`, dan log DNS.

### 3.2 Tone & Mikro-Kopi (*Microcopy*) Antarmuka

- **Notifikasi Blokir Pengguna (*Block Notice*):**  
  - Judul utama: **"Akses Dipalang oleh PALANG.IN"**  
  - Sub-teks informatif: *"Permintaan ke domain berisiko tinggi telah dihentikan di ujung jaringan lokal sebelum halaman dimuat."*  
  - Opsi pemulihan (*human-in-the-loop*): Tautan/tombol bagi admin untuk meninjau log dan melakukan **Whitelist 1-klik** apabila domain tersebut ternyata sah (*false positive*).  
- **Status & Mikro-Kopi *Dashboard*:**  
  - *Status Firewall:* *"Palang Aktif — Inferensi OpenVINO Lokal"*  
  - *Chokepoint Mapper:* *"Pemetaan Titik Cekik Bandar (Tanpa Poisoned Pivots)"*  
  - *Takedown Agent:* *"Draf Bukti Siap Tinjau Manusia (Human-in-the-Loop)"*

---

## 4\. Target Pengguna & Alur Penggunaan Utama

### 4.1 Persona Pengguna

1. **Admin Jaringan / Pengelola Wi-Fi (Rumah, Kos, Lab, Sekolah/Kampus):** Mengonfigurasi DNS *router*, memantau log blokir *zero-day* secara *real-time*, melakukan *whitelist* 1-klik jika terjadi *false positive*, dan meninjau draf *takedown*.  
2. **Peneliti / Analis Keamanan & Relawan Anti-Judol:** Meninjau graf sindikat yang sudah dibersihkan dari *poisoned pivots*, mengidentifikasi *Top 100 Chokepoints* (`tracker_id`, *livechat*, IP non-Cloudflare), dan menyiapkan paket bukti *abuse* terstruktur.  
3. **Perangkat Terhubung di Jaringan Wi-Fi (Mahasiswa, Pelajar, Anggota Keluarga):** Menerima proteksi otomatis *zero-click* tanpa instalasi aplikasi/ekstensi pada perangkat klien.

### 4.2 Alur Penggunaan *End-to-End*

1. **Persiapan Data & Model:** Menyiapkan dataset positif (`domains.csv`, `syndicates.csv`, `domain_indicators.csv`) \+ dataset negatif (Tranco Top 1M \+ sampel subdomain `pages.dev` sah yang dikumpulkan/disaring oleh Antigravity), melatih model *Character-level 1D-CNN* dan *Visual Embedding* ringan, lalu mengekspornya ke **Intel OpenVINO IR**.  
2. **Aktivasi *Edge Appliance*:** Menjalankan **Local AI-DNS Firewall** (Port 53\) dan **PALANG.IN Admin Dashboard** di mesin lokal, lalu mengarahkan *Primary DNS* pada *router* ke IP lokal mesin tersebut.  
3. **Penyaringan *Zero-Click* & *Human-in-the-Loop*:** Setiap *DNS query* dicek ke *whitelist/cache* terlebih dahulu; domain baru dievaluasi model OpenVINO lokal. Domain risiko tinggi dibalas `0.0.0.0` dan dicatat ke SQLite; situs sah yang terblokir dapat di-*whitelist* 1-klik dari *dashboard*.  
4. **Radar, *Sandbox*, & *Graph-Denoising*:** Modul radar (`certstream`) dan *sandbox* (`playwright`) mengumpulkan indikator baru; **Graph-Denoising Chokepoint Mapper** membersihkan *poisoned pivots* dan menghitung peringkat *chokepoint*.  
5. **Draf *Takedown* Berbasis Bukti:** Saat klaster melewati ambang batas, **Autonomous Takedown Agent** merangkai bukti (`screenshot_url`, `html_sha256`, daftar domain, *tracker\_id*) menjadi draf email/laporan untuk disetujui admin sebelum dikirim atau diunduh.

---

## 5\. Kebutuhan Fungsional (Functional Requirements — 100% Scope)

| ID | Modul | Kebutuhan Fungsional | Kriteria Penerimaan (*Acceptance Criteria*) |
| :---- | :---- | :---- | :---- |
| **FR-01** | Data & Negatives | Mengumpulkan/menyiapkan dataset negatif (Tranco Top 1M \+ subdomain `pages.dev` sah secara terotomasi via Antigravity) dan menggabungkannya dengan dataset CSV judol tanpa kebocoran data. | *Pipeline* data menghasilkan `tranco_top100k.csv`, `legitimate_pages_dev.csv`, serta *train/validation/test split* bebas kebocoran data dan metrik presisi/recall/FPR termasuk pada subset `pages.dev`. |
| **FR-02** | Zero-Day AI (OpenVINO) | Melatih *Character-level 1D-CNN* untuk klasifikasi domain baru dan mengonversinya ke format Intel OpenVINO IR (`FP16`/`INT8`). | Model OpenVINO IR dapat dimuat dan melakukan inferensi lokal di CPU dengan skor probabilitas `0.0–1.0` serta *benchmark* latensi/memori dibanding PyTorch/baseline. |
| **FR-03** | Local AI-DNS Firewall | Menjalankan DNS *resolver/proxy* lokal di Port 53 dengan *cache*, *whitelist*, *domain lookup*, dan pemblokiran (`0.0.0.0`) beridentitas **PALANG.IN**. | *Query* domain judol/risiko tinggi terblokir di jaringan *router* lokal; domain sah (`pages.dev` sah & Tranco) tetap teresolusi normal dan tercatat di SQLite. |
| **FR-04** | Admin Dashboard | Menyediakan antarmuka web lokal (Streamlit) bertema **PALANG.IN** untuk log *real-time*, *whitelist* 1-klik, *benchmark* OpenVINO, dan visualisasi metrik. | Admin dapat melihat log blokir terbaru, menambah/menghapus *whitelist* secara langsung, dan melihat perbandingan performa OpenVINO. |
| **FR-05** | Graph-Denoising Chokepoint Mapper | Membersihkan *poisoned pivots* (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`) dan menyusun peringkat *chokepoint* (termasuk *Top 100 `tracker_id`*). | Graf tidak mengalami *super-cluster collapse* akibat *poisoned pivots* dan menghasilkan tabel/grafik *chokepoint* terurut berdasarkan dampak. |
| **FR-06** | Autonomous Takedown Agent | Menyusun draf laporan *abuse* terstruktur lengkap dengan bukti (`screenshot_url`, `html_sha256`, klaster) dengan kontrol *human-in-the-loop*. | Sistem menghasilkan draf laporan siap tinjau (pratinjau lokal tersedia saat *offline*; pengiriman email/Gmail draft/webhook hanya berjalan setelah persetujuan eksplisit). |
| **FR-07** | Radar & Sandbox (100% Full) | Memasang/menjalankan `certstream` dan `playwright` (diurus oleh Antigravity) di *sandbox* terisolasi untuk memantau domain baru dan mengekstrak *redirect* AMP/CTA, *screenshot*, dan indikator teknis. | Domain baru dari aliran uji/stream dapat diproses secara terisolasi dan menghasilkan rekaman indikator \+ *screenshot* \+ *redirect chain*. |
| **FR-08** | Visual & Stealth Layer (100% Full) | Menjalankan *Visual Embedding* di OpenVINO dan deteksi *stealth* untuk halaman polimorfik (95,6% `html_sha256` unik) dan domain berkedok normal (6,1%). | Sistem mampu mengukur kemiripan visual antar *screenshot* halaman dan menandai indikator *stealth*/*redirect* secara konsisten. |

---

## 6\. Kebutuhan Non-Fungsional, KPI & Arsitektur Teknis

### 6.1 Metrik Keberhasilan (KPI)

- **Latensi Inferensi & DNS:** *Cache hit* \< 2 ms; inferensi OpenVINO lokal per *query* domain targetkan di bawah 10–20 ms di CPU standar agar *browsing* di jaringan *router* terasa mulus.  
- **Kualitas Klasifikasi & *False Positive*:** Menjaga *false positive rate* tetap rendah terutama pada domain populer (Tranco) dan subdomain `pages.dev` sah, didukung *whitelist* 1-klik yang instan.  
- **Kejernihan Graf Sindikat:** Menghilangkan efek *super-cluster collapse* akibat *poisoned pivots* sehingga *Top Chokepoints* (*Top 100 `tracker_id`*, *livechat*, IP non-Cloudflare, klaster `pages.dev`) terpetakan jelas.  
- **Kesiapan *Human-in-the-Loop* & *Offline*:** 100% draf *takedown* melalui persetujuan manusia sebelum dikirim ke kanal eksternal, dan seluruh alur inti \+ pratinjau lokal dapat berjalan tanpa ketergantungan internet saat demo.

### 6.2 Keamanan, Privasi & Tech Stack

- **Privasi & Keamanan:** Tidak mengirim *DNS query* atau data pengguna ke server eksternal milik pengembang; isolasi proses dan *timeout* ketat saat *sandbox* `playwright` berjalan; kredensial email/API disimpan melalui *environment variable* (`.env`) dan tidak pernah di-*commit* ke repositori.  
- **Tech Stack Standar:** Python 3.10/3.11, `pandas`, `numpy`, `networkx`, `scikit-learn`, `torch`, `onnx`, `openvino`, `dnslib`, `sqlite3`, `streamlit`, `plotly`, `requests`, serta modul fase penuh `certstream`, `playwright`, `neo4j` (opsional/terisolasi), dan `smtplib`/Gmail API/Zapier Webhook.

---

## 7\. Struktur Direktori Proyek (Target Eksekusi Antigravity)

```
palang-in/
├── .env.example
├── README.md
├── requirements.txt
├── requirements-full.txt
├── config/
│   └── settings.yaml
├── data/
│   ├── raw/
│   │   ├── domains.csv
│   │   ├── syndicates.csv
│   │   ├── domain_indicators.csv
│   │   ├── tranco_top100k.csv
│   │   └── legitimate_pages_dev.csv
│   ├── processed/
│   └── db/
│       └── palang_in.db
├── models/
│   ├── pytorch/
│   ├── onnx/
│   └── openvino/
├── src/
│   ├── __init__.py
│   ├── data_prep/
│   │   ├── __init__.py
│   │   ├── build_dataset.py
│   │   └── fetch_negatives.py
│   ├── ai_models/
│   │   ├── __init__.py
│   │   ├── char_cnn.py
│   │   ├── train_zero_day.py
│   │   ├── export_openvino.py
│   │   ├── benchmark_openvino.py
│   │   └── visual_embedding.py
│   ├── dns_firewall/
│   │   ├── __init__.py
│   │   ├── db.py
│   │   ├── classifier_client.py
│   │   └── dns_server.py
│   ├── graph_intel/
│   │   ├── __init__.py
│   │   ├── graph_denoiser.py
│   │   └── chokepoint_mapper.py
│   ├── radar_sandbox/
│   │   ├── __init__.py
│   │   ├── certstream_listener.py
│   │   └── playwright_sandbox.py
│   ├── takedown_agent/
│   │   ├── __init__.py
│   │   ├── evidence_builder.py
│   │   └── draft_emailer.py
│   └── dashboard/
│       └── app.py
├── scripts/
│   ├── run_dns.bat
│   ├── run_dns.sh
│   ├── run_dashboard.bat
│   └── run_dashboard.sh
└── tests/
    ├── test_data_prep.py
    ├── test_openvino_model.py
    ├── test_graph_denoiser.py
    └── test_takedown_agent.py
```

---

## 8\. Rencana Fase & Instruksi Eksekusi untuk Antigravity

Antigravity harus mengeksekusi pembangunan secara **bertahap, modular, dan terverifikasi** (setiap fase selesai dengan *test* yang lulus sebelum lanjut ke fase berikutnya):

### Fase 1: Persiapan Data Negatif Otomatis, Dataset Gabungan & Model *Zero-Day* OpenVINO

1. Buat struktur folder (`palang-in/`) dan file konfigurasi (`config/settings.yaml`, `requirements.txt`, `.env.example`).  
2. Buat dan jalankan skrip pengunduhan/pengumpulan otomatis (`fetch_negatives.py`) agar Antigravity menyiapkan `tranco_top100k.csv` dan mengumpulkan/memfilter sampel subdomain `pages.dev` yang sah ke `legitimate_pages_dev.csv`, lalu bangun dataset berlabel (`build_dataset.py`) dengan pemisahan *train/val/test* bebas kebocoran data.  
3. Bangun model *Character-level 1D-CNN* (`char_cnn.py`), latih (`train_zero_day.py`), ekspor ke ONNX dan **Intel OpenVINO IR** (`export_openvino.py`), lalu jalankan *benchmark* kecepatan & akurasi (`benchmark_openvino.py`), termasuk evaluasi spesifik pada subdomain `pages.dev`.

### Fase 2: Local AI-DNS Firewall (Port 53\) & Admin Dashboard (Streamlit)

1. Buat lapisan penyimpanan SQLite (`db.py`) untuk log *DNS query*, *whitelist*, blokir *zero-day*, dan *benchmark*.  
2. Bangun *DNS server* berbasis `dnslib` (`dns_server.py`) yang membaca *whitelist/cache* dulu, memanggil mesin OpenVINO (`classifier_client.py`) untuk domain baru, mengembalikan `0.0.0.0` jika terdeteksi berisiko, atau meneruskan ke *upstream DNS* jika aman.  
3. Bangun *Dashboard* Streamlit (`dashboard/app.py`) dengan identitas **PALANG.IN** (`P A L [A] N G . [I] N`), mikro-kopi *"Akses Dipalang oleh PALANG.IN"*, status *service*, metrik & log *DNS query* *real-time*, tombol **Whitelist 1-klik** (*human-in-the-loop*), dan tab *benchmark* OpenVINO.

### Fase 3: Graph-Denoising Chokepoint Mapper & Autonomous Takedown Agent

1. Buat modul pembersih graf (`graph_denoiser.py`) yang membuang *poisoned pivots* (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`) dan pemeta titik cekik (`chokepoint_mapper.py`) termasuk analisis *Top 100 `tracker_id`*.  
2. Bangun **Autonomous Takedown Agent** (`evidence_builder.py` & `draft_emailer.py`) yang merangkai bukti (`screenshot_url`, `html_sha256`, klaster) menjadi draf laporan *abuse* dengan alur persetujuan manusia (*human-in-the-loop*) serta dukungan *smtplib*/Gmail Draft/Webhook dan pratinjau lokal saat *offline*.  
3. Integrasikan tab *Syndicate Chokepoints* dan *Takedown Drafts* ke dalam `dashboard/app.py`.

### Fase 4: Instalasi & Eksekusi *CertStream*, *Playwright Sandbox* & *Visual Embedding* OpenVINO (100% Full)

1. Antigravity memasang dependensi fase penuh (`certstream`, `playwright`, serta *browser* `playwright` bila diperlukan) dan membuat `certstream_listener.py` serta `playwright_sandbox.py` dengan pembatasan *timeout*, isolasi direktori/proses, dan ekstraksi indikator \+ *screenshot* \+ *redirect* AMP/CTA.  
2. Buat `visual_embedding.py` berbasis OpenVINO untuk membandingkan kemiripan visual *screenshot* halaman guna menghadapi HTML polimorfik dan domain *stealth*.  
3. Sambungkan *pipeline* penuh ke *dashboard* dan tulis *unit test* (`tests/*.py`) untuk memverifikasi seluruh modul.

---

## 9\. Prompt Siap Pakai untuk Antigravity (Copy-Paste per Fase)

### Prompt Antigravity — Fase 1 (Dataset \+ 1D-CNN \+ OpenVINO)

```
Baca PRD & Execution Blueprint proyek PALANG.IN ("Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar.") pada proyek ini dan kerjakan Fase 1 secara lengkap:
1. Buat struktur folder sesuai blueprint (palang-in/), requirements.txt, .env.example, dan config/settings.yaml.
2. Buat dan jalankan src/data_prep/fetch_negatives.py agar secara otomatis mengunduh/menyiapkan tranco_top100k.csv serta mengumpulkan dan memfilter sampel subdomain pages.dev yang sah ke data/raw/legitimate_pages_dev.csv (tanpa domain judol atau duplikat), lalu buat src/data_prep/build_dataset.py untuk menggabungkannya dengan data/raw/domains.csv tanpa data leakage, dengan evaluasi khusus pada subset pages.dev.
3. Buat src/ai_models/char_cnn.py, src/ai_models/train_zero_day.py, src/ai_models/export_openvino.py, dan src/ai_models/benchmark_openvino.py yang melatih Character-level 1D-CNN, mengonversinya ke Intel OpenVINO IR (FP16/INT8), serta mencatat metrik akurasi, precision, recall, FPR, dan latency/throughput di CPU.
4. Buat tests/test_data_prep.py dan tests/test_openvino_model.py lalu jalankan pengujian untuk memastikan semuanya berjalan tanpa error.
```

### Prompt Antigravity — Fase 2 (Local AI-DNS Firewall \+ Streamlit Dashboard)

```
Lanjutkan ke Fase 2 pada proyek PALANG.IN:
1. Buat src/dns_firewall/db.py (SQLite untuk dns_logs, whitelist, dan benchmarks), src/dns_firewall/classifier_client.py (wrapper inferensi OpenVINO IR dengan cache & ambang batas risiko), dan src/dns_firewall/dns_server.py (DNS proxy/server berbasis dnslib di Port 53 yang memblokir domain risiko tinggi dengan 0.0.0.0 dan meneruskan domain aman ke upstream DNS).
2. Buat src/dashboard/app.py menggunakan Streamlit dan Plotly dengan identitas brand PALANG.IN (P A L [A] N G . [I] N, aksen warna kontras pada A kedua dan I, serta notifikasi "Akses Dipalang oleh PALANG.IN") yang menampilkan log DNS real-time, tombol Whitelist 1-klik (human-in-the-loop), statistik blokir/pages.dev, serta tab benchmark OpenVINO.
3. Buat skrip jalankan di scripts/ (run_dns.bat, run_dns.sh, run_dashboard.bat, run_dashboard.sh) dan dokumentasikan cara mengarahkan Primary DNS pada router lokal ke IP mesin server.
```

### Prompt Antigravity — Fase 3 (Graph-Denoising Chokepoint Mapper \+ Autonomous Takedown Agent)

```
Lanjutkan ke Fase 3 pada proyek PALANG.IN:
1. Buat src/graph_intel/graph_denoiser.py dan src/graph_intel/chokepoint_mapper.py menggunakan data/raw/domains.csv, syndicates.csv, dan domain_indicators.csv untuk menyaring poisoned pivots ('ln.run', '#', 'your-verification-code', 'gambleaware.org') dan menghitung Top Chokepoints (termasuk Top 100 tracker_id).
2. Buat src/takedown_agent/evidence_builder.py dan src/takedown_agent/draft_emailer.py yang merangkai bukti (screenshot_url, html_sha256, klaster) menjadi draf laporan abuse dengan kontrol human-in-the-loop (wajib persetujuan sebelum kirim, mendukung smtplib/Gmail Draft/Webhook, serta pratinjau lokal saat offline).
3. Integrasikan tab Syndicate Chokepoints dan Takedown Drafts ke src/dashboard/app.py serta tambahkan tests/test_graph_denoiser.py dan tests/test_takedown_agent.py.
```

### Prompt Antigravity — Fase 4 (CertStream \+ Playwright Sandbox \+ Visual Embedding OpenVINO)

```
Lanjutkan ke Fase 4 (kelengkapan 100%) pada proyek PALANG.IN:
1. Instal/siapkan dependensi fase penuh (certstream, playwright, dan browser playwright bila diperlukan) lalu buat src/radar_sandbox/certstream_listener.py dan src/radar_sandbox/playwright_sandbox.py dengan batas timeout ketat, penanganan error yang aman, ekstraksi rantai redirect AMP/CTA, screenshot, dan indikator teknis.
2. Buat src/ai_models/visual_embedding.py menggunakan Intel OpenVINO untuk ekstraksi/perbandingan embedding visual screenshot guna menghadapi HTML polimorfik dan domain stealth.
3. Tambahkan opsi integrasi di src/dashboard/app.py dan perbarui README.md dengan panduan instalasi, konfigurasi router DNS, pengujian lokal, dan batasan Responsible AI.
```

---

## 10\. Checklist Verifikasi Sebelum Showcase / Penilaian

- [ ] Dataset negatif (Tranco Top 100k \+ subdomain `pages.dev` sah hasil pengumpulan/penyaringan Antigravity) tersedia dan teruji tanpa kebocoran data.  
- [ ] Model OpenVINO IR berjalan lokal di CPU dengan *benchmark* latensi/memori yang terdokumentasi.  
- [ ] **Local AI-DNS Firewall** **PALANG.IN** berjalan di *router* milik sendiri dan memblokir domain judol uji coba tanpa mematikan situs `pages.dev` sah.  
- [ ] *Dashboard* menampilkan log *real-time*, identitas `P A L [A] N G . [I] N`, notifikasi *"Akses Dipalang oleh PALANG.IN"*, tombol *whitelist* 1-klik, peta *chokepoint* bersih dari *poisoned pivots*, dan draf *takedown* dengan persetujuan manusia.  
- [ ] Penjelasan *Responsible AI* (mitigasi berlapis VPN/DoH/seluler, batas string domain vs *stealth*/polimorfik, privasi lokal, *human-in-the-loop*, dan *offline fallback*) siap disampaikan secara jujur dan jelas.