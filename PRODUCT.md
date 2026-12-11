# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Gabungan seimbang dua persona utama:
- **Admin jaringan lokal / keluarga / sekolah:** Menjalankan Local AI-DNS Firewall (Port 53) di jaringan Wi-Fi terkelola, memantau domain berisiko yang diblokir, serta memulihkan *false positive* secara cepat melalui Whitelist 1-klik (*human-in-the-loop*).
- **Analis keamanan siber & evaluator demo/kompetisi:** Menginspeksi pemetaan titik cekik (*chokepoint*) sindikat hulu (*Graph-Denoising*), memantau *Radar CertStream*, mengevaluasi tangkapan layar & rantai redirect *Playwright Sandbox*, memverifikasi kemiripan klon polimorfik via *Visual AI OpenVINO*, dan meninjau/menyetujui draf *takedown* berbasis bukti sebelum dikirim atau diekspor.

## Product Purpose

**PALANG.IN** adalah sistem pertahanan siber *end-to-end*, intelijen infrastruktur ancaman, dan disrupsi ekosistem judi *online* (*judol*) yang berjalan 100% lokal di CPU perangkat. Sistem ini menghentikan resolusi domain *judol zero-day* (termasuk subtipe *stealth* & `*.pages.dev`) di ujung jaringan router/perangkat, sekaligus memetakan infrastruktur bersama sindikat di hulu menjadi paket bukti laporan *takedown* terverifikasi manusia. Keberhasilan terukur bila trafik situs sah tetap lancar tanpa gangguan, domain berbahaya dipalang dengan latensi sub-milidetik, dan analis memiliki bukti akurat yang siap ditinjau secara transparan.

## Positioning

Berbeda dari blocklist DNS statis biasa, **PALANG.IN** memadukan dua lapisan pertahanan yang bekerja berurutan secara lokal:
1. **Deteksi *Zero-Day* di Ujung Jaringan (CPU Lokal):** Model Character-level 1D-CNN berakselerasi Intel OpenVINO INT8 (`0.2288 ms` per domain) yang menyaring domain baru sebelum terhubung ke server bandar.
2. **Intelijen Infrastruktur & Anti-Penghindaran Hulu:** Pembersihan graf (*Graph-Denoising*) terhadap *poisoned pivots* (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`), *Playwright Sandbox* terisolasi, *Visual Embedding* OpenVINO untuk mendeteksi halaman HTML polimorfik (95,6% `html_sha256` unik) serta domain berkedok nama wajar (6,1% *stealth*), dan penyusunan draf *takedown* dengan kontrol *human-in-the-loop* (HITL) ketat.

## Operating Context

Seluruh komponen berjalan luring/lokal pada mesin Windows atau Linux tanpa ketergantungan layanan cloud berbayar:
- **Antarmuka:** Admin Dashboard web Streamlit 7 tab (`src/dashboard/app.py` pada port `8501`).
- **Mesin Jaringan & Data:** Proxy DNS UDP+TCP `src/dns_firewall/dns_server.py` (`0.0.0.0:53` Admin atau `--port 5353` uji non-Admin) terhubung ke SQLite WAL (`data/db/palang_in.db`) lintas proses.
- **Skenario Operasional:** Mendukung demo 1 laptop terpadu (*Demo Quick Tester*, simulasi CertStream *replay*, dan *mock sandbox* aman) serta demo jaringan Wi-Fi langsung dari HP melalui konfigurasi router lokal (seperti TP-Link AC1200 dengan IPv6 dimatikan dan *Primary DNS* diarahkan ke IP LAN server). Dokumentasi operasional dan diagnostik tercantum pada `README.md`, `DEMO_RUNBOOK.md`, `scripts/demo_preflight.py`, `scripts/eval_external_dorkly.py`, dan `scripts/audit_weaknesses.py`.

## Capabilities and Constraints

- **Bahasa antarmuka & UX copy:** Bahasa Indonesia.
- **Privasi 100% lokal:** Inferensi DNS, pencatatan log SQLite, dan perhitungan embedding visual dijalankan di perangkat lokal tanpa mengirim riwayat penelusuran pengguna ke server eksternal.
- **Guardrail klasifikasi & DNS terkunci:** Threshold standar `0.89`, threshold ketat `0.97` untuk suffix instansi/kampus (`*.go.id`, `*.ac.id`, `*.mil.id`, `*.sch.id`), aturan `exact only` pada platform *shared hosting/builder* (`jimdofree.com`, `pages.dev`, dll.), block TTL `5` detik, pemblokiran domain canary DoH (`use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com`), anti-loop upstream (`1.1.1.1` / `8.8.8.8`), dan sinkronisasi whitelist lintas proses langsung tanpa restart server.
- **Kontrol *Human-in-the-Loop* (HITL) ketat:** Pemulihan *false positive* via Whitelist 1-klik memerlukan aksi operator; Autonomous Takedown Agent mengunci pengiriman SMTP/Gmail/Webhook maupun ekspor final hingga reviewer manusia menyetujui dan mengonfirmasi secara eksplisit.
- **Keamanan Sandbox & Auth:** `ALLOW_LIVE_SANDBOX=false` secara bawaan, batas timeout `15.000 ms`, batas `10` redirect, pemblokiran SSRF/skema non-HTTP, serta gerbang autentikasi Dashboard opsional (`DASHBOARD_AUTH_ENABLED=false` secara bawaan).
- **Ketahanan Jaringan (*Fail-Safe*):** *Bounded serve-stale* DNS cache (`stale_max_age_sec: 300`, TTL balasan `15` detik, `DNS_SERVE_STALE_ON_ERROR=true`) khusus untuk domain aman/*whitelist* saat upstream `1.1.1.1` dan `8.8.8.8` tidak terjangkau (domain `BLOCKED` tidak pernah dilayani sebagai *stale*), serta diagnostik multi-adapter dan deteksi perubahan IPv4 LAN (`get_network_diagnostics`).
- **Eskalasi *Near-Threshold* & Kurasi Feedback Offline (HITL):** CertStream Radar mengeskalasikan domain non-*whitelisted* pada rentang skor `[0.70, 0.89)` ke antrean Sandbox (`near_threshold_escalation`) tanpa menurunkan threshold blokir DNS `0.89`; tabel SQLite `curated_feedback` menampung kandidat *false positive*/*negative* secara luring (`CURATED_AUTO_RETRAIN=false`) tanpa menyimpan `client_ip`/PII, menolak root *shared cloud*, mengunci domain institusi (`*.go.id`/`*.ac.id`/`*.mil.id`/`*.sch.id`) ke `institutional_defaced_subpath`, dan mewajibkan persetujuan reviewer manusia sebelum ekspor CSV offline.
- **Batasan jujur sistem:** DNS router lokal tidak mencegat perangkat yang mengaktifkan VPN, Private DNS/DoH eksternal, atau paket data seluler; model leksikal CharCNN tidak dirancang menangkap domain *stealth* murni tanpa jejak leksikal nama domain (`77,67%` dari *false negative* eksternal Dorkly, ditangani melalui lapisan Sandbox, Visual AI, dan Takedown Agent); Visual Embedding saat ini memakai fitur terstruktur deterministik luring (bukan *pretrained vision backbone*); server DNS & Dashboard dijalankan manual per sesi (belum berupa *Windows Service*/*systemd* daemon).

## Brand Commitments

- **Nama produk:** PALANG.IN (wordmark tekstual `P A L [A] N G . [I] N`).
- **Tagline resmi:** *"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."*
- **Mikro-kopi blokir resmi:** *"Akses Dipalang oleh PALANG.IN"*.
- **Aset logo resmi:** `logo-palang.in.svg` (dipertahankan utuh sebagai sumber kebenaran logo).
- **Suara & nada:** Tegas, ringkas, operasional, minimalis, dan jujur terhadap batasan *Responsible AI*.

## Evidence on Hand

- **Artefak & metrik terukur lokal:**
  - `data/processed/benchmark_results.json`: OpenVINO INT8 latensi `0.2288 ms` (`4.34x`), *sync throughput* `28,885.0 dom/s` (`6.23x`), *async throughput* `33,363.8 dom/s`, ukuran `325.9 KB` (`-71.3%` vs PyTorch), F1 subset `*.pages.dev` `99.44%`.
  - `data/processed/graph_denoising_summary.json` & `data/processed/chokepoints_summary.json`: Reduksi LCC `-76.81%` (`46,414 -> 10,763`), `59,270` klaster bersih, cakupan Top 100 `tracker_id` sebesar `55.71%` (`12,952` dari `23,247` domain terlacak).
  - `data/processed/radar_sandbox/`: `certstream_events.json`, `sandbox_reports.json` (8 sampel *mock*, 8 `html_sha256` unik, deteksi *stealth* `walk-the-talk.pages.dev`), dan `visual_similarity_summary.json` (OpenVINO FP16 `0.6674 ms`/gambar, pemisahan kosinus klon sama `>= 0.9925` vs situs sah `<= -0.1155`).
  - `data/processed/takedown_drafts/`: Sampel draf paket bukti `PENDING_REVIEW`.
  - `data/processed/dorkly_external_eval.json` (evaluasi *hold-out* eksternal tanpa *retrain* pada `30.703` domain judol Dorkly, `30.003` / `97,72%` *strict unseen*): *overall recall* `35,33%`, *strict unseen recall* `33,99%` (TLD berpola judol: `.site` `75,71%`, `.xyz` `70,42%`, `.online` `66,29%`), latensi OpenVINO INT8 `0,1893 ms` mean / `0,2420 ms` P95 (`5.283,6 dom/s`).
  - `data/processed/weakness_audit.json`: audit taksonomi `19.856` *false negative* eksternal, pita *near-threshold* `[0.70, 0.89)` (`1.283` domain eksternal / `4,18%`, plafon eskalasi inspeksi `39,51%`; serta `10` dari `46` FN lokal `test_pages_dev.csv`), dan pemisahan `22` domain institusi (`15 sch.id`, `5 ac.id`, `2 go.id`) di bawah guardrail `0.97`.
  - Suite verifikasi otomatis (`63 passed` di `tests/` + `scripts/demo_preflight.py` `READY=True`).
- **Dokumen & aset:** `logo-palang.in.svg`, `README.md`, `DEMO_RUNBOOK.md`, `PRD & Antigravity Blueprint - PALANG.IN (100%).md`.
- **Yang tidak tersedia (dilarang difabrikasi):** Testimoni pelanggan, klaim adopsi produksi ISP/regulator, harga/lisensi komersial, atau studi kasus eksternal.

## Product Principles

1. **Privasi Lokal sebagai Standar:** Inferensi DNS, penyimpanan log, dan analisis visual berjalan di perangkat lokal tanpa kebocoran telemetri atau riwayat pengguna ke pihak ketiga.
2. **Kejelasan Operasional di Atas Hiasan:** Informasi penting (status layanan, metrik KPI, aksi blokir/whitelist, bukti utama) harus langsung terbaca tanpa keterangan berlebih.
3. **Kendali Manusia pada Keputusan Berdampak:** Pemulihan domain melalui whitelist dan eksekusi pengiriman *takedown* wajib disetujui secara sadar oleh operator manusia.
4. **Kejujuran Metrik & *Responsible AI*:** Setiap angka berasal dari artefak uji terverifikasi dan setiap batasan teknis (VPN, DoH, seluler, sifat probabilistik model) disampaikan apa adanya.
5. **Aman Secara Bawaan (*Safe-by-Default*):** Pengujian, demo, dan pelatihan selalu mengutamakan mode *replay*/*mock* terisolasi agar aman di lingkungan nyata.
