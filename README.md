# P A L [A] N G . [I] N
> **"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."**

**PALANG.IN** adalah sistem pertahanan siber *end-to-end*, intelijen ancaman, dan disrupsi ekosistem judi *online* (*judol*) berbasis **Local AI-DNS Firewall** (Port 53 + Intel OpenVINO), **Graph-Denoising Chokepoint Mapper**, serta **Autonomous Takedown Agent** berkendali *human-in-the-loop*.

## Struktur Proyek
- `config/settings.yaml` — Konfigurasi terpusat data, model CharCNN, OpenVINO IR, dan parameter sistem.
- `src/data_prep/` — Pengumpulan dataset negatif otomatis (`fetch_negatives.py`) dan pembangunan split bebas kebocoran (`build_dataset.py`).
- `src/ai_models/` — Arsitektur Character-level 1D-CNN (`char_cnn.py`), pelatihan (`train_zero_day.py`), ekspor ONNX & Intel OpenVINO IR FP32/FP16/INT8 (`export_openvino.py`), serta benchmark CPU (`benchmark_openvino.py`).
- `src/dns_firewall/`, `src/graph_intel/`, `src/radar_sandbox/`, `src/takedown_agent/`, `src/dashboard/` — Modul lanjutan Fase 2–4.
- `tests/` — Suite pengujian otomatis `pytest`.

## Instalasi Cepat (Fase 1)
```bash
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
```

*(Catatan: Jika memakai Intel OpenVINO Toolkit standalone di Windows, jalankan `setupvars.ps1` sebelum menjalankan skrip OpenVINO atau set `INTEL_OPENVINO_DIR`.)*

## Menjalankan Pipeline Fase 1
```bash
# 1. Siapkan Tranco Top 100k & kumpulkan/filter subdomain pages.dev sah
python -m src.data_prep.fetch_negatives

# 2. Gabungkan dengan data/raw/domains.csv tanpa data leakage
python -m src.data_prep.build_dataset

# 3. Latih Character-level 1D-CNN (evaluasi overall + subset pages.dev)
python -m src.ai_models.train_zero_day

# 4. Konversi ke ONNX & Intel OpenVINO IR (FP32 / FP16 / INT8)
python -m src.ai_models.export_openvino

# 5. Jalankan benchmark metrik klasifikasi & latensi/throughput CPU
python -m src.ai_models.benchmark_openvino

# 6. Jalankan seluruh unit & integration test Fase 1
python -m pytest tests/test_data_prep.py tests/test_openvino_model.py -v
```

## Roadmap Implementasi
- **Fase 1 (Selesai):** Dataset negatif (`tranco_top100k.csv`, `legitimate_pages_dev.csv`), dataset split anti-leakage, Character-level 1D-CNN, konversi Intel OpenVINO IR (`FP32`/`FP16`/`INT8`), dan benchmark CPU.
- **Fase 2:** Local AI-DNS Firewall (`dnslib` + `sqlite3`) & Admin Dashboard (`streamlit` + `plotly`).
- **Fase 3:** Graph-Denoising Chokepoint Mapper (`networkx`) & Autonomous Takedown Agent (*human-in-the-loop*).
- **Fase 4:** Radar `certstream`, `playwright` sandbox collector, dan Visual Embedding OpenVINO.
