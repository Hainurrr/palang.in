---
description: Complete project context, architecture, invariants, current state, and engineering workflow for AI agents working on PALANG.IN.
---

# AGENTS.md - PALANG.IN Project Context & Engineering Guide

> **PALANG.IN** (`P A L [A] N G . [I] N`) - *"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."*
> End-to-end local AI-DNS Firewall, Syndicate Graph-Denoising Chokepoint Mapper, Human-in-the-Loop Takedown Agent, and SSL Radar / Sandbox / Visual AI platform against online gambling (*judol*) ecosystems.
> Developed by **Tim Budag07** (S1 Sistem Informasi, Telkom University) | Repo: `github.com/Hainurrr/palang.in` | License: MIT.

---

## 1. Current State Snapshot (Per 2026-12-18)

- **Implementation Status:** **Phase 1 to Phase 4 + Demo Hardening + External Hold-Out Eval + Weakness Audit + 2-Mode UI/UX Polish + Fase A-E Hardening + D2 MobileNetV3-Small Visual Backbone + Bilingual ID/EN UI + Modular Dashboard (`src/dashboard/tabs/`) = 100% Complete.**
- **Git Baseline:**
  - Branch: `master` synced to `origin/master` (latest pushed commit before UI/modularization: `9d6221e`).
  - Core code-freeze commit: `0d20b96` (`chore: pre-code-freeze polish, trusted seed whitelist, and fresh-clone docs`).
  - **Rule:** Do NOT run `git commit` or `git push` unless the user explicitly asks.
- **Verification Status:**
  - `python -m pytest tests/ -v`: **88 tests** across 15 test modules (unit, OpenVINO parity, DNS UDP/TCP, graph denoising, takedown HITL, radar/sandbox, visual AI & MobileNetV3-Small D2, external eval, weakness/resilience, retrain pipeline, enrichment queue, takedown channel integration, bilingual `ID`/`EN` zero-leak check, and headless Streamlit `AppTest` covering both dashboard modes & all 7 tabs).
  - `python scripts/demo_preflight.py`: `FAIL=0`, `READY=True`.
  - Field-tested live on a **TP-Link Archer C54 (AC1200)** router + **HP** over Wi-Fi (real gambling domains like `layar138af.asia` blocked at `0.9731`, `pawangslota.com`, `dewapetir88dmk.com`, `botindobot22123qwer.com` blocked; benign services and CDN subdomains protected via seed whitelist).
- **Prebuilt Artifacts Already Present (No Retraining Required):**
  - `models/openvino/int8/char_cnn.{xml,bin}` (`325.9 KB`) + `fp16/`, `fp32/`, `models/onnx/char_cnn.onnx`, `models/pytorch/char_cnn_best.pt`.
  - `models/openvino/visual/fp16/visual_embedder.{xml,bin}` (`75.25 KB`) + `fp32/`, `models/onnx/visual_embedder.onnx`.
  - `data/processed/*`: all Phase 1 benchmarks, Phase 3 graph denoising / chokepoints / sample takedown drafts, Phase 4 CertStream replay / mock sandbox / visual similarity summary, plus `dorkly_external_eval.json` and `weakness_audit.json`.
  - `src/dashboard/static/fonts/`: self-hosted `public-sans-latin.woff2` and `jetbrains-mono-latin.woff2`.
- **Untracked / Local-Only Files at Root (Do NOT Delete or Accidentally Commit):**
  - Untracked local deliverables at workspace root (e.g. `AI_Project_Checklist_PALANG_IN.pdf`, `Proposal_Budag07_TelkomUniversity.docx`, or any other user-placed PDF/DOCX files): leave untouched and never stage/commit them accidentally.
  - Gitignored local docs & runtime files: `PRD & Antigravity Blueprint - PALANG.IN (100%).md`, `DESIGN.md`, `PRODUCT.md`, `.env`, `data/db/palang_in.db*`, `data/external/dorkly/`, `.gemini/`, `.impeccable/`.

---

## 2. Non-Negotiable Guardrails & System Invariants

Any future change MUST preserve these invariants unless the user explicitly approves modifying them and re-verifies all affected tests:

1. **Locked Classification Thresholds & Backend:**
   - Default backend: `openvino_int8` on `CPU` (`config/settings.yaml` -> `dns_firewall.backend`).
   - Standard block threshold: **`0.89`** (`dns_firewall.risk_threshold`).
   - Institutional protected-suffix threshold: **`0.97`** (`dns_firewall.protected_suffix_threshold`) for `go.id`, `ac.id`, `mil.id`, `sch.id` (`PROTECTED_INSTITUTIONAL_SUFFIXES`).
   - Visual similarity threshold: **`0.85`** cosine (`radar_sandbox.visual_similarity_threshold`).
   - Do NOT alter model weights or thresholds without running full benchmark + hold-out regression.
2. **Shared Cloud Hosting Exact-Only Rule (`SHARED_CLOUD_SUFFIXES`):**
   - `src/dns_firewall/db.py` defines 26 `SHARED_CLOUD_SUFFIXES` (`pages.dev`, `workers.dev`, `r2.dev`, `netlify.app`, `vercel.app`, `github.io`, `gitlab.io`, `blogspot.com`, `blogspot.co.id`, `web.app`, `firebaseapp.com`, `b-cdn.net`, `kinsta.cloud`, `jimdofree.com`, `wordpress.com`, `wixsite.com`, `weebly.com`, `carrd.co`, `herokuapp.com`, `onrender.com`, `fly.dev`, `railway.app`, `deno.dev`, `is-a.dev`, `surge.sh`, `glitch.me`).
   - Entries in `SHARED_CLOUD_SUFFIXES` are strictly coerced to `match_subdomains=0` (exact-only) via `_coerce_whitelist_match_subdomains()` and `enforce_shared_cloud_exact_only()`. NEVER wildcard-whitelist shared cloud domains.
   - `DEFAULT_TRUSTED_PARENT_WHITELIST` (32 trusted parent domains across CDN/e-commerce/Indonesian banking & fintech) and `config/settings.yaml` `default_whitelist` (48 entries) may overlap with `SHARED_CLOUD_SUFFIXES` (e.g. `jimdofree.com`); any overlapping entry MUST be coerced to exact-only (`match_subdomains=0`) by `_coerce_whitelist_match_subdomains()` and `enforce_shared_cloud_exact_only()`.
3. **DNS Resolution Precedence & Safety:**
   - **DoH Canary Blocking runs BEFORE whitelist:** `use-application-dns.net`, `mask.icloud.com`, `mask-h2.icloud.com` return `NXDOMAIN` (TTL `5s`) when `enable_doh_canary_block: true`, even though `icloud.com` is whitelisted.
   - **Multi-Record Null Blocking (No Fake Root CA / TLS MITM):** Blocked domains return `0.0.0.0` (`A`), `::` (`AAAA`), or empty `NOERROR` / NODATA (`HTTPS`, `SVCB`, etc.) with short `block_ttl_sec: 5` so 1-click whitelisting takes effect immediately.
   - **Cross-Process Whitelist Sync:** `DomainClassifierClient` checks `db.get_whitelist_signature()` (SQLite WAL) so 1-click whitelist edits from Streamlit invalidate cached `BLOCKED` entries in `dns_server.py` without restarting the server.
   - **Anti-Loop Upstream Guard:** Upstream DNS (`1.1.1.1`, fallback `8.8.8.8`, `upstream_timeout_sec: 2.0`) is validated against local loopback/LAN IPs (`validate_upstream_dns`).
   - **Bounded Serve-Stale Fail-Safe:** `DNSResponseCache` may serve stale responses (`stale_max_age_sec: 300`, reply TTL `15s`) on dual-upstream outage ONLY for safe/whitelisted domains; NEVER serve stale records for `BLOCKED` domains.
4. **Responsible AI, HITL & Zero-PII Locks:**
   - `ALLOW_LIVE_SANDBOX=false` (`.env.example` & `settings.yaml`) by default; live Playwright requires explicit opt-in and enforces SSRF/private-IP/non-HTTP blocking, `15000 ms` timeout, and `max_redirects: 10`.
   - `CURATED_AUTO_RETRAIN=false` (`curated_feedback.auto_retrain: false`): never auto-retrain from raw DNS traffic (prevents silent data poisoning).
   - `takedown_agent.require_human_approval: true`: SMTP/Gmail/Webhook dispatch and final export stay locked until explicit human approval & confirmation; evidence URLs are defanged in review UI.
   - `curated_feedback` table NEVER stores `client_ip` or PII (`anonymize_client_ip_in_exports: true`), rejects bare shared-cloud roots, and forces institutional suffixes (`go.id`/`ac.id`/`mil.id`/`sch.id`) to label `institutional_defaced_subpath` (never `judol_fn`).
   - Public repo hygiene: NEVER commit `.env`, `*.db*`, `*_export.csv`, `data/external/`, large raw datasets, uncensored live gambling screenshots, or student NIMs in public tracked files (`README.md` lists names & roles only).
5. **Language, Brand & Writing Style:**
   - Brand wordmark: `P A L [A] N G . [I] N` (accent on 2nd `A` and `I`), logo source of truth: `logo-palang.in.svg`, block micro-copy: `"Akses Dipalang oleh PALANG.IN"`.
   - UI copy & user docs are in Bahasa Indonesia.
   - **Strict editorial rule:** Avoid em dashes (`U+2014`), en dashes (`U+2013`), and emojis across UI (`app.py`), docs, and generated deliverables. Use generic term `HP` (not `iPhone`) in user-facing docs/proposals.

---

## 3. Environment & Platform Quirks

- **OS & Shell:** Windows 11, Windows PowerShell 5.1 (`;` command separator, NEVER `&&` or `||`; use PowerShell cmdlets instead of POSIX tools).
- **Python Runtime:** System `python` (`3.14.3` verified). Note: there is currently NO `.venv` folder inside the workspace root (fresh clones may create `.venv` as documented in `README.md`).
- **Intel OpenVINO Standalone (`2026.4.0`):**
  - On Python 3.14, OpenVINO is loaded from the standalone Intel OpenVINO Toolkit via `src/ai_models/openvino_env.py` (configures DLL directories & disables telemetry `OPENVINO_TELEMETRY_ENABLE=0`).
  - **DO NOT** run `pip install openvino` on this Python 3.14 machine; it can overwrite/break the standalone toolkit bindings.
- **Python 3.14 Compatibility Notes:**
  - `websocket-client` (`>=1.9.0`) is the primary CertStream WebSocket transport (legacy `certstream` wrapper is avoided).
  - `favicon_mmh3` uses pure-Python signed 32-bit MurmurHash3 fallback (`murmurhash3_x86_32`) if `mmh3` is not installed.
- **Streamlit (`>=1.68.0`):**
  - `.streamlit/config.toml` sets light palette (`primaryColor = "#0E6B8A"`, `backgroundColor = "#F2F5F7"`), `enableStaticServing = true`, `gatherUsageStats = false`.
  - `src/dashboard/app.py` relies on modern Streamlit APIs (`border=True`, `height="stretch"`, `st.segmented_control`, `st.toggle`, `st.popover`, `title=`, `alt=`, `st.fragment`).
- **Port 53 & Firewall:**
  - Binding `0.0.0.0:53` on Windows requires **Run as Administrator** + inbound UDP/TCP firewall rule (`scripts/setup_firewall_port53.bat`).
  - For non-admin local dev/testing, run `python -m src.dns_firewall.dns_server --port 5353`. Automated tests bind ephemeral `port=0` on `127.0.0.1`.

---

## 4. Architecture & Codebase Map

| Path | Role & Key Symbols |
| :--- | :--- |
| `config/settings.yaml` | Single source of truth for paths, model params, OpenVINO, DNS firewall (`0.89`/`0.97`, 48 whitelist seeds, DoH canaries, serve-stale), graph poisoned pivots, takedown recipients, radar/sandbox limits, and curated feedback locks. |
| `.env.example` | Environment template (DNS, Dashboard auth `DASHBOARD_AUTH_ENABLED=false`, SMTP/Gmail/Webhook, `ALLOW_LIVE_SANDBOX=false`, `CURATED_AUTO_RETRAIN=false`). |
| `src/data_prep/fetch_negatives.py` | Downloads Tranco Top 100k & collects/filters benign `*.pages.dev` samples; exports `load_settings`, `normalize_domain`, `extract_hostname_from_url`, `is_valid_hostname`. |
| `src/data_prep/build_dataset.py` | Merges positives (`data/raw/domains.csv`) + negatives into zero-leakage 70/15/15 splits (`train.csv`, `val.csv`, `test.csv`, `test_pages_dev.csv`). |
| `src/ai_models/openvino_env.py` | Bootstraps Intel OpenVINO standalone DLL paths and disables telemetry safely. |
| `src/ai_models/char_cnn.py` | `CharCNN` (287,345 params, vocab 41, `max_len=128`, multi-scale 1D conv kernels `[3, 5, 7]`, binary classification via `sigmoid`). |
| `src/ai_models/train_zero_day.py` | Trains `CharCNN` with `pages_neg` stratum weight (`8.1742`) and calibrates threshold (`0.89`). |
| `src/ai_models/export_openvino.py` | Exports PyTorch -> ONNX -> OpenVINO IR `FP32`, `FP16`, and NNCF `INT8`. |
| `src/ai_models/benchmark_openvino.py` | Benchmarks latency/throughput/accuracy across 4 backends -> `data/processed/benchmark_results.{json,csv}` & `benchmark_report.md`. |
| `src/ai_models/visual_embedding.py` | Lightweight deterministic visual feature embedder (`128x128` -> `128-d` L2-normalized vector) exported to OpenVINO IR `FP16`/`FP32` for cosine similarity polymorphic clustering (`>= 0.85`). |
| `src/dns_firewall/db.py` | `FirewallDB`: SQLite WAL (`timeout=5.0`, `busy_timeout=5000`) persistence for 5 tables (`dns_logs`, `whitelist`, `benchmarks`, `service_status`, `curated_feedback`), `SHARED_CLOUD_SUFFIXES`, `DEFAULT_TRUSTED_PARENT_WHITELIST`, `extract_curation_domain`, zero-PII export. |
| `src/dns_firewall/classifier_client.py` | `DomainClassifierClient`, `DomainLRUCache`, `ClassificationResult`: OpenVINO INT8 inference wrapper with local-domain bypass, whitelist precedence, cross-process sync, LRU cache (`4096`/`300s`), and `0.89`/`0.97` thresholds. |
| `src/dns_firewall/dns_server.py` | `PalangDNSResolver`, `PalangDNSServer`, `DNSResponseCache`: Threaded UDP + TCP DNS server (`dnslib`), multi-record blocking, DoH canary `NXDOMAIN`, anti-loop upstream failover, serve-stale cache, LAN IP diagnostics (`get_network_diagnostics`, `diagnose_port_bind_error`). |
| `src/graph_intel/graph_denoiser.py` | Filters poisoned pivots (`ln.run`, `#`, `your-verification-code`, `gambleaware.org` + extended list) to prevent super-cluster collapse -> `graph_denoising_summary.json`, `denoised_clusters.csv`. |
| `src/graph_intel/chokepoint_mapper.py` | Ranks Top 100 infrastructure chokepoints (`tracker_id`, `livechat_id`, non-Cloudflare origin IPs, `*.pages.dev` clusters) -> `top_chokepoints.csv`, `chokepoints_summary.json`. |
| `src/takedown_agent/evidence_builder.py` | Builds structured cluster evidence packets (domains, `tracker_id`, `screenshot_url`, `html_sha256`, impact summary) while rejecting poisoned pivots. |
| `src/takedown_agent/draft_emailer.py` | Strict HITL draft lifecycle (`PENDING_REVIEW` -> `APPROVED` / `REJECTED`), audit log, local JSON/EML export, and optional SMTP/Gmail/Webhook dispatch. |
| `src/radar_sandbox/certstream_listener.py` | Real-time SSL CT WebSocket listener (`websocket-client`) + offline `replay` mode; scores new domains with OpenVINO INT8 and escalates `[0.70, 0.89)` near-threshold & `*.pages.dev` candidates to sandbox queue. |
| `src/radar_sandbox/playwright_sandbox.py` | Isolated headless Chromium sandbox (`find_chromium_executable`, SSRF/scheme guard, `15s` timeout, max `10` redirects, extracts AMP/CTA redirects, screenshot, `html_sha256`, `favicon_mmh3`, stealth signals) + safe `mock` mode. |
| `src/dashboard/app.py` + `shared.py` + `helpers.py` + `i18n.py` + `tabs/*.py` + `style.css` | Modular Streamlit Admin Dashboard (thin ~215-line router + 7 tab modules, bilingual `ID`/`EN` toggle, `?` tooltips & glossary, 2 task modes). Design tokens documented in local `DESIGN.md`. |
| `scripts/` | `demo_preflight.py`, `eval_external_dorkly.py`, `audit_weaknesses.py`, `start_demo.bat`, `setup_firewall_port53.bat`, `run_dns.{bat,sh}`, `run_dashboard.{bat,sh}`. |
| `tests/` | 10 pytest modules totaling 70 tests (`test_data_prep`, `test_openvino_model`, `test_dns_firewall`, `test_graph_denoiser`, `test_takedown_agent`, `test_radar_sandbox`, `test_visual_embedding`, `test_hardening`, `test_external_eval`, `test_weakness_and_resilience`). |

---

## 5. Dashboard UX Structure & Test-Sensitive Symbols

`src/dashboard/app.py` splits workflows by safety persona via sidebar `Mode Tugas` (`st.session_state["palang_work_mode"]`):

- **Mode 1: `Operasional Harian`** (`MODE_OPERATIONAL`, default):
  1. `Live Firewall & Log` (4-column KPI grid, manual domain probe + visual threshold ruler, live DNS log with 1-click whitelist & safe `st.popover`-confirmed log cleanup, optional `st.fragment` auto-refresh).
  2. `Whitelist (Human-in-the-Loop)` (seed/manual whitelist table, add/remove controls, quick judol curation submission).
  3. `Panduan Router DNS` (LAN IPv4 detection, port status, TP-Link AC1200 & HP setup steps).
- **Mode 2: `Intelijen & Investigasi`** (`MODE_INTEL`):
  4. `Radar, Sandbox & Visual AI` (3 sub-views: `CertStream Radar`, `Playwright Sandbox`, `Visual AI (OpenVINO)`).
  5. `Syndicate Chokepoints` (before/after Graph-Denoising comparison, Top 100 chokepoints, bridge graph).
  6. `Takedown Drafts` (guardrail inspector & Approve/Reject at top; defanged evidence collapsed below; Final Dispatch/Export hidden until `APPROVED`).
  7. `Benchmark, Kurasi & Demo` (OpenVINO INT8 speedup charts, Weakness Audit & Curated Feedback HITL review/export, Demo Quick Tester & Reset Log Demo).

**Important for Refactoring:** Tests directly import and assert on helper functions in `src/dashboard/app.py` (including `render_wordmark_html`, `render_block_notice_html`, `compute_int8_highlights`, `filter_unwhitelisted_blocked`, `render_threshold_ruler_html`, `build_brand_logo_data_uri`, `_defang_url`, `is_dashboard_auth_enabled`, etc.). Keep signatures and outputs backwards-compatible or update tests deliberately.

---

## 6. Verified Ground-Truth Metrics

Never invent or approximate project metrics. Use these exact verified figures from `data/processed/` and `models/`:

- **Dataset (`dataset_summary.json`):** `193,799` clean domains (`93,553` judol positives from Iqbal Bahtiar; `99,347` Tranco Top 100k + `899` legit `*.pages.dev` = `100,246` negatives). Anti-leakage split: `135,657` train / `29,070` val / `29,072` test (`0` leakage across 8 automated checks; `4,547` `test_pages_dev.csv`).
- **Training Fit (`training_metrics.json` / `training_history.json`):** `CharCNN` (`287,345` params), best epoch `14` (`train_loss` `0.1998 -> 0.0498`, Val F1 `0.9726`, Test F1 `0.9769`, good fit). Stratum weight `pages_neg = 8.1742`.
- **CPU Inference & Accuracy (`benchmark_results.json`, `openvino_int8`, threshold `0.89`):**
  - Disk size: `325.9 KB` (`-71.3%` vs PyTorch `1135.84 KB`).
  - Latency: `0.2288 ms` mean / `0.3725 ms` P95 (**4.34x** vs PyTorch `0.9940 ms`); Batch-1 QPS `4,370.7`.
  - Throughput: `28,885.0 dom/s` sync (**6.23x**), `33,363.8 dom/s` async (**7.19x**).
  - Internal test (`29,072`): Accuracy `97.81%`, Precision `99.24%`, Recall `96.19%`, F1 `97.69%`, FPR `0.69%`, ROC-AUC `0.9941`.
  - `*.pages.dev` subset (`4,547`): Accuracy `98.92%`, Precision `99.93%`, Recall `98.96%`, F1 `99.44%`, FPR `2.22%`, ROC-AUC `0.9975` (`3/135` FP, `46/4,412` FN).
- **External Hold-Out (`dorkly_external_eval.json` & `weakness_audit.json`, no retrain):**
  - Source: Dorkly-Database by Devin Nathaniel (`52,151` raw -> `30,703` unique valid judol; `30,003` / `97.72%` strict unseen).
  - Recall: `35.33%` overall (`10,847/30,703`), `33.99%` strict unseen (`10,198/30,003`); strong on lexical TLD patterns (`.site` `75.71%`, `.xyz` `70.42%`, `.online` `66.29%`); latency `0.1893 ms` mean / `0.2420 ms` P95.
  - Weakness taxonomy (`19,856` external FNs): `77.67%` (`17,028`) are clean/brand/expired **stealth** domains with zero lexical gambling keywords; `1,283` (`4.18%`) sit in near-threshold `[0.70, 0.89)` escalated to Sandbox; `22` institutional domains (`15 sch.id`, `5 ac.id`, `2 go.id`) intentionally shielded by the `0.97` guardrail.
- **Graph-Denoising (`graph_denoising_summary.json` & `chokepoints_summary.json`):**
  - `5,410` poisoned edges removed; LCC shrunk **-76.81%** (`46,414 -> 10,763` domains) into `59,270` clean clusters; `32,136` shared Cloudflare IPs filtered leaving `2,529` non-Cloudflare origin IPs; Top 100 `tracker_id` cover `55.71%` (`12,952/23,247`) of tracked domains.
- **Visual Embedding (`visual_similarity_summary.json`, OpenVINO FP16):**
  - `75.25 KB`, `0.6674 ms`/image benchmark (`1.6799 ms` end-to-end on 8 mock screenshots, parity `1.0`), same-template cosine `>= 0.9925` vs benign `<= -0.1155`, catches stealth domain `walk-the-talk.pages.dev` in cluster `VIS-CLU-0001`.

---

## 7. Essential Commands (Windows PowerShell 5.1)

```powershell
# 1. Fast preflight health check (< 5s, must report FAIL=0 and READY=True)
python scripts/demo_preflight.py

# 2. Full automated test suite (70 tests including headless Streamlit AppTest)
python -m pytest tests/ -v

# 3. Quick syntax check on edited Python files
python -m py_compile src/dns_firewall/db.py src/dns_firewall/classifier_client.py src/dns_firewall/dns_server.py src/dashboard/app.py

# 4. Run DNS Firewall safely without Admin (Port 5353)
python -m src.dns_firewall.dns_server --port 5353

# 5. Run Admin Dashboard (http://localhost:8501)
streamlit run src/dashboard/app.py --server.port 8501

# 6. Offline external evaluation & weakness audit (gracefully skips if data/external/dorkly is empty)
python scripts/eval_external_dorkly.py
python scripts/audit_weaknesses.py

# 7. Regenerate Phase 3 / Phase 4 offline demo artifacts
python -m src.graph_intel.graph_denoiser
python -m src.graph_intel.chokepoint_mapper
python -m src.takedown_agent.draft_emailer --generate-samples
python -m src.radar_sandbox.certstream_listener --mode replay --limit 60
python -m src.radar_sandbox.playwright_sandbox --mode mock
python -m src.ai_models.visual_embedding --export --analyze-sandbox
```

---

## 8. Known Limitations & Prioritized Future Roadmap

When asked to improve or extend PALANG.IN beyond the current release, prioritize these real architectural gaps:

1. **Closing the Stealth Domain Gap (`77.67%` of External FNs):**
   - Lexical DNS-only `CharCNN` cannot detect clean/expired brand domains (e.g. `superfun99-ye.com`, `walk-the-talk.pages.dev`) without gambling tokens in the hostname.
   - **Next step:** Build an asynchronous post-DNS enrichment queue (out-of-band so DNS stays `< 1 ms`) combining HTTP header / redirect chain / HTML DOM signals + upgrading `visual_embedding.py` from deterministic structural features to a lightweight pretrained CNN/ViT backbone (e.g. MobileNetV3-Small) quantized to OpenVINO INT8/FP16.
2. **Curated Retraining & Architecture Hyperparameter Tuning:**
   - Current model performed threshold calibration (`0.89`/`0.97`) and 4-backend benchmarking, not exhaustive architecture grid search (`embed_dim`, `kernel_sizes`, `dropout`, `lr`).
   - **Next step:** Build an offline, human-triggered training job consuming `APPROVED_FOR_CURATION` rows from `curated_feedback` + hard-negative mining from false positives, gated by automated regression assertions (`FPR <= 1.0%`, `*.pages.dev F1 >= 0.99`, `0` institutional FP) before promoting a new OpenVINO INT8 IR.
3. **Production Deployment & Network Bypass Mitigation:**
   - DNS and Dashboard currently run interactively per session (`scripts/start_demo.bat`), and devices using VPN, cellular data, or DoH/DoT bypass local Port 53.
   - **Next step:** Package as Windows Service / `systemd` unit, add automated LAN IP change watchdog notifications, and optionally support local DoT (`853`) / DoH (`443`) termination on managed LANs.
4. **Dashboard Modularization (Post-Freeze):**
   - `src/dashboard/app.py` is ~3,949 lines. If refactored into submodules under `src/dashboard/`, re-export all tested symbols from `src/dashboard/app.py` so none of the 70 tests break.
5. **Takedown Channel Integration Testing:**
   - SMTP, Gmail API, and Webhook channels are implemented with offline fallback; adding staging/mock HTTP server integration tests will further harden real-world abuse reporting while keeping mandatory HITL sign-off.

---

## 9. Agent Working Protocol

Before and after making any code changes in this repository:
1. **Read before editing:** Inspect `config/settings.yaml`, the target module, and its corresponding test file in `tests/`.
2. **Respect invariants:** Verify Section 2 guardrails (`0.89`/`0.97`/`0.85`, `SHARED_CLOUD_SUFFIXES`, DoH canary order, WAL mode, zero-PII, `ALLOW_LIVE_SANDBOX=false`, `auto_retrain=false`).
3. **Never leak secrets or PII:** Check `.gitignore` and `git status --short` after changes.
4. **Verify completely:** Run `python -m py_compile` on touched files, `python -m pytest tests/ -v` (expect 100% pass), and `python scripts/demo_preflight.py` (expect `FAIL=0`, `READY=True`).
5. **Ask before Git writes:** Do not commit, amend, or push unless explicitly requested by the user.
