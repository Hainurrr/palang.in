# PALANG.IN — Benchmark Report (CPU Inference & Pages.dev Evaluation)

- **Generated:** `2026-12-07T10:17:39Z`
- **Device:** `CPU` (Logical Cores: `20`, OpenVINO `2026.4.0-22959-99c81491cc3-releases/2026/4`)
- **Test Set:** `29072` domains (`4547` `*.pages.dev`)
- **Calibrated Threshold:** `0.89`

## 1. Latensi & Throughput CPU

| Backend | Disk (KB) | Mean Lat (ms) | P95 Lat (ms) | QPS (b=1) | Speedup (Lat) | Sync TP (dom/s) | Speedup (TP) | Async TP (dom/s) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `pytorch_cpu` | 1135.84 | 0.9940 | 1.2972 | 1006.1 | 1.00x | 4638.8 | 1.00x | - |
| `openvino_fp32` | 1140.06 | 0.2936 | 0.4296 | 3406.2 | 3.39x | 6980.0 | 1.50x | 10373.1 |
| `openvino_fp16` | 586.1 | 0.4555 | 0.7050 | 2195.6 | 2.18x | 3901.1 | 0.84x | 4577.5 |
| `openvino_int8` | 325.9 | 0.2288 | 0.3725 | 4370.7 | 4.34x | 28885.0 | 6.23x | 33363.8 |

## 2. Akurasi, Precision, Recall & FPR (Threshold Terkalibrasi `0.89`)

| Backend | Subset | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `pytorch_cpu` | `overall` | 0.9777 | 0.9925 | 0.9610 | 0.9765 | 0.0068 | 0.9942 |
| `pytorch_cpu` | `pages_dev` | 0.9892 | 0.9993 | 0.9896 | 0.9944 | 0.0222 | 0.9975 |
| `pytorch_cpu` | `non_pages_dev` | 0.9755 | 0.9893 | 0.9479 | 0.9682 | 0.0066 | 0.9921 |
| `pytorch_cpu` | `tranco_only` | 0.9934 | 0.0000 | 0.0000 | 0.0000 | 0.0066 | N/A |
| `openvino_fp32` | `overall` | 0.9777 | 0.9925 | 0.9610 | 0.9765 | 0.0068 | 0.9942 |
| `openvino_fp32` | `pages_dev` | 0.9892 | 0.9993 | 0.9896 | 0.9944 | 0.0222 | 0.9975 |
| `openvino_fp32` | `non_pages_dev` | 0.9755 | 0.9893 | 0.9479 | 0.9682 | 0.0066 | 0.9921 |
| `openvino_fp32` | `tranco_only` | 0.9934 | 0.0000 | 0.0000 | 0.0000 | 0.0066 | N/A |
| `openvino_fp16` | `overall` | 0.9777 | 0.9925 | 0.9610 | 0.9765 | 0.0068 | 0.9942 |
| `openvino_fp16` | `pages_dev` | 0.9892 | 0.9993 | 0.9896 | 0.9944 | 0.0222 | 0.9975 |
| `openvino_fp16` | `non_pages_dev` | 0.9755 | 0.9893 | 0.9479 | 0.9682 | 0.0066 | 0.9921 |
| `openvino_fp16` | `tranco_only` | 0.9934 | 0.0000 | 0.0000 | 0.0000 | 0.0066 | N/A |
| `openvino_int8` | `overall` | 0.9781 | 0.9924 | 0.9619 | 0.9769 | 0.0069 | 0.9941 |
| `openvino_int8` | `pages_dev` | 0.9892 | 0.9993 | 0.9896 | 0.9944 | 0.0222 | 0.9975 |
| `openvino_int8` | `non_pages_dev` | 0.9760 | 0.9891 | 0.9493 | 0.9688 | 0.0068 | 0.9920 |
| `openvino_int8` | `tranco_only` | 0.9932 | 0.0000 | 0.0000 | 0.0000 | 0.0068 | N/A |

## 3. Sanity Probe — Held-Out Test Split (openvino_int8)

| Domain | Group | Source | Label | Risk Score | Blocked (`0.50`) | Blocked (`cal`) |
| :--- | :--- | :--- | :---: | ---: | :---: | :---: |
| `ezviz7.com` | `benign_popular` | `tranco` | 0 | 0.0969 | False | False |
| `domaincontrol.com` | `benign_popular` | `tranco` | 0 | 0.0038 | False | False |
| `amazon.com` | `benign_popular` | `tranco` | 0 | 0.0032 | False | False |
| `cryptaa.pages.dev` | `benign_pages_dev` | `hackernews` | 0 | 0.0278 | False | False |
| `transec-taxonomy.pages.dev` | `benign_pages_dev` | `hackernews` | 0 | 0.0132 | False | False |
| `phylaxx.pages.dev` | `benign_pages_dev` | `hackernews` | 0 | 0.0608 | False | False |
| `apigacor.onl` | `judol_non_pages` | `judol_domains` | 1 | 0.9878 | True | True |
| `casinoadvisor.com` | `judol_non_pages` | `judol_domains` | 1 | 0.9946 | True | True |
| `wtobet99.fun` | `judol_non_pages` | `judol_domains` | 1 | 0.9995 | True | True |
| `megawayscasino-sports-bet.pages.dev` | `judol_pages_dev` | `judol_domains` | 1 | 0.9979 | True | True |
| `maya-brn303.pages.dev` | `judol_pages_dev` | `judol_domains` | 1 | 0.9972 | True | True |
| `thailandslotdepositdana.pages.dev` | `judol_pages_dev` | `judol_domains` | 1 | 0.9981 | True | True |

## 4. Error Analysis — Subset `pages.dev` (openvino_int8, thr=0.89)

- **False Positives:** `3` / `135`
- **False Negatives:** `46` / `4412`

### False Positives (`pages.dev` sah terblokir)

| Domain | Source | Risk Score |
| :--- | :--- | ---: |
| `main.mirror-landing-43t.pages.dev` | `hackernews` | 0.9804 |
| `blogs-cloud-updates-1.greptime-website.pages.dev` | `hackernews` | 0.9664 |
| `kuangzixian.pages.dev` | `github_api` | 0.9245 |

### False Negatives Terendah (15 skor terendah dari `pages.dev` judol)

| Domain | Risk Score |
| :--- | ---: |
| `walk-the-talk.pages.dev` | 0.0029 |
| `wobuzhidao.pages.dev` | 0.0029 |
| `online-cpt.pages.dev` | 0.0075 |
| `1-tm.pages.dev` | 0.0081 |
| `yumeuniverse.pages.dev` | 0.0086 |
| `sixonenine.pages.dev` | 0.0094 |
| `competentgroupservices.pages.dev` | 0.0120 |
| `prblood.pages.dev` | 0.0132 |
| `tfl.pages.dev` | 0.0210 |
| `headshot-2027.pages.dev` | 0.0213 |
| `chadrockmotors-com.pages.dev` | 0.0228 |
| `xn-ternatett-x7ab-com.pages.dev` | 0.0291 |
| `bochupedia.pages.dev` | 0.0326 |
| `nusaonlinelink.pages.dev` | 0.0463 |
| `pretty-litel-baby.pages.dev` | 0.0659 |
