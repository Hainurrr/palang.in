"""Diagnostic audit for PALANG.IN false negatives, near-threshold drift, and institutional guardrails.

Reads aggregate external evaluation outputs (`data/processed/dorkly_external_eval.json`)
and local held-out benchmark outputs (`data/processed/benchmark_results.json` / `test_pages_dev.csv`),
separates institutional subpath defacements (`.go.id`, `.ac.id`, `.sch.id`, `.mil.id`) that MUST
stay guarded by threshold `0.97`, and writes structured summary diagnostics to
`data/processed/weakness_audit.json` without retraining or modifying live thresholds.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from scripts.eval_external_dorkly import classify_fn_pattern, extract_suffix  # noqa: E402
from src.data_prep.fetch_negatives import (  # noqa: E402
    DEFAULT_CONFIG_PATH,
    load_settings,
    normalize_domain,
)
from src.dns_firewall.classifier_client import DomainClassifierClient  # noqa: E402

FN_TAXONOMY_MITIGATION: dict[str, dict[str, str]] = {
    "clean_brand_or_generic_stealth": {
        "layer": "Layer 4 (Playwright Sandbox + Visual Embedding OpenVINO FP16)",
        "action": (
            "Inspeksi DOM/redirect CTA dan kemiripan visual screenshot di sandbox terisolasi; "
            "lapisan leksikal tidak boleh menebak domain bersih tanpa jejak nama."
        ),
    },
    "short_label_sld": {
        "layer": "Layer 4 (Sandbox + Graph Chokepoints) + Curated HITL",
        "action": (
            "Domain <= 6 huruf terlalu ambigu untuk diblokir leksikal; korelasikan tracker_id/livechat_id "
            "dan ajukan hanya domain terverifikasi manusia via kurasi offline."
        ),
    },
    "hyphenated_stealth": {
        "layer": "Layer 4 (CertStream Stealth Watch + Playwright Sandbox)",
        "action": (
            "Tangkap sinyal kata kunci konten, favicon_mmh3, dan redirect CTA di Sandbox; "
            "kumpulkan ke paket bukti Takedown Agent."
        ),
    },
    "near_threshold_borderline": {
        "layer": "Layer 2/4 (CertStream Near-Threshold Escalation [0.70, 0.89))",
        "action": (
            "Pertahankan threshold blokir DNS 0.89 untuk mencegah false positive; "
            "eskalasikan domain [0.70, 0.89) ke antrean inspeksi Sandbox & Visual AI."
        ),
    },
    "numeric_only_sld": {
        "layer": "Layer 4 (Sandbox + Redirect Chain Analysis)",
        "action": (
            "Hindari blokir domain numerik polos secara membabi buta; konfirmasi muatan judol di Sandbox "
            "atau blokir pada pivot infrastruktur backend."
        ),
    },
    "protected_suffix_defaced": {
        "layer": "Layer 3/4 (Guardrail 0.97 + Content Takedown / CSIRT Notification)",
        "action": (
            "WAJIB menjaga guardrail DNS >= 0.97 agar situs resmi pemerintah/kampus/sekolah tidak "
            "terblokir massal; tangani via laporan subpath terkurasi ke pengelola instansi/Komdigi."
        ),
    },
    "whitelisted_seed": {
        "layer": "Layer 2 (Human-in-the-Loop Whitelist Review)",
        "action": "Review manual entri whitelist bila terindikasi penyalahgunaan tenant/subdomain.",
    },
}


def _resolve_under_root(project_root: Path, path_like: str | Path) -> Path:
    p = Path(path_like)
    return p if p.is_absolute() else (project_root / p)


def _find_bin_count(dist_obj: dict[str, Any], target_range: str) -> tuple[int, float]:
    for b in dist_obj.get("bins", []):
        if b.get("range") == target_range:
            return int(b.get("count", 0)), float(b.get("pct", 0.0))
    return 0, 0.0


def _scan_local_pages_dev_near_threshold(
    csv_path: Path,
    classifier: DomainClassifierClient,
    low_band: float = 0.70,
    high_band: float = 0.89,
) -> dict[str, Any]:
    if not csv_path.is_file():
        return {"scanned": False}

    pos_domains: list[str] = []
    with csv_path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        for row in csv.DictReader(fh):
            if str(row.get("label", "0")).strip() != "1":
                continue
            dom = normalize_domain(str(row.get("fqdn") or row.get("domain") or ""))
            if dom:
                pos_domains.append(dom)

    near_count = 0
    below_band_count = 0
    above_or_blocked_count = 0
    near_examples: list[dict[str, Any]] = []

    for dom in pos_domains:
        res = classifier.classify(dom)
        if res.blocked or res.risk_score >= high_band:
            above_or_blocked_count += 1
        elif low_band <= res.risk_score < high_band:
            near_count += 1
            if len(near_examples) < 5:
                near_examples.append(
                    {
                        "domain": dom,
                        "risk_score": round(float(res.risk_score), 6),
                        "threshold": round(float(res.threshold), 2),
                    }
                )
        else:
            below_band_count += 1

    return {
        "scanned": True,
        "positive_total": len(pos_domains),
        "blocked_or_ge_0_89": above_or_blocked_count,
        "near_threshold_0_70_to_0_89": near_count,
        "below_0_70": below_band_count,
        "near_threshold_examples": near_examples,
    }


def _audit_external_dorkly(ext_data: dict[str, Any], prot_suffixes: list[str], prot_thr: float) -> dict[str, Any]:
    ov = ext_data.get("overall_metrics", {})
    un = ext_data.get("strict_unseen_metrics", {})
    lat = ext_data.get("latency_ms", {})
    fn_info = ext_data.get("false_negative_analysis", {})
    prot = ext_data.get("protected_suffix_metrics", {})
    dist = ext_data.get("risk_score_distribution", {})
    dist_ov = dist.get("overall", {})
    dist_un = dist.get("strict_unseen", {})

    total_fn = int(fn_info.get("total_false_negatives", 0))
    overall_pat = fn_info.get("fn_pattern_breakdown", {})
    unseen_pat = fn_info.get("strict_unseen_fn_pattern_breakdown", {})

    taxonomy: dict[str, dict[str, Any]] = {}
    for pat, cnt in overall_pat.items():
        cnt_int = int(cnt)
        meta_mit = FN_TAXONOMY_MITIGATION.get(
            pat,
            {
                "layer": "Layer 4 (Sandbox & Graph Intel)",
                "action": "Investigasi manual dan korelasi infrastruktur.",
            },
        )
        taxonomy[pat] = {
            "count": cnt_int,
            "strict_unseen_count": int(unseen_pat.get(pat, 0)),
            "pct_of_fn": round((cnt_int / total_fn) * 100.0, 2) if total_fn > 0 else 0.0,
            "mitigation_layer": meta_mit["layer"],
            "recommended_action": meta_mit["action"],
        }

    near_ov_cnt, near_ov_pct = _find_bin_count(dist_ov, "[0.70, 0.89)")
    near_un_cnt, near_un_pct = _find_bin_count(dist_un, "[0.70, 0.89)")
    ov_total = int(ov.get("total", 0))
    ov_detected = int(ov.get("detected_blocked", 0))
    un_total = int(un.get("total", 0))
    un_detected = int(un.get("detected_blocked", 0))

    raw_fn_samples = list(fn_info.get("sample_false_negatives", []))
    inst_examples: list[dict[str, Any]] = []
    non_inst_examples: list[dict[str, Any]] = []
    prot_set = set(prot_suffixes)
    for item in raw_fn_samples:
        clean_entry = {
            "domain": item.get("domain"),
            "suffix": item.get("suffix"),
            "risk_score": item.get("risk_score"),
            "threshold": item.get("threshold"),
            "pattern_category": item.get("pattern_category"),
            "is_strict_unseen": item.get("is_strict_unseen"),
        }
        if item.get("pattern_category") == "protected_suffix_defaced" or item.get("suffix") in prot_set:
            inst_examples.append(clean_entry)
        else:
            non_inst_examples.append(clean_entry)

    return {
        "source_files": ext_data.get("dorkly_ingestion", {}).get("source_files", []),
        "overall_total": ov_total,
        "overall_detected_blocked": ov_detected,
        "overall_recall_pct": float(ov.get("detection_rate_pct", 0.0)),
        "strict_unseen_total": un_total,
        "strict_unseen_detected_blocked": un_detected,
        "strict_unseen_recall_pct": float(un.get("detection_rate_pct", 0.0)),
        "latency_mean_ms": float(lat.get("mean_ms", 0.0)),
        "latency_p95_ms": float(lat.get("p95_ms", 0.0)),
        "throughput_domains_per_sec": float(lat.get("throughput_domains_per_sec", 0.0)),
        "total_false_negatives": total_fn,
        "strict_unseen_false_negatives": int(fn_info.get("strict_unseen_false_negatives", 0)),
        "false_negative_taxonomy": taxonomy,
        "near_threshold_band_0_70_to_0_89": {
            "overall_count": near_ov_cnt,
            "overall_pct": round(near_ov_pct, 4),
            "strict_unseen_count": near_un_cnt,
            "strict_unseen_pct": round(near_un_pct, 4),
            "potential_escalated_recall_ceiling_pct": (
                round(((ov_detected + near_ov_cnt) / ov_total) * 100.0, 2) if ov_total > 0 else 0.0
            ),
            "strict_unseen_escalated_recall_ceiling_pct": (
                round(((un_detected + near_un_cnt) / un_total) * 100.0, 2) if un_total > 0 else 0.0
            ),
            "note": (
                "Domain [0.70, 0.89) tidak diblokir otomatis di DNS demi menjaga FPR rendah, "
                "melainkan dieskalasikan ke Radar CertStream + Playwright Sandbox."
            ),
        },
        "institutional_guardrail_separation": {
            "protected_suffixes": prot_suffixes,
            "threshold": float(prot.get("threshold") or prot_thr),
            "total_domains": int(prot.get("total", 0)),
            "dns_blocked_count": int(prot.get("detected_blocked", 0)),
            "missed_allowed": int(prot.get("missed_allowed", 0)),
            "by_suffix": prot.get("by_suffix", {}),
            "recommended_action": "KEEP_DNS_GUARDRAIL_0.97_AND_REMEDIATE_AT_CONTENT_TAKEDOWN_LAYER",
            "rationale": (
                "Domain resmi pemerintah/pendidikan yang disusupi (subpath/defacement) tidak boleh "
                "diturunkan threshold-nya atau masuk dataset latih negatif/positif secara otomatis karena "
                "berisiko memutus layanan publik sah di level DNS."
            ),
            "safe_institutional_examples": inst_examples,
        },
        "safe_fn_examples": non_inst_examples[:10],
    }


def _audit_local_heldout(
    bm_data: dict[str, Any],
    prot_suffixes: list[str],
    prot_thr: float,
    local_scan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    int8_data = bm_data.get("backends", {}).get("openvino_int8", {})
    cal = int8_data.get("metrics_at_calibrated", {})
    lat = int8_data.get("latency_batch1", {})
    pd_err = bm_data.get("pages_dev_error_analysis", {})
    tr_err = bm_data.get("tranco_error_summary", {})
    prot_set = set(prot_suffixes)

    fn_low = pd_err.get("false_negatives_lowest", [])
    pat_counts: Counter[str] = Counter()
    for item in fn_low:
        dom = normalize_domain(str(item.get("domain", "")))
        score = float(item.get("risk_score", 0.0))
        suf = extract_suffix(dom)
        pat = classify_fn_pattern(
            domain=dom,
            risk_score=score,
            threshold=float(bm_data.get("calibrated_threshold", 0.89)),
            suffix=suf,
            is_protected_suffix=suf in prot_set,
            whitelisted=False,
        )
        pat_counts[pat] += 1

    out: dict[str, Any] = {
        "calibrated_threshold": float(bm_data.get("calibrated_threshold", 0.89)),
        "protected_suffix_threshold": float(prot_thr),
        "test_rows": int(bm_data.get("test_rows", 0)),
        "test_pages_dev_rows": int(bm_data.get("test_pages_dev_rows", 0)),
        "latency_mean_ms": float(lat.get("mean_ms", 0.0)),
        "latency_p95_ms": float(lat.get("p95_ms", 0.0)),
        "disk_size_kb": float(int8_data.get("disk_size_kb", 0.0)),
        "overall": cal.get("overall", {}),
        "pages_dev": cal.get("pages_dev", {}),
        "tranco_only": cal.get("tranco_only", {}),
        "pages_dev_fp_count": int(pd_err.get("fp_count", 0)),
        "pages_dev_fn_count": int(pd_err.get("fn_count", 0)),
        "pages_dev_fn_sample_pattern_breakdown": dict(pat_counts.most_common()),
        "tranco_fp_count": int(tr_err.get("fp_count", 0)),
        "tranco_top_10k_fp_count": int(tr_err.get("top_10k_fp_count", 0)),
    }
    if local_scan and local_scan.get("scanned"):
        out["pages_dev_near_threshold_scan"] = local_scan
        out["pages_dev_near_threshold_count"] = int(local_scan.get("near_threshold_0_70_to_0_89", 0))
    else:
        out["pages_dev_near_threshold_count"] = None
    return out


def build_weakness_audit(
    external_eval_json: str | Path = Path("data/processed/dorkly_external_eval.json"),
    benchmark_json: str | Path = Path("data/processed/benchmark_results.json"),
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    test_pages_dev_csv: str | Path | None = Path("data/processed/test_pages_dev.csv"),
    project_root: str | Path | None = None,
    classifier: DomainClassifierClient | None = None,
    scan_local_pages_dev: bool = True,
) -> dict[str, Any]:
    """Assemble structured weakness diagnostic across external and local held-out evaluations."""
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    ext_path = _resolve_under_root(root, external_eval_json)
    bm_path = _resolve_under_root(root, benchmark_json)
    cfg_path = _resolve_under_root(root, config_path)

    cfg = load_settings(cfg_path) if cfg_path.is_file() else {}
    dns_cfg = cfg.get("dns_firewall", {})
    cur_cfg = cfg.get("curated_feedback", {})
    radar_cfg = cfg.get("radar_sandbox", {})

    prot_suffixes = [str(s) for s in dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"])]
    prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))
    normal_thr = float(dns_cfg.get("risk_threshold", 0.89))

    guardrail_policy = {
        "normal_threshold": normal_thr,
        "protected_suffixes": prot_suffixes,
        "protected_suffix_threshold": prot_thr,
        "near_threshold_escalation_min_score": float(
            radar_cfg.get("sandbox_queue_near_threshold_min_score", 0.70)
        ),
        "allow_live_sandbox": bool(radar_cfg.get("allow_live_sandbox", False)),
        "curated_auto_retrain": bool(cur_cfg.get("auto_retrain", False)),
        "institutional_policy": (
            "Domain institusi (.go.id/.ac.id/.mil.id/.sch.id) dijaga oleh threshold >= 0.97; "
            "kompromi subpath/defacement ditangani lewat Takedown Drafts & kurasi subpath, bukan blokir massal."
        ),
    }

    available_sources: list[str] = []
    missing_sources: list[str] = []
    ext_data: dict[str, Any] | None = None
    bm_data: dict[str, Any] | None = None

    if ext_path.is_file():
        try:
            loaded_ext = json.loads(ext_path.read_text(encoding="utf-8"))
            if isinstance(loaded_ext, dict) and loaded_ext.get("status") == "ok":
                ext_data = loaded_ext
                available_sources.append("dorkly_external_eval.json")
            else:
                missing_sources.append(f"{ext_path.name} (status={loaded_ext.get('status')})")
        except Exception as exc:
            missing_sources.append(f"{ext_path.name} (invalid JSON: {type(exc).__name__})")
    else:
        missing_sources.append(ext_path.name)

    if bm_path.is_file():
        try:
            loaded_bm = json.loads(bm_path.read_text(encoding="utf-8"))
            if isinstance(loaded_bm, dict) and "backends" in loaded_bm:
                bm_data = loaded_bm
                available_sources.append("benchmark_results.json")
            else:
                missing_sources.append(f"{bm_path.name} (missing backends)")
        except Exception as exc:
            missing_sources.append(f"{bm_path.name} (invalid JSON: {type(exc).__name__})")
    else:
        missing_sources.append(bm_path.name)

    if not available_sources:
        return {
            "schema_version": 1,
            "status": "empty",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "available_sources": [],
            "missing_sources": missing_sources,
            "guardrail_policy": guardrail_policy,
            "message": (
                "Tidak ada sumber evaluasi yang tersedia ("
                + ", ".join(missing_sources)
                + "). Jalankan eval_external_dorkly.py atau benchmark terlebih dahulu."
            ),
        }

    ext_audit = _audit_external_dorkly(ext_data, prot_suffixes, prot_thr) if ext_data else None

    local_scan: dict[str, Any] | None = None
    if bm_data and scan_local_pages_dev and test_pages_dev_csv is not None:
        pd_csv = _resolve_under_root(root, test_pages_dev_csv)
        if pd_csv.is_file():
            eff_clf = classifier
            if eff_clf is None:
                try:
                    eff_clf = DomainClassifierClient.from_config(
                        config_path=cfg_path,
                        db=None,
                        cache_max_size=1,
                        cache_ttl_sec=0.0,
                    )
                except Exception:
                    eff_clf = None
            if eff_clf is not None:
                local_scan = _scan_local_pages_dev_near_threshold(
                    pd_csv,
                    eff_clf,
                    low_band=float(radar_cfg.get("sandbox_queue_near_threshold_min_score", 0.70)),
                    high_band=normal_thr,
                )

    local_audit = _audit_local_heldout(bm_data, prot_suffixes, prot_thr, local_scan) if bm_data else None

    mitigation_matrix = [
        {
            "weakness": "Stealth Clean/Brand/Hyphenated Domains (tanpa token judol di nama)",
            "observed_external_fn": (ext_audit or {}).get("false_negative_taxonomy", {}).get("clean_brand_or_generic_stealth", {}).get("count", 0)
            + (ext_audit or {}).get("false_negative_taxonomy", {}).get("hyphenated_stealth", {}).get("count", 0),
            "target_layer": "Playwright Sandbox + Visual Embedding OpenVINO FP16 + Chokepoint Mapper",
            "responsible_ai_control": "ALLOW_LIVE_SANDBOX=false default + bukti hash SHA-256 terisolasi",
        },
        {
            "weakness": "Near-Threshold Borderline ([0.70, 0.89))",
            "observed_external_fn": (ext_audit or {}).get("near_threshold_band_0_70_to_0_89", {}).get("overall_count", 0),
            "target_layer": "CertStream near_threshold_escalation -> Sandbox -> Takedown Review",
            "responsible_ai_control": "Threshold blokir DNS 0.89 dipertahankan agar FPR tetap rendah",
        },
        {
            "weakness": "Compromised/Defaced Institutional Subpaths (.go.id/.ac.id/.sch.id/.mil.id)",
            "observed_external_fn": (ext_audit or {}).get("institutional_guardrail_separation", {}).get("total_domains", 0),
            "target_layer": "DNS Guardrail 0.97 + Takedown Drafts (Komdigi/CSIRT)",
            "responsible_ai_control": "Guardrail memblokir pelabelan massal institusi sebagai domain judol penuh",
        },
        {
            "weakness": "Short/Numeric SLD Ambiguous Domains (<= 6 chars / digits)",
            "observed_external_fn": (ext_audit or {}).get("false_negative_taxonomy", {}).get("short_label_sld", {}).get("count", 0)
            + (ext_audit or {}).get("false_negative_taxonomy", {}).get("numeric_only_sld", {}).get("count", 0),
            "target_layer": "Curated Offline HITL Feedback + Takedown Drafts",
            "responsible_ai_control": "Wajib persetujuan reviewer manusia sebelum ekspor kurasi offline",
        },
    ]

    status = "ok" if (ext_audit is not None and local_audit is not None) else "partial"
    return {
        "schema_version": 1,
        "status": status,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "available_sources": available_sources,
        "missing_sources": missing_sources,
        "guardrail_policy": guardrail_policy,
        "external_dorkly_audit": ext_audit,
        "local_heldout_audit": local_audit,
        "recommended_mitigation_matrix": mitigation_matrix,
    }


def run_weakness_audit(
    external_eval_json: str | Path = Path("data/processed/dorkly_external_eval.json"),
    benchmark_json: str | Path = Path("data/processed/benchmark_results.json"),
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    test_pages_dev_csv: str | Path | None = Path("data/processed/test_pages_dev.csv"),
    output_json: str | Path = Path("data/processed/weakness_audit.json"),
    project_root: str | Path | None = None,
    classifier: DomainClassifierClient | None = None,
    scan_local_pages_dev: bool = True,
) -> dict[str, Any]:
    """Run weakness audit and write aggregate diagnostics JSON when sources exist."""
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    report = build_weakness_audit(
        external_eval_json=external_eval_json,
        benchmark_json=benchmark_json,
        config_path=config_path,
        test_pages_dev_csv=test_pages_dev_csv,
        project_root=root,
        classifier=classifier,
        scan_local_pages_dev=scan_local_pages_dev,
    )
    if report["status"] == "empty":
        return report

    out_path = _resolve_under_root(root, output_json)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    report["output_json"] = str(out_path)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return report


def format_audit_summary(report: dict[str, Any]) -> str:
    """Format clean emoji-free terminal diagnostics for `audit_weaknesses.py`."""
    if report.get("status") == "empty":
        return f"[INFO] Audit kelemahan dilewati: {report.get('message', 'Data evaluasi belum tersedia.')}"

    lines: list[str] = [
        "======================================================================",
        "PALANG.IN - Deep Weakness, Near-Threshold & Guardrail Audit",
        "======================================================================",
        f"Status  : {report['status']} | Sumber: {', '.join(report['available_sources'])}",
    ]
    gp = report["guardrail_policy"]
    lines.append(
        f"Policy  : DNS >= {gp['normal_threshold']:.2f} | Protected >= {gp['protected_suffix_threshold']:.2f} "
        f"| Near-Threshold >= {gp['near_threshold_escalation_min_score']:.2f} "
        f"| LiveSandbox={gp['allow_live_sandbox']} | AutoRetrain={gp['curated_auto_retrain']}"
    )

    ext = report.get("external_dorkly_audit")
    if ext:
        near = ext["near_threshold_band_0_70_to_0_89"]
        inst = ext["institutional_guardrail_separation"]
        lines.extend(
            [
                "----------------------------------------------------------------------",
                (
                    f"External Hold-Out (Dorkly): Recall Overall {ext['overall_recall_pct']:.2f}% "
                    f"({ext['overall_detected_blocked']:,}/{ext['overall_total']:,}) | "
                    f"Strict Unseen {ext['strict_unseen_recall_pct']:.2f}% "
                    f"({ext['strict_unseen_detected_blocked']:,}/{ext['strict_unseen_total']:,})"
                ),
                (
                    f"Near-Threshold [0.70, 0.89): {near['overall_count']:,} domain ({near['overall_pct']:.2f}%) | "
                    f"Escalated Ceiling: {near['potential_escalated_recall_ceiling_pct']:.2f}% "
                    f"(Unseen Ceiling: {near['strict_unseen_escalated_recall_ceiling_pct']:.2f}%)"
                ),
                (
                    f"Institutional Guardrail ({inst['threshold']:.2f}): {inst['total_domains']} domain "
                    f"({inst['by_suffix']}) -> DNS Blocked={inst['dns_blocked_count']} "
                    f"[{inst['recommended_action']}]"
                ),
                "Taxonomy False Negative:",
            ]
        )
        for cat, info in ext["false_negative_taxonomy"].items():
            lines.append(
                f"  - {cat:<32} : {info['count']:>6,} ({info['pct_of_fn']:>5.2f}%) -> {info['mitigation_layer']}"
            )

    loc = report.get("local_heldout_audit")
    if loc:
        pd_m = loc.get("pages_dev", {})
        ov_m = loc.get("overall", {})
        lines.extend(
            [
                "----------------------------------------------------------------------",
                (
                    f"Local Held-Out OpenVINO INT8: Overall F1={ov_m.get('f1', 0):.4f} "
                    f"(Acc={ov_m.get('accuracy', 0) * 100:.2f}%, FPR={ov_m.get('fpr', 0) * 100:.2f}%) | "
                    f"pages.dev F1={pd_m.get('f1', 0):.4f} (Recall={pd_m.get('recall', 0) * 100:.2f}%, "
                    f"FP={loc.get('pages_dev_fp_count')}, FN={loc.get('pages_dev_fn_count')}, "
                    f"Near[0.70,0.89)={loc.get('pages_dev_near_threshold_count')})"
                ),
            ]
        )

    if report.get("output_json"):
        lines.append("----------------------------------------------------------------------")
        lines.append(f"Ringkasan audit disimpan ke: {report['output_json']}")
    lines.append("======================================================================")
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="PALANG.IN Weakness & Guardrail Audit")
    parser.add_argument(
        "--external-eval",
        type=Path,
        default=Path("data/processed/dorkly_external_eval.json"),
    )
    parser.add_argument(
        "--benchmark-json",
        type=Path,
        default=Path("data/processed/benchmark_results.json"),
    )
    parser.add_argument(
        "--test-pages-dev",
        type=Path,
        default=Path("data/processed/test_pages_dev.csv"),
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/weakness_audit.json"),
    )
    parser.add_argument(
        "--no-local-scan",
        action="store_true",
        help="Skip scanning local test_pages_dev.csv for [0.70, 0.89) counts.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    report = run_weakness_audit(
        external_eval_json=args.external_eval,
        benchmark_json=args.benchmark_json,
        config_path=args.config,
        test_pages_dev_csv=args.test_pages_dev,
        output_json=args.output,
        scan_local_pages_dev=not args.no_local_scan,
    )
    print(format_audit_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
