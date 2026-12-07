"""PALANG.IN Admin Dashboard — Local AI-DNS Firewall, Whitelist & OpenVINO Benchmark."""

from __future__ import annotations

import html
import json
import os
import socket
import sys
from datetime import timedelta
from pathlib import Path

import networkx as nx
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.ai_models.visual_embedding import analyze_sandbox_reports  # noqa: E402
from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings  # noqa: E402
from src.dns_firewall.classifier_client import DomainClassifierClient  # noqa: E402
from src.dns_firewall.db import FirewallDB  # noqa: E402
from src.radar_sandbox.certstream_listener import run_replay  # noqa: E402
from src.radar_sandbox.playwright_sandbox import generate_mock_sandbox_reports  # noqa: E402
from src.takedown_agent.draft_emailer import (  # noqa: E402
    HumanApprovalRequiredError,
    TakedownDraftAgent,
    render_draft_email,
)
from src.takedown_agent.evidence_builder import EvidenceBuilder  # noqa: E402

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


FASE1_FP_SEEDS: tuple[str, ...] = (
    "jimdofree.com",
    "winamp.com",
    "blogs-cloud-updates-1.greptime-website.pages.dev",
    "kuangzixian.pages.dev",
)

CUSTOM_CSS = """
<style>
    .stApp {
        background-color: #0B1120;
        color: #E2E8F0;
    }
    .palang-header {
        background: linear-gradient(135deg, #0F172A 0%, #1E293B 100%);
        border: 1px solid #334155;
        border-radius: 14px;
        padding: 18px 24px;
        margin-bottom: 16px;
    }
    .palang-wordmark {
        font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif;
        font-size: 2.0rem;
        font-weight: 800;
        letter-spacing: 0.22em;
        color: #F8FAFC;
        line-height: 1.2;
    }
    .palang-accent-a {
        color: #F59E0B;
        text-shadow: 0 0 14px rgba(245, 158, 11, 0.35);
    }
    .palang-accent-i {
        color: #22D3EE;
        text-shadow: 0 0 14px rgba(34, 211, 238, 0.35);
    }
    .palang-tagline {
        margin-top: 6px;
        font-size: 0.95rem;
        color: #94A3B8;
        font-style: italic;
    }
    .palang-status-pill {
        display: inline-block;
        padding: 5px 12px;
        border-radius: 999px;
        font-size: 0.80rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        margin-top: 10px;
    }
    .palang-status-on {
        background-color: rgba(16, 185, 129, 0.16);
        color: #34D399;
        border: 1px solid rgba(52, 211, 153, 0.4);
    }
    .palang-status-off {
        background-color: rgba(245, 158, 11, 0.15);
        color: #FBBF24;
        border: 1px solid rgba(251, 191, 36, 0.4);
    }
    .palang-block-notice {
        background: linear-gradient(135deg, rgba(127, 29, 29, 0.45) 0%, rgba(15, 23, 42, 0.92) 100%);
        border: 1px solid #EF4444;
        border-left: 6px solid #F59E0B;
        border-radius: 12px;
        padding: 16px 20px;
        margin: 12px 0;
    }
    .palang-block-title {
        font-size: 1.15rem;
        font-weight: 800;
        color: #FCA5A5;
        margin-bottom: 4px;
    }
    .palang-block-sub {
        font-size: 0.92rem;
        color: #E2E8F0;
        margin-bottom: 10px;
    }
    .palang-mono-pill {
        display: inline-block;
        font-family: 'JetBrains Mono', 'Cascadia Code', Consolas, monospace;
        font-size: 0.84rem;
        background-color: #0F172A;
        border: 1px solid #475569;
        border-radius: 6px;
        padding: 3px 9px;
        margin-right: 8px;
        color: #F8FAFC;
    }
    .palang-safe-notice {
        background: linear-gradient(135deg, rgba(6, 78, 59, 0.4) 0%, rgba(15, 23, 42, 0.92) 100%);
        border: 1px solid #10B981;
        border-left: 6px solid #22D3EE;
        border-radius: 12px;
        padding: 14px 18px;
        margin: 12px 0;
    }
    .mono-domain {
        font-family: 'JetBrains Mono', 'Cascadia Code', Consolas, monospace;
        color: #E2E8F0;
        font-size: 0.88rem;
    }
</style>
"""


def render_wordmark_html(
    tagline: str = "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar.",
    is_alive: bool | None = None,
) -> str:
    """Render PALANG.IN wordmark HTML highlighting the second `A` and `.I` in `.IN`."""
    safe_tagline = html.escape(tagline)
    status_html = ""
    if is_alive is True:
        status_html = (
            '<div class="palang-status-pill palang-status-on">'
            "● Palang Aktif — Inferensi OpenVINO Lokal</div>"
        )
    elif is_alive is False:
        status_html = (
            '<div class="palang-status-pill palang-status-off">'
            "○ Mode Standby — DNS Server Belum Berjalan (Pratinjau & Uji Lokal Aktif)</div>"
        )

    wordmark = (
        'P A L [<span class="palang-accent-a" data-accent="second-A">A</span>] N G '
        '. [<span class="palang-accent-i" data-accent="dot-I">I</span>] N'
    )
    return (
        '<div class="palang-header">'
        f'<div class="palang-wordmark">{wordmark}</div>'
        f'<div class="palang-tagline">{safe_tagline}</div>'
        f"{status_html}"
        "</div>"
    )


def render_block_notice_html(
    domain: str,
    risk_score: float,
    threshold: float,
    subtitle: str = (
        "Permintaan ke domain berisiko tinggi telah dihentikan di ujung jaringan lokal "
        "sebelum halaman dimuat."
    ),
) -> str:
    """Render block notice card with exact PALANG.IN branding microcopy."""
    safe_dom = html.escape(str(domain))
    safe_sub = html.escape(subtitle)
    return (
        '<div class="palang-block-notice">'
        '<div class="palang-block-title">🛑 Akses Dipalang oleh PALANG.IN</div>'
        f'<div class="palang-block-sub">{safe_sub}</div>'
        f'<span class="palang-mono-pill">domain: {safe_dom}</span>'
        f'<span class="palang-mono-pill">risk_score: {risk_score:.4f}</span>'
        f'<span class="palang-mono-pill">threshold: {threshold:.2f}</span>'
        '<span class="palang-mono-pill">dns_reply: 0.0.0.0</span>'
        "</div>"
    )


def detect_local_ip() -> str:
    """Detect local LAN IPv4 address for router Primary DNS guidance."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(0.5)
            sock.connect(("1.1.1.1", 80))
            ip = sock.getsockname()[0]
            if ip and not ip.startswith("127."):
                return str(ip)
    except OSError:
        pass
    try:
        host_ip = socket.gethostbyname(socket.gethostname())
        if host_ip and not host_ip.startswith("127."):
            return str(host_ip)
    except OSError:
        pass
    return "192.168.1.x"


def load_benchmark_bundle(
    json_path: str | Path,
    csv_path: str | Path,
) -> tuple[dict | None, pd.DataFrame | None]:
    """Load Fase 1 benchmark JSON and CSV safely if available."""
    jp = Path(json_path)
    cp = Path(csv_path)
    bm_json = json.loads(jp.read_text(encoding="utf-8")) if jp.exists() else None
    bm_csv = pd.read_csv(cp) if cp.exists() else None
    return bm_json, bm_csv


def compute_int8_highlights(bm_json: dict) -> dict:
    """Compute exact INT8 vs PyTorch CPU comparison metrics from benchmark JSON."""
    backends = bm_json.get("backends", {})
    pt = backends.get("pytorch_cpu", {})
    int8 = backends.get("openvino_int8", {})

    pt_lat = float(pt.get("latency_batch1", {}).get("mean_ms", 0.0))
    int8_lat = float(int8.get("latency_batch1", {}).get("mean_ms", 0.0))
    lat_speedup = float(
        int8.get("latency_batch1", {}).get("speedup_vs_pytorch")
        or (pt_lat / int8_lat if int8_lat > 0 else 1.0)
    )

    pt_sync_tp = float(pt.get("throughput", {}).get("domains_per_sec", 0.0))
    int8_sync_tp = float(int8.get("throughput", {}).get("domains_per_sec", 0.0))
    tp_speedup = float(
        int8.get("throughput", {}).get("speedup_vs_pytorch")
        or (int8_sync_tp / pt_sync_tp if pt_sync_tp > 0 else 1.0)
    )
    int8_async_tp = float(int8.get("throughput", {}).get("async_domains_per_sec") or 0.0)

    pt_disk = float(pt.get("disk_size_kb", 0.0))
    int8_disk = float(int8.get("disk_size_kb", 0.0))
    disk_savings_pct = ((1.0 - (int8_disk / pt_disk)) * 100.0) if pt_disk > 0 else 0.0

    cal_metrics = int8.get("metrics_at_calibrated", {})
    overall = cal_metrics.get("overall", {})
    pages_dev = cal_metrics.get("pages_dev", {})
    tranco = cal_metrics.get("tranco_only", {})

    return {
        "calibrated_threshold": float(bm_json.get("calibrated_threshold", 0.89)),
        "test_rows": int(bm_json.get("test_rows", 0)),
        "test_pages_dev_rows": int(bm_json.get("test_pages_dev_rows", 0)),
        "latency_mean_ms": round(int8_lat, 4),
        "pytorch_latency_ms": round(pt_lat, 4),
        "latency_speedup": round(lat_speedup, 2),
        "qps": round(float(int8.get("latency_batch1", {}).get("qps", 0.0)), 1),
        "sync_throughput_dom_s": round(int8_sync_tp, 1),
        "pytorch_sync_throughput_dom_s": round(pt_sync_tp, 1),
        "sync_throughput_speedup": round(tp_speedup, 2),
        "async_throughput_dom_s": round(int8_async_tp, 1),
        "int8_disk_kb": round(int8_disk, 2),
        "pytorch_disk_kb": round(pt_disk, 2),
        "disk_savings_pct": round(disk_savings_pct, 1),
        "overall_accuracy": float(overall.get("accuracy", 0.0)),
        "overall_f1": float(overall.get("f1", 0.0)),
        "overall_fpr": float(overall.get("fpr", 0.0)),
        "pages_dev_f1": float(pages_dev.get("f1", 0.0)),
        "pages_dev_fpr": float(pages_dev.get("fpr", 0.0)),
        "pages_dev_recall": float(pages_dev.get("recall", 0.0)),
        "tranco_fpr": float(tranco.get("fpr", 0.0)),
    }


def load_graph_intel_bundle(
    denoising_json: str | Path,
    chokepoints_json: str | Path,
    chokepoints_csv: str | Path,
) -> tuple[dict | None, dict | None, pd.DataFrame | None]:
    """Load Fase 3 Graph-Denoising and Top-100 Chokepoints outputs safely."""
    dj = Path(denoising_json)
    cj = Path(chokepoints_json)
    cc = Path(chokepoints_csv)
    gd_data = json.loads(dj.read_text(encoding="utf-8")) if dj.exists() else None
    cp_data = json.loads(cj.read_text(encoding="utf-8")) if cj.exists() else None
    cp_df = pd.read_csv(cc) if cc.exists() else None
    return gd_data, cp_data, cp_df


def compute_denoising_highlights(
    denoising_json: dict,
    chokepoints_json: dict | None = None,
) -> dict:
    """Summarize before-vs-after denoising deltas and Top-K tracker coverage."""
    stages = denoising_json.get("stages", {})
    raw_strong = stages.get("raw_strong_pivots", {})
    explicit4 = stages.get("denoised_explicit_4", {})
    extended = stages.get("denoised_extended", {})
    core = stages.get("high_precision_core", {})
    deltas = denoising_json.get("deltas", {})
    cp_kpis = (chokepoints_json or {}).get("kpis", {})

    return {
        "raw_strong_lcc": int(raw_strong.get("largest_cluster_size", 0)),
        "explicit4_lcc": int(explicit4.get("largest_cluster_size", 0)),
        "extended_lcc": int(extended.get("largest_cluster_size", 0)),
        "core_lcc": int(core.get("largest_cluster_size", 0)),
        "lcc_reduction_explicit_4": int(deltas.get("lcc_reduction_explicit_4", 0)),
        "lcc_reduction_extended": int(deltas.get("lcc_reduction_extended", 0)),
        "lcc_reduction_core": int(deltas.get("lcc_reduction_core", 0)),
        "lcc_reduction_core_pct": float(deltas.get("lcc_reduction_core_pct", 0.0)),
        "raw_strong_clusters": int(raw_strong.get("cluster_count", 0)),
        "core_clusters": int(core.get("cluster_count", 0)),
        "clusters_gained_core": int(deltas.get("clusters_gained_core", 0)),
        "removed_extended_all_edges": int(deltas.get("removed_extended_all_edges", 0)),
        "top_k_tracker_coverage_pct": float(cp_kpis.get("top_k_tracker_coverage_pct", 0.0)),
        "top_k_tracker_coverage_domains": int(
            cp_kpis.get("top_k_tracker_coverage_domains", 0)
        ),
        "unique_non_cf_ips": int(cp_kpis.get("unique_non_cf_ips", 0)),
        "pages_dev_multi_domain_clusters": int(
            cp_kpis.get("pages_dev_multi_domain_clusters", 0)
        ),
    }


def _resolve_project_file(path_value: str | Path) -> Path:
    p = Path(path_value)
    return p if p.is_absolute() else (PROJECT_ROOT / p)


def load_radar_visual_bundle(cfg: dict) -> dict:
    """Load Fase 4 CertStream, Playwright Sandbox, and OpenVINO Visual JSON artifacts safely."""
    paths = cfg.get("paths", {})
    files = {
        "certstream": paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json"),
        "sandbox": paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json"),
        "visual": paths.get("visual_similarity_json", "data/processed/radar_sandbox/visual_similarity_summary.json"),
    }
    bundle: dict = {}
    for key, rel_p in files.items():
        fp = _resolve_project_file(rel_p)
        bundle[key] = json.loads(fp.read_text(encoding="utf-8")) if fp.exists() else None
    return bundle


def compute_radar_visual_highlights(bundle: dict) -> dict:
    """Compute summary metrics across CertStream, Sandbox, and Visual Embedding outputs."""
    cs = bundle.get("certstream") or {}
    sb = bundle.get("sandbox") or {}
    vis = bundle.get("visual") or {}
    cs_st = cs.get("stats", {})
    sb_st = sb.get("stats", {})
    vis_st = vis.get("stats", {})
    return {
        "cs_mode": cs.get("mode", "offline"),
        "cs_scored": int(cs_st.get("domains_unique_scored", 0)),
        "cs_blocked": int(cs_st.get("blocked_count", 0)),
        "cs_pages_dev_total": int(cs_st.get("pages_dev_total", 0)),
        "cs_pages_dev_blocked": int(cs_st.get("pages_dev_blocked", 0)),
        "cs_sandbox_queue": int(cs_st.get("queued_for_sandbox_count", 0)),
        "cs_mean_ms": float(cs_st.get("mean_inference_ms", 0.0)),
        "sb_analyzed": int(sb_st.get("total_analyzed", 0)),
        "sb_unique_sha": int(sb_st.get("unique_html_sha256", 0)),
        "sb_stealth": int(sb_st.get("stealth_detected", 0)),
        "sb_suspicious": int(sb_st.get("suspicious_count", 0)),
        "vis_backend": str(vis.get("backend", "openvino_visual_fp16")),
        "vis_embedded": int(vis_st.get("screenshots_embedded", 0)),
        "vis_mean_ms": float(vis_st.get("mean_inference_ms", 0.0)),
        "vis_poly_pairs": int(vis_st.get("polymorphic_pairs_detected", 0)),
        "vis_clusters": int(vis_st.get("visual_clusters_detected", 0)),
        "vis_same_min": vis_st.get("min_same_template_cosine"),
        "vis_benign_max": vis_st.get("max_judol_vs_benign_cosine"),
    }


def filter_unwhitelisted_blocked(
    blocked_logs: list[dict],
    db: FirewallDB,
    limit: int = 6,
) -> list[dict]:
    """Return unique blocked domain entries excluding any domain already whitelisted."""
    unique_blocked: list[dict] = []
    seen_blocked: set[str] = set()
    for row in blocked_logs:
        dom = str(row.get("normalized_domain") or "").strip()
        if not dom or dom in seen_blocked:
            continue
        seen_blocked.add(dom)
        is_wl, _ = db.is_whitelisted(dom)
        if is_wl:
            continue
        unique_blocked.append(row)
        if len(unique_blocked) >= max(1, int(limit)):
            break
    return unique_blocked


def _init_runtime_resources() -> tuple[dict, FirewallDB, DomainClassifierClient]:
    if load_dotenv is not None:
        load_dotenv()

    config_path = PROJECT_ROOT / DEFAULT_CONFIG_PATH
    cfg = load_settings(config_path)
    paths = cfg.get("paths", {})
    dns_cfg = cfg.get("dns_firewall", {})

    db_rel = os.environ.get("SQLITE_DB_PATH") or paths.get("db_path", "data/db/palang_in.db")
    db_path = Path(db_rel)
    if not db_path.is_absolute():
        db_path = PROJECT_ROOT / db_path

    db = FirewallDB(db_path)
    db.seed_whitelist(
        dns_cfg.get("default_whitelist", []),
        source="seed",
        note="Seed whitelist Fase 1/2",
    )

    bm_json_rel = paths.get("benchmark_json", "data/processed/benchmark_results.json")
    bm_json_path = Path(bm_json_rel)
    if not bm_json_path.is_absolute():
        bm_json_path = PROJECT_ROOT / bm_json_path
    if bm_json_path.exists():
        db.import_benchmark_json(bm_json_path)

    classifier = _get_cached_classifier(
        str(config_path),
        str(db_path),
        str(os.environ.get("OPENVINO_BACKEND") or dns_cfg.get("backend", "openvino_int8")),
        float(os.environ.get("RISK_THRESHOLD") or dns_cfg.get("risk_threshold", 0.89)),
    )
    return cfg, db, classifier


@st.cache_resource(show_spinner="Memuat model Intel OpenVINO INT8...")
def _get_cached_classifier(
    config_path_str: str,
    db_path_str: str,
    backend: str,
    threshold: float,
) -> DomainClassifierClient:
    db = FirewallDB(db_path_str)
    return DomainClassifierClient.from_config(
        config_path=Path(config_path_str),
        db=db,
        backend=backend,
        threshold=threshold,
    )


def _whitelist_domain_action(
    db: FirewallDB,
    classifier: DomainClassifierClient,
    domain: str,
    note: str = "Whitelist 1-klik dari Dashboard Admin",
) -> str:
    norm = db.add_whitelist(
        domain=domain,
        match_subdomains=True,
        source="dashboard_1click",
        note=note,
    )
    classifier.invalidate_cache(norm)
    classifier.refresh_whitelist()
    return norm


def _render_live_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    stats: dict,
) -> None:
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total DNS Query", f"{stats['total_queries']:,}")
    c2.metric(
        "Domain Dipalang",
        f"{stats['blocked_count']:,}",
        delta=f"{stats['block_rate'] * 100:.1f}% block rate",
        delta_color="off",
    )
    c3.metric(
        "Cache Hit Rate",
        f"{stats['cache_hit_rate'] * 100:.1f}%",
        delta=f"Avg AI {stats['avg_inference_ms']:.2f} ms",
        delta_color="off",
    )
    c4.metric(
        "Query *.pages.dev",
        f"{stats['pages_dev_total']:,}",
        delta=f"{stats['pages_dev_blocked']:,} diblokir ({stats['pages_dev_ratio'] * 100:.1f}%)",
        delta_color="off",
    )
    c5.metric("Whitelist Aktif", f"{stats['whitelist_count']:,}")

    # Charts Row
    col_left, col_right = st.columns(2)
    with col_left:
        action_df = pd.DataFrame(
            [
                {"Aksi": "BLOCKED", "Jumlah": stats["blocked_count"]},
                {"Aksi": "ALLOWED", "Jumlah": stats["allowed_count"]},
                {"Aksi": "WHITELISTED", "Jumlah": stats["whitelisted_count"]},
                {"Aksi": "ERROR", "Jumlah": stats["error_count"]},
            ]
        )
        fig_act = px.bar(
            action_df,
            x="Aksi",
            y="Jumlah",
            color="Aksi",
            color_discrete_map={
                "BLOCKED": "#EF4444",
                "ALLOWED": "#10B981",
                "WHITELISTED": "#22D3EE",
                "ERROR": "#F59E0B",
            },
            title="Distribusi Keputusan DNS Firewall",
            template="plotly_dark",
        )
        fig_act.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            showlegend=False,
            height=300,
            margin=dict(l=16, r=16, t=42, b=16),
        )
        st.plotly_chart(fig_act, width="stretch")

    with col_right:
        ts_rows = db.get_timeseries_stats(limit=40)
        if ts_rows:
            ts_df = pd.DataFrame(ts_rows)
            fig_ts = px.bar(
                ts_df,
                x="minute_bucket",
                y=["blocked", "allowed", "whitelisted"],
                title="Aktivitas Query per Menit (UTC)",
                template="plotly_dark",
                color_discrete_map={
                    "blocked": "#EF4444",
                    "allowed": "#10B981",
                    "whitelisted": "#22D3EE",
                },
            )
            fig_ts.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.65)",
                barmode="stack",
                height=300,
                xaxis_title="Waktu (Menit)",
                yaxis_title="Query",
                margin=dict(l=16, r=16, t=42, b=16),
            )
            st.plotly_chart(fig_ts, width="stretch")
        else:
            pd_df = pd.DataFrame(
                [
                    {"Status": "pages.dev Diblokir", "Jumlah": stats["pages_dev_blocked"]},
                    {"Status": "pages.dev Aman", "Jumlah": stats["pages_dev_allowed"]},
                    {"Status": "pages.dev Whitelist", "Jumlah": stats["pages_dev_whitelisted"]},
                ]
            )
            fig_pd = px.bar(
                pd_df,
                x="Status",
                y="Jumlah",
                color="Status",
                color_discrete_sequence=["#EF4444", "#10B981", "#22D3EE"],
                title="Statistik Lalu-Lintas *.pages.dev",
                template="plotly_dark",
            )
            fig_pd.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.65)",
                showlegend=False,
                height=300,
                margin=dict(l=16, r=16, t=42, b=16),
            )
            st.plotly_chart(fig_pd, width="stretch")

    top_blocked = db.get_top_blocked_domains(limit=10)
    if top_blocked:
        top_df = pd.DataFrame(top_blocked).sort_values("hit_count", ascending=True)
        fig_top = px.bar(
            top_df,
            x="hit_count",
            y="normalized_domain",
            orientation="h",
            color="max_risk_score",
            color_continuous_scale=["#F59E0B", "#EF4444"],
            title="Top 10 Domain Judol Terblokir",
            template="plotly_dark",
        )
        fig_top.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            xaxis_title="Jumlah Blokir",
            yaxis_title="",
            height=max(240, 32 * len(top_df) + 70),
            margin=dict(l=16, r=16, t=42, b=16),
        )
        st.plotly_chart(fig_top, width="stretch")

    # Manual Domain Prediction Probe
    st.subheader("Uji Prediksi Domain Manual (Inferensi OpenVINO INT8 Lokal)")
    presets = [
        ("wtobet99.fun", "Judol"),
        ("maya-brn303.pages.dev", "Judol pages.dev"),
        ("cryptaa.pages.dev", "Sah pages.dev"),
        ("jimdofree.com", "Seed FP"),
        ("winamp.com", "Seed FP"),
    ]
    preset_cols = st.columns(len(presets))
    for idx, (p_dom, p_tag) in enumerate(presets):
        if preset_cols[idx].button(f"{p_dom} ({p_tag})", key=f"preset_{idx}", width="stretch"):
            st.session_state["probe_domain_input"] = p_dom

    with st.form("manual_probe_form", clear_on_submit=False):
        f1, f2, f3 = st.columns([3, 1.3, 1])
        probe_domain = f1.text_input(
            "Masukkan nama domain atau URL",
            key="probe_domain_input",
            placeholder="contoh: slotgacor88.pages.dev atau docs.astro.build",
        )
        log_probe = f2.checkbox("Catat ke dns_logs", value=True)
        submitted = f3.form_submit_button("Periksa Domain", type="primary", width="stretch")

    if submitted and probe_domain.strip():
        res = classifier.classify(probe_domain.strip())
        st.session_state["last_probe_result"] = res
        if log_probe:
            resp_ip = "0.0.0.0" if res.blocked else "127.0.0.1 (probe)"
            db.log_dns_query(
                client_ip="dashboard-probe",
                query_domain=probe_domain.strip(),
                normalized_domain=res.normalized_domain or probe_domain.strip().lower(),
                qtype="A",
                action=res.action,
                reason=res.reason,
                risk_score=res.risk_score,
                threshold=res.threshold,
                is_pages_dev=res.is_pages_dev,
                cache_hit=res.cache_hit,
                inference_ms=res.inference_ms,
                total_ms=res.inference_ms,
                response_ip=resp_ip,
                upstream_server="local-probe",
                backend=res.backend,
            )

    last_res = st.session_state.get("last_probe_result")
    if last_res is not None:
        brand_cfg = cfg.get("brand", {})
        if last_res.blocked:
            st.markdown(
                render_block_notice_html(
                    domain=last_res.normalized_domain,
                    risk_score=last_res.risk_score,
                    threshold=last_res.threshold,
                    subtitle=brand_cfg.get(
                        "block_subtitle",
                        "Permintaan ke domain berisiko tinggi telah dihentikan di ujung jaringan lokal sebelum halaman dimuat.",
                    ),
                ),
                unsafe_allow_html=True,
            )
            if st.button(
                f"✅ Whitelist 1-klik `{last_res.normalized_domain}` (Pulihkan False Positive)",
                key="probe_wl_btn",
                type="primary",
            ):
                _whitelist_domain_action(
                    db,
                    classifier,
                    last_res.normalized_domain,
                    note="Pemulihan false positive dari uji prediksi manual",
                )
                st.session_state["last_probe_result"] = classifier.classify(
                    last_res.normalized_domain
                )
                st.success(f"Domain `{last_res.normalized_domain}` ditambahkan ke whitelist.")
                st.rerun()
        else:
            st.markdown(
                '<div class="palang-safe-notice">'
                f'<strong>✅ Diizinkan ({html.escape(last_res.action)})</strong> — '
                f'<span class="mono-domain">{html.escape(last_res.normalized_domain)}</span> '
                f'• skor risiko <code>{last_res.risk_score:.4f}</code> '
                f'(threshold <code>{last_res.threshold:.2f}</code>) • alasan <code>{html.escape(last_res.reason)}</code> '
                f'• latensi <code>{last_res.inference_ms:.3f} ms</code>'
                "</div>",
                unsafe_allow_html=True,
            )

    st.divider()

    # Human-in-the-Loop 1-Click Whitelist from Recent Blocked Domains + Full Log
    st.subheader("Log Query DNS Real-Time & Whitelist 1-Klik (Human-in-the-Loop)")
    fc1, fc2, fc3, fc4 = st.columns([1.2, 1.8, 1.1, 1.0])
    action_filter = fc1.selectbox("Filter Aksi", ["ALL", "BLOCKED", "ALLOWED", "WHITELISTED", "ERROR"])
    search_filter = fc2.text_input("Cari Domain", placeholder="contoh: pages.dev, slot, togel")
    pages_only = fc3.checkbox("Hanya *.pages.dev", value=False)
    row_limit = fc4.selectbox("Jumlah Baris", [50, 100, 200, 500], index=1)

    logs = db.get_recent_logs(
        limit=int(row_limit),
        action=action_filter,
        pages_dev_only=pages_only,
        search=search_filter,
    )

    blocked_logs = db.get_recent_logs(limit=60, action="BLOCKED", pages_dev_only=pages_only)
    unique_blocked = filter_unwhitelisted_blocked(blocked_logs, db, limit=6)

    if unique_blocked:
        st.caption("Pemulihan cepat domain terblokir terbaru (1-klik langsung aktif di DNS Server):")
        for idx, b_row in enumerate(unique_blocked):
            b_dom = b_row["normalized_domain"]
            col_d, col_s, col_b = st.columns([3.5, 2.0, 1.8])
            pd_badge = " `[pages.dev]`" if b_row["is_pages_dev"] else ""
            col_d.markdown(f"<span class='mono-domain'>{html.escape(b_dom)}</span>{pd_badge}", unsafe_allow_html=True)
            col_s.caption(
                f"Skor: `{b_row['risk_score']:.4f}` • {b_row['qtype']} • {b_row['timestamp'][11:19]} UTC"
            )
            if col_b.button("✅ Whitelist 1-klik", key=f"quick_wl_{idx}_{b_dom}", width="stretch"):
                _whitelist_domain_action(
                    db,
                    classifier,
                    b_dom,
                    note="Pemulihan false positive 1-klik dari Live Log",
                )
                st.toast(f"{b_dom} masuk whitelist & cache dibersihkan.")
                st.rerun()

    if logs:
        logs_df = pd.DataFrame(logs)
        display_cols = [
            "timestamp",
            "client_ip",
            "normalized_domain",
            "qtype",
            "action",
            "risk_score",
            "is_pages_dev",
            "cache_hit",
            "inference_ms",
            "total_ms",
            "response_ip",
            "upstream_server",
            "reason",
        ]
        logs_df = logs_df[[c for c in display_cols if c in logs_df.columns]]
        st.dataframe(logs_df, width="stretch", hide_index=True)
    else:
        st.info(
            "Belum ada query DNS tercatat. Jalankan DNS server atau gunakan form 'Uji Prediksi Domain Manual' di atas."
        )


def _render_whitelist_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
) -> None:
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"])
    prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))

    st.subheader("Manajemen Whitelist (Human-in-the-Loop)")
    st.info(
        "Seed pemulihan *false positive* Fase 1 aktif secara bawaan: "
        + ", ".join(f"`{d}`" for d in FASE1_FP_SEEDS)
        + ". Platform *shared hosting/builder* (`jimdofree.com`, `pages.dev`, `workers.dev`, `wordpress.com`, `wixsite.com`, dll.) "
        "otomatis dikunci ke **`exact only`** agar subdomain judol tidak ikut lolos.\n\n"
        f"**Perlindungan Subdomain Instansi/Kampus:** Suffix {', '.join(f'`*.{s}`' for s in prot_sufs)} "
        f"memakai ambang batas lebih ketat **`>= {prot_thr:.2f}`** sehingga situs sah tetap aman sementara subdomain yang disusupi tetap terblokir."
    )

    with st.form("add_whitelist_form", clear_on_submit=True):
        c1, c2, c3 = st.columns([2.4, 2.2, 1.2])
        new_dom = c1.text_input("Domain untuk di-whitelist", placeholder="contoh: example.pages.dev")
        note = c2.text_input("Catatan (opsional)", placeholder="Alasan pemulihan / situs sah")
        match_sub = c3.checkbox("Cocokkan *.subdomain", value=True)
        add_btn = st.form_submit_button("Tambah ke Whitelist", type="primary")

    if add_btn and new_dom.strip():
        try:
            saved = db.add_whitelist(
                new_dom.strip(),
                match_subdomains=match_sub,
                source="dashboard_manual",
                note=note.strip(),
            )
            classifier.invalidate_cache(saved)
            classifier.refresh_whitelist()
            st.success(f"Domain `{saved}` berhasil ditambahkan ke whitelist.")
            st.rerun()
        except ValueError as exc:
            st.error(str(exc))

    entries = db.get_whitelist_entries()
    wl_search = st.text_input("Filter daftar whitelist", placeholder="Cari domain whitelist...")
    if wl_search.strip():
        q = wl_search.strip().lower()
        entries = [e for e in entries if q in e["domain"].lower() or q in e["note"].lower()]

    st.caption(f"Menampilkan {len(entries)} entri whitelist.")
    for entry in entries:
        c_dom, c_meta, c_del = st.columns([2.6, 3.2, 1.0])
        scope_lbl = "*.subdomain" if entry["match_subdomains"] else "exact only"
        c_dom.markdown(
            f"<span class='mono-domain'>{html.escape(entry['domain'])}</span>",
            unsafe_allow_html=True,
        )
        c_meta.caption(f"{scope_lbl} • source: `{entry['source']}` • {entry['note']}")
        if c_del.button("Hapus", key=f"del_wl_{entry['id']}", width="stretch"):
            db.remove_whitelist(entry["domain"])
            classifier.refresh_whitelist()
            st.rerun()


def _render_benchmark_tab(cfg: dict, db: FirewallDB) -> None:
    st.subheader("Benchmark Intel OpenVINO IR vs PyTorch CPU (Fase 1)")
    paths = cfg.get("paths", {})
    bm_json_path = PROJECT_ROOT / paths.get("benchmark_json", "data/processed/benchmark_results.json")
    bm_csv_path = PROJECT_ROOT / paths.get("benchmark_csv", "data/processed/benchmark_results.csv")

    bm_json, bm_csv = load_benchmark_bundle(bm_json_path, bm_csv_path)
    if bm_json is None:
        st.warning(f"File benchmark belum ditemukan di `{bm_json_path}`.")
        return

    db.import_benchmark_json(bm_json_path)
    hl = compute_int8_highlights(bm_json)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric(
        "Latensi CPU openvino_int8 (b=1)",
        f"{hl['latency_mean_ms']:.4f} ms",
        delta=f"{hl['latency_speedup']:.2f}x lebih cepat vs PyTorch ({hl['pytorch_latency_ms']:.4f} ms)",
    )
    k2.metric(
        "Sync Throughput openvino_int8",
        f"{hl['sync_throughput_dom_s']:,.1f} dom/s",
        delta=f"{hl['sync_throughput_speedup']:.2f}x vs PyTorch • Async {hl['async_throughput_dom_s']:,.1f} dom/s",
    )
    k3.metric(
        "Ukuran Model Disk (INT8)",
        f"{hl['int8_disk_kb']:.1f} KB",
        delta=f"Hemat {hl['disk_savings_pct']:.1f}% vs PyTorch ({hl['pytorch_disk_kb']:.1f} KB)",
    )
    k4.metric(
        f"F1 Subset pages.dev (@ {hl['calibrated_threshold']:.2f})",
        f"{hl['pages_dev_f1']:.4f}",
        delta=f"FPR pages.dev {hl['pages_dev_fpr'] * 100:.2f}% • Tranco FPR {hl['tranco_fpr'] * 100:.2f}%",
        delta_color="off",
    )

    backends = bm_json.get("backends", {})
    perf_rows = []
    for b_name, b_data in backends.items():
        lat = b_data.get("latency_batch1", {})
        tp = b_data.get("throughput", {})
        ov_cal = b_data.get("metrics_at_calibrated", {}).get("overall", {})
        pd_cal = b_data.get("metrics_at_calibrated", {}).get("pages_dev", {})
        perf_rows.append(
            {
                "Backend": b_name,
                "Mean Latency (ms)": float(lat.get("mean_ms", 0.0)),
                "P95 Latency (ms)": float(lat.get("p95_ms", 0.0)),
                "QPS (b=1)": float(lat.get("qps", 0.0)),
                "Sync Throughput (dom/s)": float(tp.get("domains_per_sec", 0.0)),
                "Async Throughput (dom/s)": float(tp.get("async_domains_per_sec") or 0.0),
                "Disk Size (KB)": float(b_data.get("disk_size_kb", 0.0)),
                "Overall F1": float(ov_cal.get("f1", 0.0)),
                "pages.dev F1": float(pd_cal.get("f1", 0.0)),
                "pages.dev FPR": float(pd_cal.get("fpr", 0.0)),
            }
        )
    perf_df = pd.DataFrame(perf_rows)

    g1, g2 = st.columns(2)
    with g1:
        fig_lat = go.Figure()
        fig_lat.add_bar(
            name="Mean Latency (ms)",
            x=perf_df["Backend"],
            y=perf_df["Mean Latency (ms)"],
            marker_color="#22D3EE",
        )
        fig_lat.add_bar(
            name="P95 Latency (ms)",
            x=perf_df["Backend"],
            y=perf_df["P95 Latency (ms)"],
            marker_color="#F59E0B",
        )
        fig_lat.update_layout(
            barmode="group",
            title="Perbandingan Latensi Single-Query CPU (b=1, lebih rendah lebih baik)",
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            yaxis_title="Milidetik (ms)",
            height=340,
        )
        st.plotly_chart(fig_lat, width="stretch")

    with g2:
        fig_tp = go.Figure()
        fig_tp.add_bar(
            name="Sync Throughput (dom/s)",
            x=perf_df["Backend"],
            y=perf_df["Sync Throughput (dom/s)"],
            marker_color="#10B981",
        )
        fig_tp.add_bar(
            name="Async Throughput (dom/s)",
            x=perf_df["Backend"],
            y=perf_df["Async Throughput (dom/s)"],
            marker_color="#6366F1",
        )
        fig_tp.update_layout(
            barmode="group",
            title="Throughput Batch CPU (b=256, lebih tinggi lebih baik)",
            template="plotly_dark",
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            yaxis_title="Domain / detik",
            height=340,
        )
        st.plotly_chart(fig_tp, width="stretch")

    fig_disk = px.bar(
        perf_df,
        x="Backend",
        y="Disk Size (KB)",
        color="Backend",
        text="Disk Size (KB)",
        title="Ukuran Artefak Model pada Disk (KB)",
        template="plotly_dark",
        color_discrete_sequence=["#64748B", "#38BDF8", "#F59E0B", "#10B981"],
    )
    fig_disk.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,23,42,0.65)",
        showlegend=False,
        height=300,
    )
    st.plotly_chart(fig_disk, width="stretch")

    if bm_csv is not None and not bm_csv.empty:
        st.markdown("#### Tabel Metrik Evaluasi Lengkap (`benchmark_results.csv`)")
        f1_col, f2_col = st.columns(2)
        thr_modes = sorted(bm_csv["threshold_mode"].unique().tolist())
        sel_thr = f1_col.selectbox("Mode Threshold", thr_modes, index=0)
        subsets = ["ALL"] + sorted(bm_csv["subset"].unique().tolist())
        sel_sub = f2_col.selectbox("Subset Evaluasi", subsets, index=0)

        filtered = bm_csv[bm_csv["threshold_mode"] == sel_thr]
        if sel_sub != "ALL":
            filtered = filtered[filtered["subset"] == sel_sub]
        st.dataframe(filtered, width="stretch", hide_index=True)

    with st.expander("Held-Out Sanity Probe & Error Analysis pages.dev / Tranco"):
        probe_items = bm_json.get("sanity_probe", {}).get("items", [])
        if probe_items:
            st.markdown("**Held-Out Test Split Sanity Probe (`openvino_int8`)**")
            st.dataframe(pd.DataFrame(probe_items), width="stretch", hide_index=True)
        pd_err = bm_json.get("pages_dev_error_analysis", {})
        if pd_err:
            st.markdown(
                f"**Error Analysis `pages.dev`** — FP: `{pd_err.get('fp_count')}/{pd_err.get('total_neg')}`, "
                f"FN: `{pd_err.get('fn_count')}/{pd_err.get('total_pos')}`"
            )
            if pd_err.get("false_positives"):
                st.dataframe(
                    pd.DataFrame(pd_err["false_positives"]),
                    width="stretch",
                    hide_index=True,
                )
        tr_err = bm_json.get("tranco_error_summary", {})
        if tr_err:
            st.markdown(
                f"**Error Analysis Tranco** — Total FP: `{tr_err.get('fp_count')}/{tr_err.get('total_tranco_test')}`, "
                f"Top 10k FP: `{tr_err.get('top_10k_fp_count')}` "
                "(catatan: `jimdofree.com` & `winamp.com` sudah masuk *seed whitelist* `exact only`)"
            )
            if tr_err.get("top_10k_fps"):
                st.markdown("*Top 10k False Positives*")
                st.dataframe(
                    pd.DataFrame(tr_err["top_10k_fps"]),
                    width="stretch",
                    hide_index=True,
                )
            if tr_err.get("lowest_rank_fps"):
                st.markdown("*Sampel FP Rank Terendah di Tranco*")
                st.dataframe(
                    pd.DataFrame(tr_err["lowest_rank_fps"]),
                    width="stretch",
                    hide_index=True,
                )


def _build_bridge_graph_fig(bridge_demo: dict, show_after: bool) -> go.Figure:
    """Build interactive Plotly graph showing poisoned-pivot collapse vs denoised separation."""
    nodes = bridge_demo.get("nodes", [])
    edges = bridge_demo.get("edges_after" if show_after else "edges_before", [])

    g = nx.Graph()
    node_meta: dict[str, dict] = {}
    for n in nodes:
        if show_after and n.get("is_poisoned"):
            continue
        nid = str(n["id"])
        g.add_node(nid)
        node_meta[nid] = n
    for u, v in edges:
        if u in node_meta and v in node_meta:
            g.add_edge(u, v)

    if g.number_of_nodes() == 0:
        return go.Figure()

    pos = nx.spring_layout(g, seed=42, k=0.95)
    edge_x: list[float | None] = []
    edge_y: list[float | None] = []
    for u, v in g.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1.1, color="#475569"),
            hoverinfo="none",
            showlegend=False,
        )
    )

    color_map = {
        "poisoned_pivot": "#EF4444",
        "clean_pivot": "#22D3EE",
        "domain": "#F59E0B",
    }
    size_map = {
        "poisoned_pivot": 24,
        "clean_pivot": 16,
        "domain": 10,
    }
    label_map = {
        "poisoned_pivot": "Poisoned Pivot",
        "clean_pivot": "Pivot Identitas Bersih",
        "domain": "Domain Judol",
    }

    for kind in ("domain", "clean_pivot", "poisoned_pivot"):
        pts = [nid for nid, meta in node_meta.items() if meta.get("kind") == kind]
        if not pts:
            continue
        fig.add_trace(
            go.Scatter(
                x=[pos[nid][0] for nid in pts],
                y=[pos[nid][1] for nid in pts],
                mode="markers",
                name=label_map[kind],
                marker=dict(
                    size=size_map[kind],
                    color=color_map[kind],
                    line=dict(width=1, color="#0F172A"),
                ),
                text=[
                    f"{node_meta[nid]['label']} ({node_meta[nid]['group']})"
                    for nid in pts
                ],
                hoverinfo="text",
            )
        )

    title_txt = (
        "Sesudah Denoising: Klaster Terpisah Bersih"
        if show_after
        else f"Sebelum Denoising: Collapse oleh `{bridge_demo.get('bridge_pivot', 'ln.run')}`"
    )
    fig.update_layout(
        title=title_txt,
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,23,42,0.65)",
        xaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        yaxis=dict(showgrid=False, zeroline=False, showticklabels=False),
        height=340,
        margin=dict(l=12, r=12, t=42, b=12),
        legend=dict(orientation="h", y=-0.05),
    )
    return fig


def _render_chokepoints_tab(cfg: dict) -> None:
    st.subheader("🕸️ Syndicate Chokepoints — Pemetaan Titik Cekik Bandar (Tanpa Poisoned Pivots)")
    paths = cfg.get("paths", {})
    gd_path = PROJECT_ROOT / paths.get(
        "graph_denoising_json", "data/processed/graph_denoising_summary.json"
    )
    cp_path = PROJECT_ROOT / paths.get(
        "chokepoints_json", "data/processed/chokepoints_summary.json"
    )
    cp_csv_path = PROJECT_ROOT / paths.get(
        "chokepoints_csv", "data/processed/top_chokepoints.csv"
    )

    gd_data, cp_data, cp_df = load_graph_intel_bundle(gd_path, cp_path, cp_csv_path)
    if gd_data is None or cp_data is None:
        st.warning(
            "Output Graph Denoiser / Chokepoint Mapper belum tersedia. "
            "Jalankan `python -m src.graph_intel.graph_denoiser` dan "
            "`python -m src.graph_intel.chokepoint_mapper`."
        )
        return

    hl = compute_denoising_highlights(gd_data, cp_data)
    kpis = cp_data.get("kpis", {})

    k1, k2, k3, k4 = st.columns(4)
    k1.metric(
        "LCC Sebelum Denoising (Strong)",
        f"{hl['raw_strong_lcc']:,}",
        delta=f"{hl['raw_strong_clusters']:,} klaster awal",
        delta_color="off",
    )
    k2.metric(
        "LCC Core Pasca Denoising",
        f"{hl['core_lcc']:,}",
        delta=f"-{hl['lcc_reduction_core_pct']:.1f}% collapse • {hl['core_clusters']:,} klaster",
    )
    k3.metric(
        "Poisoned Edges Disaring",
        f"{hl['removed_extended_all_edges']:,}",
        delta="ln.run, #, your-verification-code, gambleaware.org + extended",
        delta_color="off",
    )
    k4.metric(
        "Cakupan Top 100 tracker_id",
        f"{hl['top_k_tracker_coverage_pct']:.2f}%",
        delta=f"{hl['top_k_tracker_coverage_domains']:,} / {kpis.get('tracked_domains_count', 0):,} domain terlacak",
        delta_color="off",
    )

    stage_labels = {
        "raw_all_non_net": "1. Raw Non-Net",
        "raw_strong_pivots": "2. Raw Strong",
        "denoised_explicit_4": "3. -4 Poisoned",
        "denoised_extended": "4. -Extended",
        "high_precision_core": "5. Core Identity",
    }
    stage_rows = []
    for skey, slabel in stage_labels.items():
        st_m = gd_data.get("stages", {}).get(skey, {})
        if not st_m:
            continue
        stage_rows.append(
            {
                "Tahap": slabel,
                "Largest Cluster (LCC)": int(st_m.get("largest_cluster_size", 0)),
                "Total Klaster": int(st_m.get("cluster_count", 0)),
                "Share LCC (%)": float(st_m.get("largest_cluster_share_pct", 0.0)),
                "HHI": float(st_m.get("hhi_concentration", 0.0)),
            }
        )
    stage_df = pd.DataFrame(stage_rows)

    c_left, c_right = st.columns(2)
    with c_left:
        fig_lcc = px.bar(
            stage_df,
            x="Tahap",
            y="Largest Cluster (LCC)",
            color="Tahap",
            text="Largest Cluster (LCC)",
            title="Penyusutan Super-Cluster Collapse (LCC) Sebelum vs Sesudah Denoising",
            template="plotly_dark",
            color_discrete_sequence=["#64748B", "#EF4444", "#F59E0B", "#38BDF8", "#10B981"],
        )
        fig_lcc.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            showlegend=False,
            height=330,
        )
        st.plotly_chart(fig_lcc, width="stretch")

    with c_right:
        fig_clu = px.bar(
            stage_df,
            x="Tahap",
            y="Total Klaster",
            color="Tahap",
            text="Total Klaster",
            title="Pertumbuhan Pemisahan Klaster Sindikat Bersih",
            template="plotly_dark",
            color_discrete_sequence=["#64748B", "#EF4444", "#F59E0B", "#38BDF8", "#10B981"],
        )
        fig_clu.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            showlegend=False,
            height=330,
        )
        st.plotly_chart(fig_clu, width="stretch")

    bridge_demo = gd_data.get("bridge_demo_subgraph", {})
    if bridge_demo.get("nodes"):
        st.markdown(
            f"#### Simulasi Subgraf Nyata: Efek Poisoned Pivot `{bridge_demo.get('bridge_pivot')}` "
            f"({bridge_demo.get('bridge_total_domains', 0):,} domain terhubung)"
        )
        b1, b2 = st.columns(2)
        with b1:
            st.plotly_chart(
                _build_bridge_graph_fig(bridge_demo, show_after=False),
                width="stretch",
                key="gi_bridge_before",
            )
        with b2:
            st.plotly_chart(
                _build_bridge_graph_fig(bridge_demo, show_after=True),
                width="stretch",
                key="gi_bridge_after",
            )

    with st.expander("Audit Poisoned Pivots & Perbandingan Klaster Mentah (`SYN-1F96161981`)"):
        audit_rows = gd_data.get("poisoned_pivot_audit", [])
        if audit_rows:
            st.markdown("**Pivot Beracun yang Disaring (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`, dll.)**")
            st.dataframe(pd.DataFrame(audit_rows), width="stretch", hide_index=True)
        syn_top = gd_data.get("raw_syndicates_top10", [])
        if syn_top:
            st.markdown("**Top 10 Klaster Mentah `syndicates.csv` Sebelum Pembersihan Lintas-Graf**")
            st.dataframe(pd.DataFrame(syn_top), width="stretch", hide_index=True)

    st.divider()
    st.subheader("Ranking Top 100 Chokepoints Infrastruktur Bandar")

    cat_options = {
        "Top 100 tracker_id (Analitik/Ad-Tech)": "tracker_id",
        "Top 100 livechat_id (Operator CS)": "livechat_id",
        "Top 100 IP Non-Cloudflare (Origin Server)": "non_cloudflare_ip",
        "Top 100 Klaster *.pages.dev": "pages_dev_cluster",
        "Top 100 Gabungan (Impact Score)": "top_overall",
    }
    sel_col1, sel_col2 = st.columns([2, 2])
    sel_label = sel_col1.selectbox(
        "Kategori Chokepoint",
        list(cat_options.keys()),
        key="gi_cat_select",
    )
    cp_search = sel_col2.text_input(
        "Cari nilai chokepoint / domain sampel / ASN",
        placeholder="contoh: ua-39467830, 209.74.68.3, lc_15937692",
        key="gi_search",
    )

    cat_key = cat_options[sel_label]
    if cat_key == "top_overall":
        rows = list(cp_data.get("top_overall", []))
    else:
        rows = list(cp_data.get("categories", {}).get(cat_key, []))

    if cp_search.strip():
        q = cp_search.strip().lower()
        rows = [
            r
            for r in rows
            if q in str(r.get("chokepoint_value", "")).lower()
            or q in str(r.get("primary_asn", "")).lower()
            or any(q in d.lower() for d in r.get("sample_domains", []))
        ]

    if rows:
        disp_df = pd.DataFrame(rows)
        top15 = disp_df.head(15).iloc[::-1]
        fig_top = px.bar(
            top15,
            x="domain_count",
            y="chokepoint_value",
            orientation="h",
            color="impact_score",
            color_continuous_scale="Tealgrn",
            title=f"Top 15 {sel_label}",
            template="plotly_dark",
        )
        fig_top.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            plot_bgcolor="rgba(15,23,42,0.65)",
            yaxis_title="",
            xaxis_title="Jumlah Domain Terhubung",
            height=380,
        )
        st.plotly_chart(fig_top, width="stretch", key=f"gi_bar_{cat_key}")

        if cat_key == "tracker_id" and "cumulative_coverage_pct" in disp_df.columns:
            fig_cov = px.line(
                disp_df,
                x="rank",
                y="cumulative_coverage_pct",
                title=f"Kurva Cakupan Kumulatif Top {len(disp_df)} tracker_id ({hl['top_k_tracker_coverage_pct']:.2f}%)",
                template="plotly_dark",
                markers=False,
            )
            fig_cov.update_traces(line_color="#22D3EE", line_width=2.5)
            fig_cov.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.65)",
                xaxis_title="Peringkat tracker_id",
                yaxis_title="Cakupan Domain Terlacak (%)",
                height=290,
            )
            st.plotly_chart(fig_cov, width="stretch", key="gi_tracker_cov")

        show_cols = [
            c
            for c in (
                "overall_rank",
                "rank",
                "category",
                "chokepoint_value",
                "domain_count",
                "pages_dev_count",
                "pages_dev_pct",
                "primary_asn",
                "impact_score",
                "cumulative_coverage_pct",
                "sample_domains",
            )
            if c in disp_df.columns
        ]
        view_df = disp_df[show_cols].copy()
        if "sample_domains" in view_df.columns:
            view_df["sample_domains"] = view_df["sample_domains"].map(
                lambda x: ", ".join(x[:4]) if isinstance(x, list) else str(x)
            )
        st.dataframe(view_df, width="stretch", hide_index=True)

        # 1-Click Create Draft from Chokepoint
        st.markdown("#### Buat Draf Takedown dari Chokepoint Terpilih")
        options_map = {
            f"#{r.get('rank')} [{r.get('category')}] {r.get('chokepoint_value')} — {r.get('domain_count')} domain": r
            for r in rows[:50]
        }
        chosen_lbl = st.selectbox(
            "Pilih Chokepoint untuk Dirangkai Menjadi Paket Bukti (`PENDING_REVIEW`)",
            list(options_map.keys()),
            key="gi_pick_draft",
        )
        if st.button(
            "📨 Buat Draf Takedown (Pending Review)",
            type="primary",
            key="gi_create_draft_btn",
        ):
            chosen_row = options_map[chosen_lbl]
            with st.spinner("Mengumpulkan hash, screenshot, dan indikator klaster..."):
                builder = EvidenceBuilder.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                max_doms = int(cfg.get("takedown_agent", {}).get("max_evidence_domains", 50))
                pkt = builder.build_for_chokepoint(chosen_row, max_domains=max_doms)
                agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                new_draft = agent.create_draft(
                    pkt,
                    note="Dibuat dari tab Syndicate Chokepoints (menunggu review manusia).",
                )
            st.success(
                f"Draf `{new_draft['draft_id']}` berhasil dibuat (status: `{new_draft['status']}`). "
                "Silakan tinjau & setujui di tab **📨 Takedown Drafts**."
            )
    else:
        st.info("Tidak ada chokepoint yang cocok dengan filter pencarian.")


def _render_takedown_tab(cfg: dict) -> None:
    st.subheader("📨 Takedown Drafts — Draf Bukti Siap Tinjau Manusia (Human-in-the-Loop)")
    st.info(
        "🛡️ **Kontrol Human-in-the-Loop Ketat Aktif:** Agen hanya menyusun paket bukti dan draf laporan. "
        "Pengiriman eksternal (`SMTP`, `Gmail Draft`, `Webhook`) atau ekspor final *offline* "
        "**terkunci hingga reviewer manusia menekan Setujui dan mencentang konfirmasi eksplisit.**"
    )

    agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
    all_drafts = agent.list_drafts()

    n_total = len(all_drafts)
    n_pending = sum(1 for d in all_drafts if d.get("status") == "PENDING_REVIEW")
    n_approved = sum(1 for d in all_drafts if d.get("status") == "APPROVED")
    n_dispatched = sum(
        1
        for d in all_drafts
        if d.get("status") in ("EXPORTED_OFFLINE", "SENT_SMTP", "GMAIL_DRAFT_CREATED", "SENT_WEBHOOK")
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Draf", f"{n_total}")
    m2.metric("Menunggu Review", f"{n_pending}")
    m3.metric("Disetujui (Siap Kirim)", f"{n_approved}")
    m4.metric("Terkirim / Ekspor Offline", f"{n_dispatched}")

    paths = cfg.get("paths", {})
    cp_path = PROJECT_ROOT / paths.get(
        "chokepoints_json", "data/processed/chokepoints_summary.json"
    )
    with st.expander("➕ Buat Draf Baru dari Top Chokepoints"):
        if cp_path.exists():
            cp_data = json.loads(cp_path.read_text(encoding="utf-8"))
            top_rows = cp_data.get("top_overall", [])[:25]
            if top_rows:
                with st.form("td_create_form", clear_on_submit=False):
                    opts = {
                        f"[{r['category']}] {r['chokepoint_value']} ({r['domain_count']} dom, impact {r['impact_score']})": r
                        for r in top_rows
                    }
                    pick = st.selectbox("Target Chokepoint", list(opts.keys()), key="td_new_pick")
                    custom_to = st.text_input(
                        "Override Email Penerima (opsional)",
                        placeholder="Kosongkan untuk rekomendasi otomatis",
                        key="td_new_to",
                    )
                    create_sub = st.form_submit_button(
                        "Rangkai Bukti & Simpan Draf (PENDING_REVIEW)", type="primary"
                    )
                if create_sub:
                    builder = EvidenceBuilder.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    max_doms = int(cfg.get("takedown_agent", {}).get("max_evidence_domains", 50))
                    pkt = builder.build_for_chokepoint(opts[pick], max_domains=max_doms)
                    created = agent.create_draft(
                        pkt,
                        recipient=custom_to.strip() or None,
                        note="Dibuat manual dari tab Takedown Drafts.",
                    )
                    st.success(f"Draf `{created['draft_id']}` dibuat (`PENDING_REVIEW`).")
                    st.rerun()
        else:
            st.caption("Jalankan `chokepoint_mapper` terlebih dahulu untuk memilih target otomatis.")

    if not all_drafts:
        st.info("Belum ada draf takedown. Buat dari tab Syndicate Chokepoints atau form di atas.")
        return

    f1, f2 = st.columns([1.4, 3.0])
    status_filter = f1.selectbox(
        "Filter Status Draf",
        [
            "ALL",
            "PENDING_REVIEW",
            "APPROVED",
            "REJECTED",
            "EXPORTED_OFFLINE",
            "SENT_SMTP",
            "GMAIL_DRAFT_CREATED",
            "SENT_WEBHOOK",
        ],
        key="td_status_filter",
    )
    filtered_drafts = (
        all_drafts
        if status_filter == "ALL"
        else [d for d in all_drafts if d.get("status") == status_filter]
    )
    if not filtered_drafts:
        st.info(f"Tidak ada draf berstatus `{status_filter}`.")
        return

    draft_labels = {
        f"{d['draft_id']} | {d['status']} | {d['packet']['target_type']}:{d['packet']['target_value']} ({d['packet']['total_domains']} dom)": d[
            "draft_id"
        ]
        for d in filtered_drafts
    }
    selected_lbl = f2.selectbox("Pilih Draf untuk Tinjauan", list(draft_labels.keys()), key="td_select")
    draft = agent.get_draft(draft_labels[selected_lbl])
    pkt = draft["packet"]

    st.markdown(
        f"**Status:** `{draft['status']}` • **Penerima:** `{draft['recipient']}` • "
        f"**SHA-256 Paket:** `{pkt['evidence_bundle_sha256'][:20]}...`"
    )
    s1, s2, s3, s4 = st.columns(4)
    s1.metric("Total Domain Bukti", f"{pkt['total_domains']}")
    s2.metric("Domain *.pages.dev", f"{pkt['pages_dev_count']} ({pkt['pages_dev_share_pct']}%)")
    s3.metric("HTML SHA-256 Unik", f"{pkt['unique_html_sha256_count']} ({pkt['polymorphism_ratio_pct']}%)")
    s4.metric("Rata-rata Risk Score", f"{pkt['avg_risk_score']}/100")

    p_tab_md, p_tab_tbl, p_tab_eml, p_tab_json = st.tabs(
        ["Pratinjau Laporan (Markdown)", "Tabel Bukti Domain", "Raw RFC 5322 (.eml)", "JSON Paket"]
    )
    with p_tab_md:
        st.markdown(draft["body_markdown"])
    with p_tab_tbl:
        ev_items = pkt.get("evidence_items", [])
        if ev_items:
            st.dataframe(pd.DataFrame(ev_items), width="stretch", hide_index=True)
    with p_tab_eml:
        rendered = render_draft_email(
            pkt,
            recipient=draft["recipient"],
            sender=draft.get("sender", "palang-in-abuse@localhost"),
            approved_by=draft.get("approved_by"),
            approved_at=draft.get("approved_at"),
        )
        st.code(rendered["eml_bytes"].decode("utf-8", errors="replace"), language="text")
    with p_tab_json:
        st.json(pkt)

    st.markdown("#### Tinjauan & Persetujuan Reviewer Manusia")
    r_col1, r_col2, r_col3 = st.columns([1.6, 2.0, 2.0])
    reviewer_name = r_col1.text_input("Nama Reviewer", placeholder="contoh: Tim Analis PALANG.IN", key="td_reviewer")
    review_note = r_col2.text_input("Catatan Review", placeholder="Bukti hash & screenshot terverifikasi", key="td_note")
    override_to = r_col3.text_input("Email Penerima", value=draft["recipient"], key=f"td_to_{draft['draft_id']}")

    b_app, b_rej = st.columns(2)
    if b_app.button("✅ Setujui Draf (Approve)", type="primary", width="stretch", key="td_approve_btn"):
        if not reviewer_name.strip():
            st.error("Nama reviewer wajib diisi sebelum menyetujui draf.")
        else:
            try:
                agent.approve_draft(
                    draft["draft_id"],
                    reviewer_name=reviewer_name.strip(),
                    review_note=review_note.strip(),
                    recipient_override=override_to.strip() or None,
                )
                st.success(f"Draf `{draft['draft_id']}` telah DISETUJUI oleh {reviewer_name.strip()}.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

    if b_rej.button("❌ Tolak Draf (Reject)", width="stretch", key="td_reject_btn"):
        if not reviewer_name.strip():
            st.error("Nama reviewer wajib diisi sebelum menolak draf.")
        else:
            try:
                agent.reject_draft(
                    draft["draft_id"],
                    reviewer_name=reviewer_name.strip(),
                    reason=review_note.strip() or "Ditolak oleh reviewer",
                )
                st.warning(f"Draf `{draft['draft_id']}` ditolak.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))

    st.markdown("#### Pengiriman Terkontrol & Ekspor Offline")
    is_approved = draft.get("status") == "APPROVED" and bool(draft.get("approved_by"))
    d1, d2, d3 = st.columns([1.6, 2.6, 1.4])
    channel = d1.selectbox(
        "Kanal Pengiriman",
        ["offline", "smtp", "gmail_draft", "webhook"],
        key="td_channel",
    )
    confirm_hitl = d2.checkbox(
        "Saya mengonfirmasi telah meninjau bukti dan menyetujui pengiriman/ekspor ini.",
        value=False,
        key="td_confirm_hitl",
    )
    if d3.button(
        "🚀 Eksekusi Kanal",
        disabled=not is_approved,
        width="stretch",
        key="td_send_btn",
    ):
        try:
            res = agent.send_draft(
                draft["draft_id"],
                channel=channel,
                confirm_human_approval=confirm_hitl,
            )
            st.success(f"Selesai! Status terbaru: `{res['status']}`")
            st.rerun()
        except HumanApprovalRequiredError as exc:
            st.error(str(exc))
        except Exception as exc:
            st.error(f"Gagal eksekusi: {exc}")

    # Direct local download buttons for offline review / manual submission
    dl1, dl2, dl3 = st.columns(3)
    rendered_dl = render_draft_email(
        pkt,
        recipient=draft["recipient"],
        sender=draft.get("sender", "palang-in-abuse@localhost"),
        approved_by=draft.get("approved_by"),
        approved_at=draft.get("approved_at"),
    )
    dl1.download_button(
        "⬇️ Unduh Pratinjau .eml",
        data=rendered_dl["eml_bytes"],
        file_name=f"{draft['draft_id']}.eml",
        mime="message/rfc822",
        width="stretch",
    )
    dl2.download_button(
        "⬇️ Unduh Laporan .md",
        data=draft["body_markdown"],
        file_name=f"{draft['draft_id']}.md",
        mime="text/markdown",
        width="stretch",
    )
    dl3.download_button(
        "⬇️ Unduh Paket .json",
        data=json.dumps(draft, indent=2),
        file_name=f"{draft['draft_id']}.json",
        mime="application/json",
        width="stretch",
    )

    with st.expander("Audit Log Takedown Agent (Human-in-the-Loop)"):
        audit = agent.get_audit_log(limit=50)
        if audit:
            st.dataframe(pd.DataFrame(audit), width="stretch", hide_index=True)


def _render_router_guide_tab(cfg: dict) -> None:
    dns_cfg = cfg.get("dns_firewall", {})
    local_ip = detect_local_ip()
    st.subheader("Panduan Mengarahkan Primary DNS Router Wi-Fi Lokal ke PALANG.IN")
    st.markdown(
        f"""
        1. **Jalankan DNS Firewall di mesin server lokal (hak Administrator/root untuk Port 53):**
           - Windows PowerShell (Run as Administrator): `scripts\\run_dns.bat`
           - Linux / macOS: `sudo bash scripts/run_dns.sh`
           - Untuk simulasi lokal non-root tanpa Port 53: `python -m src.dns_firewall.dns_server --port 5353`
        2. **Catat IP Lokal LAN Mesin Server PALANG.IN:**
           - IP terdeteksi saat ini: **`{local_ip}`** *(pastikan IP statis/DHCP reservation di router agar tidak berubah)*.
        3. **Ubah Pengaturan DHCP / LAN DNS pada Router Milik Sendiri:**
           - Masuk ke halaman admin router (`192.168.1.1` atau `192.168.0.1`).
           - Buka menu **Network / LAN -> DHCP Server** (TP-Link / ZTE / Huawei / ASUS) atau **IP -> DHCP Server -> Networks** (MikroTik).
           - Isi **Primary DNS** = **`{local_ip}`** dan kosongkan Secondary DNS (atau isi ulang `{local_ip}` agar klien tidak memintas DNS firewall).
           - Simpan pengaturan lalu *reconnect* Wi-Fi pada perangkat uji.
        4. **Verifikasi Resolusi Lokal dari Klien / Terminal:**
           ```powershell
           # Uji domain aman (diteruskan ke {dns_cfg.get('upstream_dns', '1.1.1.1')})
           nslookup google.com {local_ip}

           # Uji domain judol zero-day (harus dibalas 0.0.0.0 oleh PALANG.IN)
           nslookup wtobet99.fun {local_ip}
           ```
        """
    )
    st.warning(
        "**Catatan Responsible AI & Pertahanan Berlapis:** DNS lokal memfilter nama domain (`fqdn`) pada jaringan Wi-Fi terkelola. "
        "Klien yang mengaktifkan VPN, Private DNS / DNS-over-HTTPS (DoH), atau paket data seluler dapat memintas DNS router; "
        "serta domain *stealth* berkedok nama wajar akan diperkuat pada Fase 3–4 (Graph-Denoising Chokepoint Mapper, Radar Sandbox, dan Visual Embedding)."
    )


def _render_radar_sandbox_tab(cfg: dict, classifier: DomainClassifierClient) -> None:
    paths = cfg.get("paths", {})
    radar_cfg = cfg.get("radar_sandbox", {})
    bundle = load_radar_visual_bundle(cfg)
    hl = compute_radar_visual_highlights(bundle)

    st.subheader("Radar CertStream, Playwright Sandbox & Visual AI OpenVINO")
    st.info(
        "**Arsitektur Fase 4 (100% Lengkap):** Memantau penerbitan sertifikat SSL real-time/replay "
        "(`CertStream`), mengekstrak rantai redirect AMP/CTA dan indikator dari halaman target di "
        "Playwright Sandbox terisolasi (`timeout 15s`, `max 10 hop`), serta menghitung kemiripan kosinus "
        "embedding visual **Intel OpenVINO IR** untuk menembus HTML polimorfik (95,6% `html_sha256` unik) "
        "dan domain *stealth* (6,1%)."
    )

    sub_cs, sub_sb, sub_vis = st.tabs(
        ["🛰️ CertStream Radar", "🧪 Playwright Sandbox", "👁️ Visual AI (OpenVINO)"]
    )

    with sub_cs:
        cs_data = bundle.get("certstream")
        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Domain Dipindai", f"{hl['cs_scored']:,}")
        m2.metric("Berisiko Diblokir", f"{hl['cs_blocked']:,}")
        m3.metric(
            "*.pages.dev Terpantau",
            f"{hl['cs_pages_dev_total']:,}",
            delta=f"{hl['cs_pages_dev_blocked']} diblokir" if hl["cs_pages_dev_total"] else None,
        )
        m4.metric("Antrean Sandbox", f"{hl['cs_sandbox_queue']:,}", delta=f"{hl['cs_mean_ms']:.2f} ms/dom")

        ctl1, ctl2, ctl3 = st.columns([2, 1.4, 2])
        replay_limit = ctl1.slider("Jumlah Sampel Replay", 15, 100, int(radar_cfg.get("replay_sample_count", 60)), 5, key="rs_cs_limit")
        replay_seed = int(ctl2.number_input("Seed Sampel", min_value=1, max_value=9999, value=42, step=1, key="rs_cs_seed"))
        if ctl3.button("▶️ Jalankan Simulasi Replay CertStream", type="primary", width="stretch", key="rs_cs_run"):
            run_replay(
                config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                limit=replay_limit,
                seed=replay_seed,
                output_path=_resolve_project_file(
                    paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json")
                ),
                classifier=classifier,
            )
            st.success(f"Simulasi CertStream replay selesai ({replay_limit} domain).")
            st.rerun()

        if cs_data and cs_data.get("events"):
            transports = cs_data.get("transports", {})
            st.caption(
                f"Transport aktif: `{transports.get('preferred_transport', 'websocket-client')}` "
                f"(Python `{transports.get('python_version', '3.14')}`) • Mode laporan: `{cs_data.get('mode', 'replay')}` • "
                f"Backend skor: `{cs_data.get('backend', classifier.backend)}`"
            )
            ev_df = pd.DataFrame(cs_data["events"])
            ch_l, ch_r = st.columns(2)
            with ch_l:
                action_counts = ev_df["action"].value_counts().reset_index()
                action_counts.columns = ["Aksi", "Jumlah"]
                fig_act = px.bar(
                    action_counts,
                    x="Aksi",
                    y="Jumlah",
                    color="Aksi",
                    text="Jumlah",
                    title="Keputusan Radar CertStream (OpenVINO INT8)",
                    template="plotly_dark",
                    color_discrete_map={"BLOCKED": "#EF4444", "ALLOWED": "#10B981", "WHITELISTED": "#22D3EE"},
                )
                fig_act.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(15,23,42,0.65)",
                    showlegend=False,
                    height=300,
                )
                st.plotly_chart(fig_act, width="stretch", key="rs_cs_act_chart")
            with ch_r:
                fig_hist = px.histogram(
                    ev_df,
                    x="risk_score",
                    nbins=20,
                    color="is_pages_dev",
                    title="Distribusi Skor Risiko Domain CertStream",
                    template="plotly_dark",
                    color_discrete_map={True: "#F59E0B", False: "#38BDF8"},
                )
                fig_hist.add_vline(x=float(cs_data.get("threshold", 0.89)), line_dash="dash", line_color="#EF4444")
                fig_hist.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(15,23,42,0.65)",
                    height=300,
                )
                st.plotly_chart(fig_hist, width="stretch", key="rs_cs_hist_chart")

            queue_rows = cs_data.get("sandbox_queue", [])
            if queue_rows:
                st.markdown("#### Antrean Domain Prioritas ke Playwright Sandbox")
                q_cols = [c for c in ["domain", "action", "risk_score", "is_pages_dev", "is_wildcard", "queue_reason", "issuer"] if c in queue_rows[0]]
                st.dataframe(pd.DataFrame(queue_rows)[q_cols].head(20), width="stretch", hide_index=True)

            with st.expander("Log Lengkap Event CertStream"):
                show_cols = [c for c in ["domain", "raw_domain", "action", "risk_score", "is_pages_dev", "whitelisted", "inference_ms", "issuer"] if c in ev_df.columns]
                st.dataframe(ev_df[show_cols], width="stretch", hide_index=True)
        else:
            st.warning("Belum ada data `certstream_events.json`. Klik tombol simulasi di atas untuk membuatnya.")

    with sub_sb:
        sb_data = bundle.get("sandbox")
        s1, s2, s3, s4 = st.columns(4)
        s1.metric("Halaman Dianalisis", f"{hl['sb_analyzed']}")
        s2.metric("HTML SHA-256 Unik", f"{hl['sb_unique_sha']} / {hl['sb_analyzed']}")
        s3.metric("Domain Stealth Terdeteksi", f"{hl['sb_stealth']}")
        s4.metric(
            "Batas Keamanan Sandbox",
            f"{int(radar_cfg.get('playwright_timeout_ms', 15000)) // 1000}s / {radar_cfg.get('max_redirects', 10)} hop",
        )

        sb_c1, sb_c2 = st.columns([3, 1.5])
        sb_c1.caption(
            "Kontrol Responsible AI aktif: `ALLOW_LIVE_SANDBOX=false` secara default, skema non-HTTP/SSRF privat ditolak, "
            "dan unduhan browser dinonaktifkan."
        )
        if sb_c2.button("🔄 Regenerasi Sampel Mock Sandbox", width="stretch", key="rs_sb_regen"):
            generate_mock_sandbox_reports(
                config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                output_dir=_resolve_project_file(paths.get("radar_output_dir", "data/processed/radar_sandbox")),
                output_json=_resolve_project_file(paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json")),
                classifier=classifier,
            )
            st.success("Laporan & screenshot mock Playwright Sandbox diperbarui.")
            st.rerun()

        if sb_data and sb_data.get("reports"):
            reports = sb_data["reports"]
            dom_options = [r["domain"] for r in reports]
            sel_dom = st.selectbox("Inspeksi Hasil Sandbox Domain", dom_options, key="rs_sb_dom_select")
            rep = next(r for r in reports if r["domain"] == sel_dom)

            left_col, right_col = st.columns([1.4, 1.2])
            with left_col:
                if rep.get("is_stealth_domain"):
                    st.error(
                        f"🚨 **DOMAIN STEALTH TERDETEKSI** — Skor nama leksikal rendah "
                        f"(`{rep.get('lexical_risk_score', 0):.4f} < {rep.get('lexical_threshold', 0.89)}`), "
                        f"namun muatan & redirect berisiko (`stealth_score={rep.get('stealth_score', 0):.2f}`)."
                    )
                elif rep.get("is_suspicious_content"):
                    st.warning(
                        f"🛑 **Halaman Judol Terkonfirmasi** — `lexical={rep.get('lexical_risk_score', 0):.4f}`, "
                        f"`stealth_score={rep.get('stealth_score', 0):.2f}`"
                    )
                else:
                    st.success(f"✅ **Halaman Bersih / Non-Judol** — `lexical={rep.get('lexical_risk_score', 0):.4f}`")

                st.code(
                    f"domain          : {rep.get('domain')}\n"
                    f"final_url       : {rep.get('final_url')}\n"
                    f"html_sha256     : {rep.get('html_sha256')}\n"
                    f"favicon_mmh3    : {rep.get('favicon_mmh3')}\n"
                    f"redirect_hops   : {rep.get('redirect_hops', 0)} (max {rep.get('max_redirects', 10)})\n"
                    f"tracker_ids     : {', '.join(rep.get('tracker_ids') or ['-'])}\n"
                    f"livechat_ids    : {', '.join(rep.get('livechat_ids') or ['-'])}\n"
                    f"chokepoints     : {', '.join(rep.get('chokepoint_matches') or ['-'])}\n"
                    f"cta_hosts       : {', '.join(rep.get('cta_hosts') or ['-'])}\n"
                    f"stealth_reasons : {', '.join(rep.get('stealth_reasons') or ['-'])}",
                    language="yaml",
                )
                chain = rep.get("redirect_chain") or []
                if chain:
                    st.markdown("**Rantai Redirect AMP / CTA:**")
                    for idx_hop, hop in enumerate(chain, start=1):
                        st.caption(f"{idx_hop}. [{hop.get('status')}] `{hop.get('from_url')}` -> `{hop.get('to_url')}`")
            with right_col:
                shot_rel = rep.get("screenshot_path")
                shot_abs = _resolve_project_file(shot_rel) if shot_rel else None
                if shot_abs is not None and shot_abs.exists():
                    st.image(
                        str(shot_abs),
                        caption=f"Tangkapan Layar Sandbox: {rep.get('domain')} ({rep.get('template_group', '-')})",
                        width="stretch",
                    )
                else:
                    st.info("Screenshot lokal tidak ditemukan untuk domain ini.")

            sb_tbl = pd.DataFrame(
                [
                    {
                        "domain": r["domain"],
                        "lexical_score": r["lexical_risk_score"],
                        "stealth_score": r["stealth_score"],
                        "is_stealth": r["is_stealth_domain"],
                        "redirect_hops": r["redirect_hops"],
                        "favicon_mmh3": r["favicon_mmh3"],
                        "html_sha256_prefix": str(r["html_sha256"])[:16],
                        "chokepoints": ", ".join(r.get("chokepoint_matches") or []),
                    }
                    for r in reports
                ]
            )
            st.dataframe(sb_tbl, width="stretch", hide_index=True)
        else:
            st.warning("Belum ada data `sandbox_reports.json`. Jalankan generator mock di atas.")

    with sub_vis:
        vis_data = bundle.get("visual")
        v1, v2, v3, v4 = st.columns(4)
        v1.metric("Backend Visual", hl["vis_backend"])
        v2.metric("Mean Latency CPU", f"{hl['vis_mean_ms']:.3f} ms", delta="OpenVINO IR")
        v3.metric("Pasangan Polimorfik", f"{hl['vis_poly_pairs']}", delta="Hash beda, visual identik")
        v4.metric("Klaster Visual", f"{hl['vis_clusters']}")

        if hl["vis_same_min"] is not None and hl["vis_benign_max"] is not None:
            st.caption(
                f"Separasi Kosinus: pasangan template sama min **`{hl['vis_same_min']:.4f}`** vs "
                f"judol-vs-sah maks **`{hl['vis_benign_max']:.4f}`** (threshold `{vis_data.get('threshold', 0.85):.2f}`)."
            )

        if st.button("⚡ Re-analisis Embedding Visual OpenVINO", key="rs_vis_rerun"):
            sb_file = _resolve_project_file(paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json"))
            if sb_file.exists():
                analyze_sandbox_reports(
                    sandbox_json=sb_file,
                    output_json=_resolve_project_file(
                        paths.get("visual_similarity_json", "data/processed/radar_sandbox/visual_similarity_summary.json")
                    ),
                    ov_dir=_resolve_project_file(paths.get("visual_embedding_dir", "models/openvino/visual")),
                    precision=str(radar_cfg.get("visual_default_precision", "fp16")),
                    threshold=float(radar_cfg.get("visual_similarity_threshold", 0.85)),
                    run_benchmark=True,
                )
                st.success("Analisis embedding visual OpenVINO diperbarui.")
                st.rerun()

        if vis_data and vis_data.get("domains") and vis_data.get("similarity_matrix"):
            doms = vis_data["domains"]
            sim_mat = vis_data["similarity_matrix"]
            fig_hm = go.Figure(
                data=go.Heatmap(
                    z=sim_mat,
                    x=doms,
                    y=doms,
                    zmin=-0.6,
                    zmax=1.0,
                    colorscale=[
                        [0.0, "#0F172A"],
                        [0.45, "#1E293B"],
                        [0.78, "#22D3EE"],
                        [0.92, "#F59E0B"],
                        [1.0, "#EF4444"],
                    ],
                    text=[[f"{v:.2f}" for v in row] for row in sim_mat],
                    texttemplate="%{text}",
                    hovertemplate="%{y} vs %{x}<br>Cosine Similarity: %{z:.4f}<extra></extra>",
                )
            )
            fig_hm.update_layout(
                title="Matriks Cosine Similarity Embedding Visual OpenVINO (Deteksi Polimorfik & Stealth)",
                template="plotly_dark",
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(15,23,42,0.65)",
                height=440,
            )
            st.plotly_chart(fig_hm, width="stretch", key="rs_vis_heatmap")

            st.markdown("#### Komparator Screenshot Polimorfik Side-by-Side")
            items_list = vis_data.get("items", [])
            items_by_dom = {item["domain"]: item for item in items_list}
            default_b_idx = 3 if len(doms) > 3 else min(1, len(doms) - 1)
            cmp1, cmp2 = st.columns(2)
            dom_a = cmp1.selectbox("Domain A", doms, index=0, key="rs_vis_dom_a")
            dom_b = cmp2.selectbox("Domain B", doms, index=default_b_idx, key="rs_vis_dom_b")

            idx_a = doms.index(dom_a)
            idx_b = doms.index(dom_b)
            pair_sim = float(sim_mat[idx_a][idx_b])
            item_a = items_by_dom[dom_a]
            item_b = items_by_dom[dom_b]
            same_hash = item_a["html_sha256"] == item_b["html_sha256"]
            thr_val = float(vis_data.get("threshold", 0.85))

            if dom_a != dom_b and not same_hash and pair_sim >= thr_val:
                st.error(
                    f"🔥 **POLIMORFIK TERDETEKSI:** Cosine Similarity = **`{pair_sim:.4f}`** (>= `{thr_val:.2f}`) "
                    f"meskipun `html_sha256` berbeda 100%! "
                    f"({'Memuat domain Stealth!' if (item_a.get('is_stealth_domain') or item_b.get('is_stealth_domain')) else 'Klon template sindikat'})"
                )
            elif pair_sim >= thr_val:
                st.info(f"Cosine Similarity = **`{pair_sim:.4f}`** (visual serupa).")
            else:
                st.success(f"Cosine Similarity = **`{pair_sim:.4f}`** (tampilan visual berbeda di bawah ambang `{thr_val:.2f}`).")

            img_c1, img_c2 = st.columns(2)
            with img_c1:
                st.caption(
                    f"**{dom_a}** • `sha256: {item_a['html_sha256'][:16]}...` • "
                    f"`stealth={item_a['is_stealth_domain']}`"
                )
                pa = _resolve_project_file(item_a["screenshot_path"]) if item_a.get("screenshot_path") else None
                if pa and pa.exists():
                    st.image(str(pa), width="stretch")
            with img_c2:
                st.caption(
                    f"**{dom_b}** • `sha256: {item_b['html_sha256'][:16]}...` • "
                    f"`stealth={item_b['is_stealth_domain']}`"
                )
                pb = _resolve_project_file(item_b["screenshot_path"]) if item_b.get("screenshot_path") else None
                if pb and pb.exists():
                    st.image(str(pb), width="stretch")

            if vis_data.get("visual_clusters"):
                st.markdown("#### Klaster Visual Polimorfik Terdeteksi")
                st.dataframe(pd.DataFrame(vis_data["visual_clusters"]), width="stretch", hide_index=True)

            bench = vis_data.get("benchmark") or {}
            if bench.get("results"):
                st.markdown("#### Benchmark CPU Visual Embedding (PyTorch vs OpenVINO FP32/FP16 vs Fallback)")
                st.dataframe(pd.DataFrame(bench["results"]), width="stretch", hide_index=True)
        else:
            st.warning("Belum ada ringkasan `visual_similarity_summary.json`.")


def main() -> None:
    st.set_page_config(
        page_title="PALANG.IN — Local AI-DNS Firewall",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

    cfg, db, classifier = _init_runtime_resources()
    dns_cfg = cfg.get("dns_firewall", {})
    brand_cfg = cfg.get("brand", {})
    svc_status = db.get_service_status(stale_after_sec=20.0)
    stats = db.get_summary_stats()

    # Sidebar Controls
    with st.sidebar:
        st.markdown("### Status Layanan Edge")
        if svc_status.get("is_alive"):
            st.success("Palang Aktif — Inferensi OpenVINO Lokal")
            st.caption(
                f"Bind: `{svc_status.get('host')}:{svc_status.get('port')}` • PID `{svc_status.get('pid')}`"
            )
        else:
            st.warning("DNS Server Offline (Mode Standby)")
            st.caption("Jalankan `scripts\\run_dns.bat` (Admin) atau `--port 5353` untuk uji lokal.")

        st.markdown("---")
        st.markdown("**Konfigurasi Aktif**")
        prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))
        dns_cache_state = "ON" if dns_cfg.get("enable_response_cache", True) else "OFF"
        st.code(
            f"backend   : {classifier.backend}\n"
            f"threshold : {classifier.threshold:.2f}\n"
            f"gov/edu   : >= {prot_thr:.2f} (*.go.id, *.ac.id, ...)\n"
            f"dns_cache : {dns_cache_state} (TTL <= {dns_cfg.get('response_cache_max_ttl_sec', 300)}s)\n"
            f"upstream  : {dns_cfg.get('upstream_dns', '1.1.1.1')} / {dns_cfg.get('upstream_dns_fallback', '8.8.8.8')}\n"
            f"db_path   : {db.db_path.name}",
            language="yaml",
        )

        if st.button("🔄 Refresh Data", width="stretch"):
            st.rerun()

        auto_refresh = st.checkbox("Auto-refresh (detik)", value=False)
        refresh_sec = st.slider("Interval refresh (detik)", 2, 15, 5, disabled=not auto_refresh)

    st.markdown(
        render_wordmark_html(
            tagline=brand_cfg.get("tagline", "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."),
            is_alive=bool(svc_status.get("is_alive")),
        ),
        unsafe_allow_html=True,
    )

    tab_live, tab_wl, tab_bm, tab_choke, tab_td, tab_radar, tab_router = st.tabs(
        [
            "🛡️ Live Firewall & Log",
            "✅ Whitelist (Human-in-the-Loop)",
            "⚡ Benchmark OpenVINO",
            "🕸️ Syndicate Chokepoints",
            "📨 Takedown Drafts",
            "📡 Radar, Sandbox & Visual AI",
            "📡 Panduan Router DNS",
        ]
    )

    with tab_live:
        if auto_refresh:
            @st.fragment(run_every=timedelta(seconds=int(refresh_sec)))
            def _live_auto_panel() -> None:
                _render_live_tab(cfg, db, classifier, db.get_summary_stats())

            _live_auto_panel()
        else:
            _render_live_tab(cfg, db, classifier, stats)
    with tab_wl:
        _render_whitelist_tab(cfg, db, classifier)
    with tab_bm:
        _render_benchmark_tab(cfg, db)
    with tab_choke:
        _render_chokepoints_tab(cfg)
    with tab_td:
        _render_takedown_tab(cfg)
    with tab_radar:
        _render_radar_sandbox_tab(cfg, classifier)
    with tab_router:
        _render_router_guide_tab(cfg)


if __name__ == "__main__":
    main()
