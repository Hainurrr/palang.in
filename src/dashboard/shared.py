"""PALANG.IN Admin Dashboard - Local AI-DNS Firewall, Intelligence & Takedown Console."""

from __future__ import annotations

import base64
import functools
import hmac
import html
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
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
from src.data_prep.fetch_negatives import (  # noqa: E402
    DEFAULT_CONFIG_PATH,
    is_valid_hostname,
    load_settings,
    normalize_domain,
)
from src.dns_firewall.classifier_client import DomainClassifierClient  # noqa: E402
from src.dns_firewall.db import (  # noqa: E402
    SHARED_CLOUD_SUFFIXES,
    FirewallDB,
    extract_curation_domain,
)
from src.dns_firewall.dns_server import (  # noqa: E402
    detect_primary_lan_ip,
    get_network_diagnostics,
)
from src.radar_sandbox.certstream_listener import run_replay  # noqa: E402
from src.radar_sandbox.playwright_sandbox import generate_mock_sandbox_reports  # noqa: E402
from src.takedown_agent.draft_emailer import (  # noqa: E402
    HumanApprovalRequiredError,
    TakedownDraftAgent,
    render_draft_email,
)
from src.takedown_agent.evidence_builder import EvidenceBuilder  # noqa: E402

from src.dashboard.i18n import get_lang, tr, translate_ui  # noqa: E402,F401

# Re-export pure helpers from `src/dashboard/helpers.py` (modularization, backwards-compatible).
from src.dashboard.helpers import (  # noqa: E402,F401
    LOGO_SVG_PATH,
    SVG_ICONS,
    WIB_TZ,
    _defang_url,
    _map_dns_ruler_pct,
    _map_visual_ruler_pct,
    _parse_hex_rgb,
    build_brand_logo_data_uri,
    build_brand_logo_svg,
    defang_evidence_markdown,
    detect_local_ip,
    inspect_packet_guardrails,
    is_dashboard_auth_enabled,
    render_block_notice_html,
    render_svg_icon,
    render_threshold_ruler_html,
    render_wordmark_html,
    verify_dashboard_credentials,
)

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

MODE_OPERATIONAL = "Operasional Harian"
MODE_INTEL = "Intelijen & Investigasi"
RADAR_SUB_VIEWS: tuple[str, ...] = (
    "CertStream Radar",
    "Playwright Sandbox",
    "Visual AI (OpenVINO)",
)

SOURCE_BADGE_LABELS: dict[str, str] = {
    "seed": "Seed Sistem",
    "dashboard_1click": "1-Klik",
    "dashboard_manual": "Manual",
    "manual": "Manual",
}

CURATION_LABEL_NAMES: dict[str, str] = {
    "benign_fp": "False Positive (Domain Sah)",
    "judol_fn": "False Negative (Judol Lolos)",
    "institutional_defaced_subpath": "Subpath Institusi Terdefaced",
}

CURATION_LABEL_NAMES_EN: dict[str, str] = {
    "benign_fp": "False Positive (Legitimate Domain)",
    "judol_fn": "False Negative (Missed Gambling)",
    "institutional_defaced_subpath": "Defaced Institutional Subpath",
}


def _curation_label(key: str) -> str:
    if get_lang() == "EN":
        return CURATION_LABEL_NAMES_EN.get(key, CURATION_LABEL_NAMES.get(key, key))
    return CURATION_LABEL_NAMES.get(key, key)

LOGO_SVG_PATH = PROJECT_ROOT / "logo-palang.in.svg"
WIB_TZ = timezone(timedelta(hours=7))


STYLE_CSS_PATH: Path = Path(__file__).resolve().parent / "style.css"



@st.cache_data(ttl="5m", max_entries=16, show_spinner=False)
def _read_text_cached(path_str: str, mtime_ns: int, file_size: int) -> str:
    """Read UTF-8 text file cached by resolved path, mtime_ns, and byte size."""
    _ = (mtime_ns, file_size)
    return Path(path_str).read_text(encoding="utf-8")


@st.cache_data(ttl="5m", max_entries=16, show_spinner=False)
def _read_json_cached(path_str: str, mtime_ns: int, file_size: int) -> dict | None:
    """Read JSON object file cached by resolved path, mtime_ns, and byte size."""
    _ = (mtime_ns, file_size)
    data = json.loads(Path(path_str).read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


@st.cache_data(ttl="5m", max_entries=16, show_spinner=False)
def _read_csv_cached(path_str: str, mtime_ns: int, file_size: int) -> pd.DataFrame:
    """Read CSV dataframe cached by resolved path, mtime_ns, and byte size."""
    _ = (mtime_ns, file_size)
    return pd.read_csv(path_str)


def _file_cache_key(path: Path) -> tuple[str, int, int]:
    st_res = path.stat()
    return (str(path.resolve()), int(st_res.st_mtime_ns), int(st_res.st_size))


def load_dashboard_css(css_path: Path | None = None) -> str:
    """Load tokenized daylight CSS from style.css (graceful empty fallback)."""
    target = Path(css_path) if css_path is not None else STYLE_CSS_PATH
    if not target.is_file():
        return ""
    return _read_text_cached(*_file_cache_key(target))



def _render_section_heading(title: str, icon: str) -> None:
    """Render a semantic section heading (h2) with aligned custom SVG icon."""
    localized = translate_ui(title)
    safe_title = re.sub(r"&amp;(?=\s)", "&", html.escape(localized))
    st.markdown(
        f'<h2 class="palang-section-h2">{render_svg_icon(icon, size=20)}'
        f"<span>{safe_title}</span></h2>",
        unsafe_allow_html=True,
    )


CUSTOM_CSS = f"<style>\n{load_dashboard_css()}\n</style>"


def _format_wib_ts(ts: str | None) -> str:
    """Format ISO-8601 UTC timestamp cleanly to WIB (UTC+7) without raw `UTC` labels."""
    raw = str(ts or "").strip()
    if not raw:
        return "-"
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(WIB_TZ).strftime("%Y-%m-%d %H:%M:%S WIB")
    except ValueError:
        return raw


def _push_flash(level: str, message: str) -> None:
    """Persist action feedback across st.rerun() and show non-blocking toast."""
    st.session_state["palang_flash"] = {
        "level": str(level),
        "message": str(message),
    }
    try:
        st.toast(str(message))
    except Exception:
        pass


def _render_flash_banner() -> None:
    """Render and consume any pending post-rerun flash confirmation banner."""
    flash = st.session_state.pop("palang_flash", None)
    if not isinstance(flash, dict):
        return
    lvl = str(flash.get("level", "info"))
    msg = str(flash.get("message", "")).strip()
    if not msg:
        return
    if lvl == "success":
        st.success(msg)
    elif lvl == "warning":
        st.warning(msg)
    elif lvl == "error":
        st.error(msg)
    else:
        st.info(msg)


def _request_navigation(
    work_mode: str,
    *,
    rs_sub_view: str | None = None,
    sandbox_domain: str | None = None,
    curate_domain: str | None = None,
    curate_label: str | None = None,
    curate_note: str | None = None,
    takedown_draft_id: str | None = None,
    flash_msg: str | None = None,
) -> None:
    """Queue a cross-tab pre-fill jump so widget keys update safely before instantiation."""
    st.session_state["palang_pending_nav"] = {
        "work_mode": work_mode,
        "rs_sub_view": rs_sub_view,
        "sandbox_domain": sandbox_domain,
        "curate_domain": curate_domain,
        "curate_label": curate_label,
        "curate_note": curate_note,
        "takedown_draft_id": takedown_draft_id,
        "flash_msg": flash_msg,
    }
    st.rerun()


def _apply_pending_navigation() -> None:
    """Consume any queued cross-tab bridge payload before widgets mount."""
    nav = st.session_state.pop("palang_pending_nav", None)
    if not isinstance(nav, dict):
        return
    if nav.get("work_mode") in (MODE_OPERATIONAL, MODE_INTEL):
        st.session_state["palang_work_mode"] = nav["work_mode"]
    if nav.get("rs_sub_view") in RADAR_SUB_VIEWS:
        st.session_state["rs_sub_view"] = nav["rs_sub_view"]
    if nav.get("sandbox_domain"):
        st.session_state["rs_sb_dom_select"] = str(nav["sandbox_domain"])
    if nav.get("curate_domain"):
        st.session_state["cf_dom_in"] = str(nav["curate_domain"])
        if nav.get("curate_label") in CURATION_LABEL_NAMES:
            st.session_state["cf_lbl_in"] = str(nav["curate_label"])
        st.session_state["cf_note_in"] = str(nav.get("curate_note") or "")
        st.session_state["palang_curate_prefill"] = True
    if nav.get("takedown_draft_id"):
        st.session_state["palang_last_created_draft_id"] = str(nav["takedown_draft_id"])
    if nav.get("flash_msg"):
        st.session_state["palang_flash"] = {
            "level": "info",
            "message": str(nav["flash_msg"]),
        }


def _apply_pending_form_clears() -> None:
    """Clear queued widget text keys safely before instantiation on rerun."""
    keys = st.session_state.pop("palang_clear_keys", None)
    if isinstance(keys, list):
        for key in keys:
            st.session_state[str(key)] = ""


def _render_login_gate() -> bool:
    """Render minimalist centered login gate when DASHBOARD_AUTH_ENABLED=true."""
    if not is_dashboard_auth_enabled():
        return True
    if st.session_state.get("palang_auth_ok"):
        return True

    _, mid, _ = st.columns([1.2, 1.6, 1.2])
    with mid:
        logo_uri = build_brand_logo_data_uri(icon_only=False, theme="light")
        if logo_uri:
            st.markdown(
                f'<img class="palang-login-logo" src="{logo_uri}" alt="PALANG.IN" />',
                unsafe_allow_html=True,
            )
        st.subheader(tr("Autentikasi Admin Dashboard PALANG.IN", "PALANG.IN Admin Dashboard Authentication"))
        if not os.environ.get("DASHBOARD_PASSWORD"):
            st.warning(
                tr(
                    "Set `DASHBOARD_PASSWORD` di `.env` untuk mengaktifkan akses login.",
                    "Set `DASHBOARD_PASSWORD` in `.env` to enable login access.",
                )
            )
        with st.form("palang_login_form", clear_on_submit=False):
            u_in = st.text_input("Username", value="", key="palang_login_user")
            p_in = st.text_input("Password", value="", type="password", key="palang_login_pass")
            submit_login = st.form_submit_button(tr("Masuk", "Sign In"), type="primary", width="stretch")
        if submit_login:
            if verify_dashboard_credentials(u_in, p_in):
                st.session_state["palang_auth_ok"] = True
                st.rerun()
            else:
                st.error(tr("Username atau password salah.", "Invalid username or password."))
    return False


def load_benchmark_bundle(
    json_path: str | Path,
    csv_path: str | Path,
) -> tuple[dict | None, pd.DataFrame | None]:
    """Load Fase 1 benchmark JSON and CSV safely with TTL/mtime caching."""
    jp = Path(json_path)
    cp = Path(csv_path)
    bm_json = _read_json_cached(*_file_cache_key(jp)) if jp.is_file() else None
    bm_csv = _read_csv_cached(*_file_cache_key(cp)) if cp.is_file() else None
    return bm_json, bm_csv


def load_weakness_audit(json_path: str | Path) -> dict | None:
    """Load weakness & drift audit JSON safely with TTL/mtime caching."""
    jp = Path(json_path)
    if not jp.is_file():
        return None
    try:
        return _read_json_cached(*_file_cache_key(jp))
    except Exception:
        return None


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
    """Load Fase 3 Graph-Denoising and Top-100 Chokepoints outputs with caching."""
    dj = Path(denoising_json)
    cj = Path(chokepoints_json)
    cc = Path(chokepoints_csv)
    gd_data = _read_json_cached(*_file_cache_key(dj)) if dj.is_file() else None
    cp_data = _read_json_cached(*_file_cache_key(cj)) if cj.is_file() else None
    cp_df = _read_csv_cached(*_file_cache_key(cc)) if cc.is_file() else None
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


def _style_plotly_fig(
    fig: go.Figure,
    *,
    title: str | None = None,
    height: int = 285,
    showlegend: bool = False,
    xaxis_title: str | None = None,
    yaxis_title: str | None = None,
    margin: dict | None = None,
) -> go.Figure:
    """Apply coherent daylight typography, subtle gridlines, and compact margins to Plotly charts."""
    layout_kw: dict = {
        "template": "plotly_white",
        "paper_bgcolor": "#FFFFFF",
        "plot_bgcolor": "#FAFDFE",
        "font": dict(
            color="#15222D",
            family="Public Sans, Segoe UI, system-ui, sans-serif",
            size=12,
        ),
        "height": int(height),
        "showlegend": bool(showlegend),
        "margin": margin or dict(l=16, r=16, t=44, b=20),
    }
    if title is not None:
        layout_kw["title"] = dict(
            text=translate_ui(title),
            font=dict(color="#15222D", size=14),
            x=0.0,
            xanchor="left",
        )
    if xaxis_title is not None:
        layout_kw["xaxis_title"] = translate_ui(xaxis_title)
    if yaxis_title is not None:
        layout_kw["yaxis_title"] = translate_ui(yaxis_title)
    fig.update_layout(**layout_kw)
    fig.update_xaxes(gridcolor="#E1E9EE", zerolinecolor="#CBD6DE", linecolor="#CBD6DE")
    fig.update_yaxes(gridcolor="#E1E9EE", zerolinecolor="#CBD6DE", linecolor="#CBD6DE")
    return fig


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
        bundle[key] = _read_json_cached(*_file_cache_key(fp)) if fp.is_file() else None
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


@st.cache_resource(max_entries=16, show_spinner=False)
def _ensure_db_initialized(
    db_path_str: str,
    seed_domains: tuple[str, ...],
    bm_json_str: str,
    bm_mtime_ns: int,
) -> bool:
    """Run whitelist seeding and initial benchmark import once per DB path & artifact version."""
    _ = bm_mtime_ns
    db = FirewallDB(db_path_str)
    db.seed_whitelist(
        list(seed_domains),
        source="seed",
        note="Seed whitelist Fase 1/2",
    )
    if bm_json_str and Path(bm_json_str).is_file():
        db.import_benchmark_json(bm_json_str)
    return True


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

    bm_json_rel = paths.get("benchmark_json", "data/processed/benchmark_results.json")
    bm_json_path = Path(bm_json_rel)
    if not bm_json_path.is_absolute():
        bm_json_path = PROJECT_ROOT / bm_json_path
    bm_mtime = int(bm_json_path.stat().st_mtime_ns) if bm_json_path.is_file() else 0

    if not db_path.exists() or db_path.stat().st_size == 0:
        _ensure_db_initialized.clear()
    _ensure_db_initialized(
        str(db_path.resolve()),
        tuple(dns_cfg.get("default_whitelist", [])),
        str(bm_json_path.resolve()) if bm_json_path.is_file() else "",
        bm_mtime,
    )
    db = FirewallDB(db_path)

    classifier = _get_cached_classifier(
        str(config_path),
        str(db_path),
        str(os.environ.get("OPENVINO_BACKEND") or dns_cfg.get("backend", "openvino_int8")),
        float(os.environ.get("RISK_THRESHOLD") or dns_cfg.get("risk_threshold", 0.89)),
    )
    return cfg, db, classifier


@st.cache_resource(max_entries=8, show_spinner="Memuat model Intel OpenVINO INT8...")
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
    try:
        db.add_curated_feedback(
            domain=norm,
            feedback_label="benign_fp",
            risk_score=0.0,
            source="dashboard_1click",
            note=note,
            protected_suffixes=getattr(classifier, "protected_suffixes", None),
        )
    except Exception:
        # Shared-cloud roots stay safely excluded from curated retraining labels.
        pass
    return norm


def _is_protected_domain(domain: str, protected_suffixes: tuple[str, ...] | list[str]) -> bool:
    norm = normalize_domain(str(domain or ""))
    if not norm:
        return False
    return any(norm == str(s).lower() or norm.endswith(f".{str(s).lower()}") for s in protected_suffixes)


def _submit_verified_judol_action(
    db: FirewallDB,
    classifier: DomainClassifierClient,
    raw_input: str,
    *,
    risk_score: float | None = None,
    source: str = "dashboard_quick_submit",
    note: str = "",
    protected_suffixes: tuple[str, ...] | list[str] | None = None,
) -> dict:
    """Validate/extract hostname and stage a verified judol candidate for HITL review (zero PII)."""
    clean_dom = extract_curation_domain(raw_input)
    eff_score = float(risk_score) if risk_score is not None else float(classifier.classify(clean_dom).risk_score)
    return db.submit_verified_judol_candidate(
        clean_dom,
        risk_score=eff_score,
        source=source,
        note=note,
        protected_suffixes=protected_suffixes,
    )


def _format_curation_submission_flash(staged: dict) -> tuple[str, str]:
    if staged.get("guardrail_flag") == "institutional_subpath_only":
        return (
            "warning",
            tr(
                f"Domain institusi `{staged['domain']}` dikunci sebagai `institutional_defaced_subpath` "
                "(`PENDING_REVIEW`, guardrail 0.97 - tidak diblokir penuh & tidak masuk label judol pelatihan).",
                f"Institutional domain `{staged['domain']}` locked as `institutional_defaced_subpath` "
                "(`PENDING_REVIEW`, 0.97 guardrail - not globally blocked and excluded from gambling training labels).",
            ),
        )
    return (
        "success",
        tr(
            f"`{staged['domain']}` diajukan ke antrean kurasi HITL (`PENDING_REVIEW`, kategori `judol_fn`). "
            "Persetujuan akhir tetap melalui reviewer di mode Intelijen & Investigasi.",
            f"`{staged['domain']}` submitted to HITL curation queue (`PENDING_REVIEW`, category `judol_fn`). "
            "Final approval remains with a reviewer under Intelligence & Investigation mode.",
        ),
    )


__all__ = [
    'annotations',
    'base64',
    'functools',
    'hmac',
    'html',
    'json',
    'os',
    're',
    'sys',
    'ET',
    'Mapping',
    'datetime',
    'timedelta',
    'timezone',
    'Path',
    'nx',
    'pd',
    'px',
    'go',
    'st',
    'PROJECT_ROOT',
    'analyze_sandbox_reports',
    'DEFAULT_CONFIG_PATH',
    'is_valid_hostname',
    'load_settings',
    'normalize_domain',
    'DomainClassifierClient',
    'SHARED_CLOUD_SUFFIXES',
    'FirewallDB',
    'extract_curation_domain',
    'detect_primary_lan_ip',
    'get_network_diagnostics',
    'run_replay',
    'generate_mock_sandbox_reports',
    'HumanApprovalRequiredError',
    'TakedownDraftAgent',
    'render_draft_email',
    'EvidenceBuilder',
    'get_lang',
    'tr',
    'translate_ui',
    'LOGO_SVG_PATH',
    'SVG_ICONS',
    'WIB_TZ',
    '_defang_url',
    '_map_dns_ruler_pct',
    '_map_visual_ruler_pct',
    '_parse_hex_rgb',
    'build_brand_logo_data_uri',
    'build_brand_logo_svg',
    'defang_evidence_markdown',
    'detect_local_ip',
    'inspect_packet_guardrails',
    'is_dashboard_auth_enabled',
    'render_block_notice_html',
    'render_svg_icon',
    'render_threshold_ruler_html',
    'render_wordmark_html',
    'verify_dashboard_credentials',
    'load_dotenv',
    'FASE1_FP_SEEDS',
    'MODE_OPERATIONAL',
    'MODE_INTEL',
    'RADAR_SUB_VIEWS',
    'SOURCE_BADGE_LABELS',
    'CURATION_LABEL_NAMES',
    'CURATION_LABEL_NAMES_EN',
    '_curation_label',
    'STYLE_CSS_PATH',
    '_read_text_cached',
    '_read_json_cached',
    '_read_csv_cached',
    '_file_cache_key',
    'load_dashboard_css',
    '_render_section_heading',
    'CUSTOM_CSS',
    '_format_wib_ts',
    '_push_flash',
    '_render_flash_banner',
    '_request_navigation',
    '_apply_pending_navigation',
    '_apply_pending_form_clears',
    '_render_login_gate',
    'load_benchmark_bundle',
    'load_weakness_audit',
    'compute_int8_highlights',
    'load_graph_intel_bundle',
    'compute_denoising_highlights',
    '_style_plotly_fig',
    '_resolve_project_file',
    'load_radar_visual_bundle',
    'compute_radar_visual_highlights',
    'filter_unwhitelisted_blocked',
    '_ensure_db_initialized',
    '_init_runtime_resources',
    '_get_cached_classifier',
    '_whitelist_domain_action',
    '_is_protected_domain',
    '_submit_verified_judol_action',
    '_format_curation_submission_flash',
]
