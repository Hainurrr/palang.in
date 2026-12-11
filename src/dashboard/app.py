"""PALANG.IN Admin Dashboard — Local AI-DNS Firewall, Intelligence & Takedown Console."""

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

LOGO_SVG_PATH = PROJECT_ROOT / "logo-palang.in.svg"
WIB_TZ = timezone(timedelta(hours=7))


def _parse_hex_rgb(color: str) -> tuple[int, int, int] | None:
    clean = color.strip().lstrip("#")
    if len(clean) == 6:
        try:
            return int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16)
        except ValueError:
            return None
    return None


@functools.lru_cache(maxsize=8)
def build_brand_logo_svg(
    svg_path_str: str = str(LOGO_SVG_PATH),
    icon_only: bool = False,
    theme: str = "light",
) -> str:
    """Adapt `logo-palang.in.svg` into a tightly cropped transparent brand SVG."""
    path = Path(svg_path_str)
    if not path.exists():
        return ""
    try:
        root = ET.fromstring(path.read_text(encoding="utf-8"))
    except ET.ParseError:
        return ""

    dark_mode = str(theme).strip().lower() == "dark"
    kept_paths: list[str] = []
    for elem in root:
        tag = elem.tag.split("}")[-1].lower()
        if tag != "path":
            continue
        d = elem.attrib.get("d", "")
        fill = elem.attrib.get("fill", "").strip()
        rgb = _parse_hex_rgb(fill)
        if not d or rgb is None:
            continue
        r, g, b = rgb
        # Drop solid white canvas and opaque counter fills (`A`/`P` holes).
        if r >= 235 and g >= 235 and b >= 235:
            continue

        if icon_only:
            xs = [float(val) for val in re.findall(r"-?\d+(?:\.\d+)?", d)[0::2]]
            if not xs or max(xs) >= 900.0:
                continue

        is_teal_accent = r < 60 and b >= 130
        if dark_mode:
            mapped_fill = "#22D3EE" if is_teal_accent else "#F8FAFC"
        else:
            mapped_fill = "#117899" if is_teal_accent else "#29394D"

        safe_d = html.escape(d, quote=True)
        kept_paths.append(f'<path fill="{mapped_fill}" fill-rule="evenodd" d="{safe_d}" />')

    if not kept_paths:
        return ""

    view_box = "220 470 632 602" if icon_only else "220 470 2320 602"
    inner = "".join(kept_paths)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{view_box}" '
        f'role="img" aria-label="PALANG.IN">{inner}</svg>'
    )


def build_brand_logo_data_uri(
    svg_path: str | Path | None = None,
    *,
    icon_only: bool = False,
    theme: str = "light",
) -> str:
    """Encode the adapted brand SVG as a base64 data URI."""
    target = str(svg_path) if svg_path is not None else str(LOGO_SVG_PATH)
    svg_text = build_brand_logo_svg(target, icon_only=icon_only, theme=theme)
    if not svg_text:
        return ""
    b64 = base64.b64encode(svg_text.encode("utf-8")).decode("ascii")
    return f"data:image/svg+xml;base64,{b64}"


STYLE_CSS_PATH: Path = Path(__file__).resolve().parent / "style.css"

SVG_ICONS: dict[str, str] = {
    "shield-check": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="m9 12 2 2 4-4"/>'
    ),
    "shield-alert": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="M12 8v4"/>'
        '<path d="M12 16h.01"/>'
    ),
    "shield-pause": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="M10 10v4"/>'
        '<path d="M14 10v4"/>'
    ),
    "lock-guard": (
        '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/>'
        '<path d="M7 11V7a5 5 0 0 1 10 0v4"/>'
    ),
    "activity": '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
    "list-check": (
        '<path d="M11 6h9"/>'
        '<path d="M11 12h9"/>'
        '<path d="M11 18h9"/>'
        '<path d="m3 6 1.5 1.5L7 5"/>'
        '<path d="m3 12 1.5 1.5L7 11"/>'
        '<path d="m3 18 1.5 1.5L7 17"/>'
    ),
    "router": (
        '<rect width="20" height="8" x="2" y="14" rx="2"/>'
        '<path d="M6.01 18H6"/>'
        '<path d="M10.01 18H10"/>'
        '<path d="M15 10v4"/>'
        '<path d="M17.84 7.17a4 4 0 0 0-5.66 0"/>'
        '<path d="M20.66 4.34a8 8 0 0 0-11.31 0"/>'
    ),
    "radar": (
        '<path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/>'
        '<path d="M4 6h.01"/>'
        '<path d="M2.29 9.62A10 10 0 1 0 21.31 8.35"/>'
        '<path d="M16.24 7.76A6 6 0 1 0 8.23 16.67"/>'
        '<path d="M12 18h.01"/>'
        '<path d="M17.99 11.66A6 6 0 0 1 15.77 16.67"/>'
        '<circle cx="12" cy="12" r="2"/>'
        '<path d="m13.41 10.59 5.66-5.66"/>'
    ),
    "network": (
        '<rect x="16" y="16" width="6" height="6" rx="1"/>'
        '<rect x="2" y="16" width="6" height="6" rx="1"/>'
        '<rect x="9" y="2" width="6" height="6" rx="1"/>'
        '<path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3"/>'
        '<path d="M12 12V8"/>'
    ),
    "file-shield": (
        '<path d="M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"/>'
        '<path d="M14 2v4a2 2 0 0 0 2 2h4"/>'
        '<path d="M12 18s4-1.8 4-5v-2.2L12 9l-4 1.8V13c0 3.2 4 5 4 5z"/>'
    ),
    "gauge": (
        '<path d="m12 14 4-4"/>'
        '<path d="M3.34 19a10 10 0 1 1 17.32 0"/>'
    ),
    "alert-triangle": (
        '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/>'
        '<path d="M12 9v4"/>'
        '<path d="M12 17h.01"/>'
    ),
}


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


def render_svg_icon(name: str, *, size: int = 16, extra_class: str = "") -> str:
    """Render a uniform 24x24 stroke inline SVG icon with no Unicode emojis."""
    paths_svg = SVG_ICONS.get(name, SVG_ICONS["activity"])
    cls = f"palang-icon {extra_class}".strip()
    px = max(10, int(size))
    return (
        f'<span class="{html.escape(cls)}" aria-hidden="true">'
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{px}" height="{px}" '
        f'viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
        f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        f"{paths_svg}"
        "</svg>"
        "</span>"
    )


def _render_section_heading(title: str, icon: str) -> None:
    """Render a semantic section heading (h2) with aligned custom SVG icon."""
    safe_title = re.sub(r"&amp;(?=\s)", "&", html.escape(title))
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


def render_wordmark_html(
    tagline: str = "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar.",
    is_alive: bool | None = None,
) -> str:
    """Render minimalist PALANG.IN header with native logo lockup wrapped in semantic h1."""
    safe_tagline = html.escape(tagline)
    status_html = ""
    if is_alive is True:
        status_html = (
            f'<div class="palang-status-pill palang-status-on">'
            f'{render_svg_icon("shield-check", size=14)}<span>Palang Aktif</span></div>'
        )
    elif is_alive is False:
        status_html = (
            f'<div class="palang-status-pill palang-status-off">'
            f'{render_svg_icon("shield-pause", size=14)}<span>DNS Standby</span></div>'
        )

    wordmark = (
        'P A L [<span class="palang-accent-a" data-accent="second-A">A</span>] N G '
        '. [<span class="palang-accent-i" data-accent="dot-I">I</span>] N'
    )
    logo_uri = build_brand_logo_data_uri(icon_only=False, theme="light")
    if logo_uri:
        brand_visual = (
            f'<h1 class="palang-brand-h1">'
            f'<img class="palang-logo-img" src="{logo_uri}" alt="PALANG.IN" />'
            f'<span class="sr-only">{wordmark}</span>'
            f"</h1>"
        )
    else:
        brand_visual = f'<h1 class="palang-brand-h1 palang-wordmark">{wordmark}</h1>'

    return (
        '<div class="palang-header">'
        '<div class="palang-brand-col">'
        f"{brand_visual}"
        f'<div class="palang-tagline">{safe_tagline}</div>'
        "</div>"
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
        f'<div class="palang-block-title">{render_svg_icon("shield-alert", size=18)}<span>Akses Dipalang oleh PALANG.IN</span></div>'
        f'<div class="palang-block-sub">{safe_sub}</div>'
        f'<span class="palang-mono-pill">domain: {safe_dom}</span>'
        f'<span class="palang-mono-pill">risk_score: {risk_score:.4f}</span>'
        f'<span class="palang-mono-pill">threshold: {threshold:.2f}</span>'
        '<span class="palang-mono-pill">dns_reply: 0.0.0.0</span>'
        "</div>"
    )


def _map_dns_ruler_pct(score: float) -> float:
    """Map [0.00..1.00] DNS risk score onto piecewise zone stops matching aligned ticks."""
    val = max(0.0, min(1.0, float(score)))
    if val <= 0.70:
        return (val / 0.70) * 40.0
    if val <= 0.89:
        return 40.0 + ((val - 0.70) / 0.19) * 24.0
    if val <= 0.97:
        return 64.0 + ((val - 0.89) / 0.08) * 20.0
    return 84.0 + ((val - 0.97) / 0.03) * 16.0


def _map_visual_ruler_pct(score: float) -> float:
    """Map [-0.50..1.00] visual cosine similarity onto piecewise stops with 0.85 at 76%."""
    val = max(-0.50, min(1.0, float(score)))
    if val <= 0.0:
        return ((val + 0.50) / 0.50) * 28.0
    if val <= 0.85:
        return 28.0 + (val / 0.85) * 48.0
    return 76.0 + ((val - 0.85) / 0.15) * 24.0


def render_threshold_ruler_html(
    score: float,
    *,
    mode: str = "dns",
    domain: str = "",
    active_threshold: float = 0.89,
    is_protected_suffix: bool = False,
    is_whitelisted: bool = False,
    blocked: bool = False,
) -> str:
    """Render an accessible numeric + piecewise-calibrated threshold ruler for 0.70/0.85/0.89/0.97."""
    val = float(score)
    safe_dom = html.escape(str(domain or "").strip())

    if mode == "visual":
        pct = _map_visual_ruler_pct(val)
        tick_000 = _map_visual_ruler_pct(0.0)
        tick_thr = _map_visual_ruler_pct(active_threshold)
        if val >= active_threshold:
            fill_cls = "palang-fill-blocked"
            badge_cls = "palang-rb-blocked"
            badge_icon = "alert-triangle"
            badge_txt = f"KLON POLIMORFIK >= {active_threshold:.2f}"
        else:
            fill_cls = "palang-fill-safe"
            badge_cls = "palang-rb-safe"
            badge_icon = "shield-check"
            badge_txt = f"VISUAL BERBEDA < {active_threshold:.2f}"

        dom_meta = f" · {safe_dom}" if safe_dom else ""
        return (
            '<div class="palang-ruler-card">'
            '<div class="palang-ruler-head">'
            '<span class="palang-ruler-score">'
            f'<span class="palang-ruler-score-num">{val:.4f}</span>'
            f'<span class="palang-ruler-score-meta">Skor Kosinus Visual · Ambang {active_threshold:.2f}{dom_meta}</span>'
            "</span>"
            + f'<span class="palang-ruler-badge {badge_cls}">{render_svg_icon(badge_icon, size=13)}<span>{html.escape(badge_txt)}</span></span>'
            + "</div>"
            + '<div class="palang-ruler-track" role="img" '
            + f'aria-label="Penggaris skor kemiripan visual {val:.4f} terhadap ambang {active_threshold:.2f}">'
            + f'<div class="palang-ruler-fill {fill_cls}" style="width: {pct:.1f}%;"></div>'
            + f'<div class="palang-ruler-tick" style="left: {tick_000:.1f}%;" title="0.00 Netral"></div>'
            + f'<div class="palang-ruler-tick" style="left: {tick_thr:.1f}%;" title="{active_threshold:.2f} Ambang Visual"></div>'
            + f'<div class="palang-ruler-marker" style="left: {pct:.1f}%;"></div>'
            + "</div>"
            + '<div class="palang-ruler-scale">'
            + '<span class="palang-ruler-lbl palang-ruler-lbl-start">-0.50</span>'
            + f'<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: {tick_000:.1f}%;">0.00 Netral</span>'
            + f'<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: {tick_thr:.1f}%;">{active_threshold:.2f} Visual</span>'
            + '<span class="palang-ruler-lbl palang-ruler-lbl-end">1.00</span>'
            + "</div>"
            + "</div>"
        )

    pct = _map_dns_ruler_pct(val)
    held_by_institutional_guardrail = bool(
        is_protected_suffix and not blocked and not is_whitelisted and val >= 0.89 and val < active_threshold
    )

    if is_whitelisted:
        fill_cls = "palang-fill-safe"
        badge_cls = "palang-rb-safe"
        badge_icon = "shield-check"
        badge_txt = f"LULUS WHITELIST (Ambang {active_threshold:.2f})"
    elif blocked:
        fill_cls = "palang-fill-blocked"
        badge_cls = "palang-rb-blocked"
        badge_icon = "shield-alert"
        badge_txt = (
            f"DIPALANG INSTITUSI >= {active_threshold:.2f}"
            if is_protected_suffix
            else f"DIPALANG >= {active_threshold:.2f}"
        )
    elif held_by_institutional_guardrail:
        fill_cls = "palang-fill-guardrail"
        badge_cls = "palang-rb-guardrail"
        badge_icon = "lock-guard"
        badge_txt = f"TERTAHAN GUARDRAIL INSTITUSI {active_threshold:.2f}"
    elif val >= 0.70:
        fill_cls = "palang-fill-near"
        badge_cls = "palang-rb-near"
        badge_icon = "activity"
        badge_txt = f"PITA ESKALASI SANDBOX 0.70-{active_threshold:.2f}"
    else:
        fill_cls = "palang-fill-safe"
        badge_cls = "palang-rb-safe"
        badge_icon = "shield-check"
        badge_txt = f"AMAN (Ambang Aktif {active_threshold:.2f})"

    suffix_note = " · Mode Guardrail Institusi (.go.id/.ac.id/.sch.id/.mil.id)" if is_protected_suffix else ""
    return (
        '<div class="palang-ruler-card">'
        '<div class="palang-ruler-head">'
        '<span class="palang-ruler-score">'
        f'<span class="palang-ruler-score-num">{val:.4f}</span>'
        f'<span class="palang-ruler-score-meta">Skor Risiko DNS · Ambang Aktif {active_threshold:.2f}{html.escape(suffix_note)}</span>'
        "</span>"
        + f'<span class="palang-ruler-badge {badge_cls}">{render_svg_icon(badge_icon, size=13)}<span>{html.escape(badge_txt)}</span></span>'
        + "</div>"
        + '<div class="palang-ruler-track" role="img" '
        + f'aria-label="Penggaris ambang keputusan: skor {val:.4f}, 0.70 sandbox pada 40%, 0.89 blokir DNS pada 64%, 0.97 guardrail institusi pada 84%">'
        + f'<div class="palang-ruler-fill {fill_cls}" style="width: {pct:.1f}%;"></div>'
        + '<div class="palang-ruler-tick" style="left: 40%;" title="0.70 Eskalasi Sandbox"></div>'
        + '<div class="palang-ruler-tick" style="left: 64%;" title="0.89 Ambang DNS Standar"></div>'
        + '<div class="palang-ruler-tick" style="left: 84%;" title="0.97 Guardrail Institusi"></div>'
        + f'<div class="palang-ruler-marker" style="left: {pct:.1f}%;"></div>'
        + "</div>"
        + '<div class="palang-ruler-scale">'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-start">0.00</span>'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: 40%;">0.70 Sandbox</span>'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: 64%;">0.89 DNS</span>'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: 84%;">0.97 Institusi</span>'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-end">1.00</span>'
        + "</div>"
        + "</div>"
    )


def _defang_url(raw_url: str) -> str:
    txt = str(raw_url or "").strip()
    txt = re.sub(r"^https://", "hxxps://", txt, flags=re.IGNORECASE)
    txt = re.sub(r"^http://", "hxxp://", txt, flags=re.IGNORECASE)
    return txt


def defang_evidence_markdown(md_text: str) -> str:
    """Replace active http(s) URLs and Markdown links with non-clickable hxxp(s) code spans."""
    text = str(md_text or "")

    def _repl_md_link(match: re.Match[str]) -> str:
        url = _defang_url(match.group(2))
        return f"`{url}`"

    # Strip `[label](https://...)` first so no active anchor tag is rendered by Markdown.
    defanged = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", _repl_md_link, text, flags=re.IGNORECASE)
    # Also defang bare `https://...` or `http://...` URLs outside backticks.
    defanged = re.sub(
        r"(?<!`)(https?://[^\s|`<>]+)(?!`)",
        lambda m: f"`{_defang_url(m.group(1))}`",
        defanged,
        flags=re.IGNORECASE,
    )
    defanged = re.sub(r"https://", "hxxps://", defanged, flags=re.IGNORECASE)
    defanged = re.sub(r"http://", "hxxp://", defanged, flags=re.IGNORECASE)
    return defanged


def inspect_packet_guardrails(
    draft: dict,
    protected_suffixes: tuple[str, ...] = ("go.id", "ac.id", "mil.id", "sch.id"),
) -> dict:
    """Inspect PII safety, institutional suffixes, bundle hash validity, and recipient readiness."""
    pkt = draft.get("packet", {})
    ev_items = pkt.get("evidence_items", []) or []
    prot = tuple(str(s).strip().lower().lstrip(".") for s in protected_suffixes if str(s).strip())
    inst_domains: list[str] = []
    for item in ev_items:
        dom = normalize_domain(str(item.get("fqdn") or ""))
        if dom and any(dom == s or dom.endswith(f".{s}") for s in prot):
            inst_domains.append(dom)

    bundle_sha = str(pkt.get("evidence_bundle_sha256") or "")
    sha_valid = bool(re.fullmatch(r"[0-9a-fA-F]{64}", bundle_sha))
    recipient = str(draft.get("recipient") or "").strip()
    recipient_is_invalid = recipient.lower().endswith(".invalid")
    is_approved = draft.get("status") == "APPROVED" and bool(draft.get("approved_by"))

    raw_blob = json.dumps(ev_items, sort_keys=True)
    zero_pii_ok = "client_ip" not in raw_blob.lower()

    return {
        "zero_pii_ok": zero_pii_ok,
        "institutional_domains": inst_domains,
        "institutional_clear": len(inst_domains) == 0,
        "sha256_valid": sha_valid,
        "recipient": recipient,
        "recipient_is_invalid": recipient_is_invalid,
        "is_approved": is_approved,
        "evidence_count": len(ev_items),
        "total_domains": int(pkt.get("total_domains", len(ev_items))),
        "unique_hash_count": int(pkt.get("unique_html_sha256_count", 0)),
    }


def detect_local_ip() -> str:
    """Detect local LAN IPv4 address for router Primary DNS guidance."""
    return detect_primary_lan_ip()


def is_dashboard_auth_enabled(env: Mapping[str, str] | None = None) -> bool:
    """Return True only when optional dashboard authentication is explicitly enabled."""
    src = os.environ if env is None else env
    val = str(src.get("DASHBOARD_AUTH_ENABLED", "false") or "").strip().lower()
    return val in {"1", "true", "yes", "on"}


def verify_dashboard_credentials(
    username: str,
    password: str,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Validate dashboard login credentials in constant time; refuse empty password."""
    src = os.environ if env is None else env
    expected_user = str(src.get("DASHBOARD_USERNAME", "admin") or "admin").strip()
    expected_pass = str(src.get("DASHBOARD_PASSWORD", "") or "")
    if not expected_pass:
        return False
    return hmac.compare_digest(str(username).strip(), expected_user) and hmac.compare_digest(
        str(password), expected_pass
    )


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
        st.subheader("Autentikasi Admin Dashboard PALANG.IN")
        if not os.environ.get("DASHBOARD_PASSWORD"):
            st.warning("Set `DASHBOARD_PASSWORD` di `.env` untuk mengaktifkan akses login.")
        with st.form("palang_login_form", clear_on_submit=False):
            u_in = st.text_input("Username", value="", key="palang_login_user")
            p_in = st.text_input("Password", value="", type="password", key="palang_login_pass")
            submit_login = st.form_submit_button("Masuk", type="primary", width="stretch")
        if submit_login:
            if verify_dashboard_credentials(u_in, p_in):
                st.session_state["palang_auth_ok"] = True
                st.rerun()
            else:
                st.error("Username atau password salah.")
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
            text=title,
            font=dict(color="#15222D", size=14),
            x=0.0,
            xanchor="left",
        )
    if xaxis_title is not None:
        layout_kw["xaxis_title"] = xaxis_title
    if yaxis_title is not None:
        layout_kw["yaxis_title"] = yaxis_title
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
            f"Domain institusi `{staged['domain']}` dikunci sebagai `institutional_defaced_subpath` "
            "(`PENDING_REVIEW`, guardrail 0.97 — tidak diblokir penuh & tidak masuk label judol pelatihan).",
        )
    return (
        "success",
        f"`{staged['domain']}` diajukan ke antrean kurasi HITL (`PENDING_REVIEW`, kategori `judol_fn`). "
        "Persetujuan akhir tetap melalui reviewer di mode Intelijen & Investigasi.",
    )


def _render_probe_result_card(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    res,
    *,
    key_prefix: str = "probe",
) -> None:
    """Render block/allow card paired cleanly with calibrated Decision Threshold Ruler."""
    brand_cfg = cfg.get("brand", {})
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    is_prot = _is_protected_domain(res.normalized_domain, prot_sufs)

    if res.blocked:
        st.markdown(
            render_block_notice_html(
                domain=res.normalized_domain,
                risk_score=res.risk_score,
                threshold=res.threshold,
                subtitle=brand_cfg.get(
                    "block_subtitle",
                    "Permintaan ke domain berisiko tinggi telah dihentikan di ujung jaringan lokal sebelum halaman dimuat.",
                ),
            ),
            unsafe_allow_html=True,
        )
    elif is_prot and not res.whitelisted and res.risk_score >= float(dns_cfg.get("risk_threshold", 0.89)):
        st.markdown(
            '<div class="palang-guardrail-notice">'
            f'<div class="palang-guardrail-title">{render_svg_icon("lock-guard", size=16)}'
            "<span>TERTAHAN GUARDRAIL INSTITUSI</span></div>"
            f'<span class="mono-domain">{html.escape(res.normalized_domain)}</span> '
            f'berada di skor <code>{res.risk_score:.4f}</code> namun dijaga di bawah ambang ketat '
            f'<code>{res.threshold:.2f}</code> agar domain resmi tidak terblokir massal.'
            "</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="palang-safe-notice">'
            f'<div class="palang-safe-title">{render_svg_icon("shield-check", size=16)}'
            f"<span>{html.escape(res.action)}</span></div>"
            f'<span class="mono-domain">{html.escape(res.normalized_domain)}</span> '
            f'· skor <code>{res.risk_score:.4f}</code> / ambang <code>{res.threshold:.2f}</code> '
            f'· <code>{res.inference_ms:.2f} ms</code>'
            "</div>",
            unsafe_allow_html=True,
        )

    st.markdown(
        render_threshold_ruler_html(
            res.risk_score,
            mode="dns",
            domain=res.normalized_domain,
            active_threshold=res.threshold,
            is_protected_suffix=is_prot,
            is_whitelisted=bool(res.whitelisted),
            blocked=bool(res.blocked),
        ),
        unsafe_allow_html=True,
    )

    act_c1, act_c2, _ = st.columns([1.55, 1.55, 1.9])
    if res.blocked:
        if act_c1.button(
            "Whitelist 1-klik Domain",
            key=f"{key_prefix}_wl_btn",
            type="primary",
            width="stretch",
            help=f"Masukkan `{res.normalized_domain}` ke whitelist aktif secara langsung.",
        ):
            _whitelist_domain_action(
                db,
                classifier,
                res.normalized_domain,
                note="Pemulihan false positive 1-klik",
            )
            st.session_state["last_probe_result"] = classifier.classify(res.normalized_domain)
            _push_flash("success", f"`{res.normalized_domain}` dimasukkan ke whitelist aktif.")
            st.rerun()
        default_lbl = "institutional_defaced_subpath" if is_prot else "benign_fp"
        default_note = f"Kandidat ulasan dari Uji Domain (skor {res.risk_score:.4f})"
    else:
        if act_c1.button(
            "Ajukan Judol Terverifikasi",
            key=f"{key_prefix}_quick_judol_btn",
            type="primary",
            width="stretch",
            help="Catat domain ini langsung ke antrean kurasi HITL (`PENDING_REVIEW`) tanpa melatih ulang model otomatis.",
        ):
            try:
                staged = _submit_verified_judol_action(
                    db,
                    classifier,
                    res.normalized_domain,
                    risk_score=res.risk_score,
                    source="dashboard_probe_1click",
                    note=f"Pengajuan cepat dari Uji Domain (skor {res.risk_score:.4f})",
                    protected_suffixes=prot_sufs,
                )
                lvl, msg = _format_curation_submission_flash(staged)
                _push_flash(lvl, msg)
                st.rerun()
            except ValueError as exc:
                st.error(f"Gagal mengajukan domain: {exc}")
        default_lbl = "institutional_defaced_subpath" if is_prot else "judol_fn"
        default_note = f"Periksa indikasi lolos dari Uji Domain (skor {res.risk_score:.4f})"

    if act_c2.button(
        "Catat ke Kurasi Offline",
        key=f"{key_prefix}_curate_bridge",
        width="stretch",
        help="Membawa domain ini ke mode Intelijen & Investigasi -> Benchmark, Kurasi & Demo (form terisi otomatis, belum disimpan sampai Anda konfirmasi).",
    ):
        _request_navigation(
            MODE_INTEL,
            curate_domain=res.normalized_domain,
            curate_label=default_lbl,
            curate_note=default_note,
            flash_msg=(
                f"Domain `{res.normalized_domain}` sudah diisi pada tab Benchmark, Kurasi & Demo "
                "-> panel Kurasi Feedback Offline. Buka tab tersebut untuk meninjau & menyimpan."
            ),
        )


def _render_live_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    stats: dict,
) -> None:
    # 1. KPI Strip (4 symmetric cards — even 2x2 grid on mobile without orphan 5th card)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric(
        "Total query",
        f"{stats['total_queries']:,}",
        delta=f"{stats['whitelist_count']:,} whitelist aktif",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
    )
    c2.metric(
        "Dipalang",
        f"{stats['blocked_count']:,}",
        delta=f"{stats['block_rate'] * 100:.1f}% blokir",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
    )
    c3.metric(
        "Cache hit",
        f"{stats['cache_hit_rate'] * 100:.1f}%",
        delta=f"{stats['avg_inference_ms']:.2f} ms AI",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
    )
    c4.metric(
        "*.pages.dev",
        f"{stats['pages_dev_total']:,}",
        delta=f"{stats['pages_dev_blocked']:,} blokir",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
    )

    # 2. Quick Domain Probe (safe read-only DNS test + Threshold Ruler)
    with st.form("manual_probe_form", clear_on_submit=False):
        f1, f2, f3 = st.columns([3.6, 1.05, 0.95], vertical_alignment="bottom")
        probe_domain = f1.text_input(
            "Uji domain cepat",
            key="probe_domain_input",
            placeholder="contoh: slotgacor88-demo.pages.dev",
            help="Memeriksa skor risiko domain secara lokal memakai AI OpenVINO INT8 tanpa membuka situs target.",
        )
        log_probe = f2.checkbox(
            "Simpan ke log",
            value=True,
            help="Catat hasil uji domain ini ke tabel log DNS lokal.",
        )
        submitted = f3.form_submit_button("Periksa", type="primary", width="stretch")

    if submitted:
        if not probe_domain.strip():
            st.warning("Masukkan nama domain terlebih dahulu (mis. `amazon.com` atau `slotgacor88-demo.pages.dev`).")
        else:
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
        _render_probe_result_card(cfg, db, classifier, last_res, key_prefix="probe")

    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    with st.expander("Catat Domain Judol Terverifikasi (Antrean Kurasi HITL)", expanded=False):
        st.caption(
            "Masukkan domain atau URL penuh (mis. `https://contoh-situs.com/promo`). Entri masuk berstatus "
            "`PENDING_REVIEW` (tanpa auto-retrain, tanpa menyimpan IP klien), dan domain institusi "
            "(`.go.id`/`.ac.id`/`.sch.id`/`.mil.id`) otomatis dikunci sebagai `institutional_defaced_subpath`."
        )
        with st.form("quick_judol_curation_form", clear_on_submit=False):
            q1, q2, q3 = st.columns([2.5, 2.0, 1.45], vertical_alignment="bottom")
            qj_in = q1.text_input(
                "Domain atau URL Judol Terverifikasi",
                placeholder="contoh: https://contoh-situs.com/promo",
                key="qj_input",
                help="Skema http/https, port, path, dan query akan dibersihkan menjadi nama domain valid.",
            )
            qj_note = q2.text_input(
                "Catatan Bukti Ringkas (opsional)",
                placeholder="Mis. tautan promosi slot terverifikasi",
                key="qj_note",
            )
            qj_sub = q3.form_submit_button(
                "Ajukan ke Antrean Kurasi",
                type="primary",
                key="qj_submit_btn",
                width="stretch",
            )
        if qj_sub:
            if not qj_in.strip():
                st.warning("Masukkan domain atau URL terlebih dahulu sebelum mengajukan ke kurasi.")
            else:
                try:
                    staged = _submit_verified_judol_action(
                        db,
                        classifier,
                        qj_in,
                        source="dashboard_quick_submit",
                        note=qj_note,
                        protected_suffixes=prot_sufs,
                    )
                    lvl, msg = _format_curation_submission_flash(staged)
                    _push_flash(lvl, msg)
                    st.session_state["palang_clear_keys"] = ["qj_input", "qj_note"]
                    st.rerun()
                except ValueError as exc:
                    st.error(
                        f"Pengajuan ditolak oleh validasi guardrail: {exc}",
                        title="Validasi guardrail kurasi",
                    )

    st.divider()

    # 3. Isolated 1-Click False-Positive Recovery + Clean Live DNS Log Table
    _render_section_heading("Log DNS & Whitelist 1-Klik", "activity")
    action_filter = (
        st.segmented_control(
            "Filter keputusan",
            ["ALL", "BLOCKED", "ALLOWED", "WHITELISTED", "ERROR"],
            default="ALL",
            selection_mode="single",
            required=True,
            key="live_action_filter_seg",
            help="Saring transaksi DNS berdasarkan keputusan firewall.",
        )
        or "ALL"
    )
    fc_search, fc_pages, fc_limit = st.columns([2.8, 1.15, 0.85], vertical_alignment="bottom")
    search_filter = fc_search.text_input(
        "Cari domain",
        type="search",
        placeholder="pages.dev, slot, amazon...",
        help="Cari potongan nama domain di log transaksi.",
    )
    pages_only = fc_pages.toggle(
        "Hanya *.pages.dev",
        value=False,
        help="Fokus hanya pada subdomain Cloudflare Pages.",
    )
    row_limit = fc_limit.selectbox("Baris", [50, 100, 200, 500], index=0)

    logs = db.get_recent_logs(
        limit=int(row_limit),
        action=action_filter,
        pages_dev_only=pages_only,
        search=search_filter,
    )

    blocked_logs = db.get_recent_logs(limit=60, action="BLOCKED", pages_dev_only=pages_only)
    unique_blocked = filter_unwhitelisted_blocked(blocked_logs, db, limit=5)

    if unique_blocked:
        # Bordered card prevents floating dataframe toolbar from overlapping row buttons.
        with st.container(border=True):
            st.markdown(
                f'<div class="palang-card-title">{render_svg_icon("shield-alert", size=17)}'
                "<span>Pemulihan Cepat Domain Terblokir (Whitelist 1-Klik)</span></div>",
                unsafe_allow_html=True,
            )
            st.caption("Klik hanya jika domain berikut terkonfirmasi aman (false\u00a0positive).")
            for idx, b_row in enumerate(unique_blocked):
                b_dom = b_row["normalized_domain"]
                col_d, col_s, col_b = st.columns([2.9, 2.0, 2.1], vertical_alignment="center")
                pd_badge = ' <span class="palang-source-badge palang-src-seed">pages.dev</span>' if b_row["is_pages_dev"] else ""
                col_d.markdown(
                    f"<span class='mono-domain'>{html.escape(b_dom)}</span>{pd_badge}",
                    unsafe_allow_html=True,
                )
                ts_wib = _format_wib_ts(b_row.get("timestamp"))
                col_s.caption(f"skor `{b_row['risk_score']:.4f}` · {b_row['qtype']} · {ts_wib}")
                if col_b.button(f"Pulihkan {b_dom}", key=f"quick_wl_{idx}_{b_dom}", width="stretch"):
                    _whitelist_domain_action(
                        db,
                        classifier,
                        b_dom,
                        note="Pemulihan false positive 1-klik",
                    )
                    _push_flash("success", f"`{b_dom}` masuk whitelist aktif.")
                    st.rerun()

    if logs:
        logs_df = pd.DataFrame(logs)
        if "timestamp" in logs_df.columns:
            logs_df["timestamp"] = logs_df["timestamp"].map(_format_wib_ts)
        if "cache_hit" in logs_df.columns:
            logs_df["cache_hit"] = logs_df["cache_hit"].map(lambda v: "Cache" if int(v or 0) == 1 else "AI CPU")
        display_cols = [
            "timestamp",
            "client_ip",
            "normalized_domain",
            "qtype",
            "action",
            "risk_score",
            "cache_hit",
            "inference_ms",
            "response_ip",
            "reason",
        ]
        logs_df = logs_df[[c for c in display_cols if c in logs_df.columns]]
        st.dataframe(
            logs_df,
            width="stretch",
            hide_index=True,
            alt=f"Tabel log transaksi DNS terkini sebanyak {len(logs_df)} baris beserta skor risiko 0.00-1.00 dan latensi",
            column_config={
                "timestamp": st.column_config.TextColumn("Waktu (WIB)", width="medium"),
                "client_ip": st.column_config.TextColumn("IP Klien", width="small"),
                "normalized_domain": st.column_config.TextColumn("Domain", width="large"),
                "qtype": st.column_config.TextColumn("Tipe", width="small"),
                "action": st.column_config.TextColumn("Keputusan", width="small"),
                "risk_score": st.column_config.NumberColumn("Skor Risiko (0-1)", format="%.4f"),
                "cache_hit": st.column_config.TextColumn("Sumber Cek", width="small"),
                "inference_ms": st.column_config.NumberColumn("Latensi (ms)", format="%.3f"),
                "response_ip": st.column_config.TextColumn("Balasan DNS", width="medium"),
                "reason": st.column_config.TextColumn("Alasan keputusan", width="medium"),
            },
        )

        allowed_candidates: list[str] = []
        seen_allowed: set[str] = set()
        for row in logs:
            if row.get("action") != "ALLOWED":
                continue
            cand = normalize_domain(str(row.get("normalized_domain") or ""))
            if not cand or cand in seen_allowed or cand in SHARED_CLOUD_SUFFIXES or not is_valid_hostname(cand):
                continue
            seen_allowed.add(cand)
            allowed_candidates.append(cand)
            if len(allowed_candidates) >= 25:
                break

        if allowed_candidates:
            ac1, ac2 = st.columns([3.0, 1.8], vertical_alignment="bottom")
            pick_allowed = ac1.selectbox(
                "Ajukan Domain Lolos dari Log ke Antrean Kurasi HITL",
                allowed_candidates,
                key="log_allowed_curate_select",
                help="Memasukkan domain berstatus ALLOWED ke antrean `PENDING_REVIEW` tanpa menyalin IP klien.",
            )
            if ac2.button(
                "Ajukan ke Kurasi (Pending Review)",
                key="log_quick_judol_btn",
                width="stretch",
            ):
                try:
                    match_row = next(
                        (r for r in logs if normalize_domain(str(r.get("normalized_domain") or "")) == pick_allowed),
                        {},
                    )
                    staged = _submit_verified_judol_action(
                        db,
                        classifier,
                        pick_allowed,
                        risk_score=float(match_row.get("risk_score", 0.0)),
                        source="dashboard_log_1click",
                        note="Diajukan 1-klik dari daftar log ALLOWED (tanpa PII)",
                        protected_suffixes=prot_sufs,
                    )
                    lvl, msg = _format_curation_submission_flash(staged)
                    _push_flash(lvl, msg)
                    st.rerun()
                except ValueError as exc:
                    st.error(f"Pengajuan gagal: {exc}")
    else:
        st.caption("Belum ada transaksi DNS tercatat — jalankan uji domain di atas atau hubungkan klien Wi-Fi.")

    # 4. Compact Daylight Telemetry
    col_left, col_right = st.columns(2)
    with col_left:
        action_df = pd.DataFrame(
            [
                {"Aksi": "Diblokir", "Jumlah": stats["blocked_count"]},
                {"Aksi": "Diizinkan", "Jumlah": stats["allowed_count"]},
                {"Aksi": "Whitelist", "Jumlah": stats["whitelisted_count"]},
                {"Aksi": "Galat", "Jumlah": stats["error_count"]},
            ]
        )
        fig_act = px.bar(
            action_df,
            x="Aksi",
            y="Jumlah",
            color="Aksi",
            color_discrete_map={
                "Diblokir": "#B91C1C",
                "Diizinkan": "#0F766E",
                "Whitelist": "#0E6B8A",
                "Galat": "#B45309",
            },
        )
        _style_plotly_fig(fig_act, title="Distribusi Keputusan DNS", height=265, xaxis_title="", yaxis_title="Query")
        st.plotly_chart(
            fig_act,
            width="stretch",
            key="live_decisions_chart",
            alt=f"Distribusi keputusan DNS: {stats['blocked_count']} diblokir, {stats['allowed_count']} diizinkan, {stats['whitelisted_count']} whitelist",
        )

    with col_right:
        ts_rows = db.get_timeseries_stats(limit=40)
        if ts_rows:
            ts_df = pd.DataFrame(ts_rows).rename(
                columns={
                    "blocked": "Diblokir",
                    "allowed": "Diizinkan",
                    "whitelisted": "Whitelist",
                }
            )
            fig_ts = px.bar(
                ts_df,
                x="minute_bucket",
                y=["Diblokir", "Diizinkan", "Whitelist"],
                color_discrete_map={
                    "Diblokir": "#B91C1C",
                    "Diizinkan": "#0F766E",
                    "Whitelist": "#0E6B8A",
                },
                labels={"value": "Query", "variable": "Status", "minute_bucket": "Waktu"},
            )
            fig_ts.update_layout(barmode="stack", legend_title_text="Status")
            _style_plotly_fig(fig_ts, title="Aktivitas per Menit", height=265, showlegend=True, xaxis_title="", yaxis_title="Query")
            st.plotly_chart(
                fig_ts,
                width="stretch",
                key="live_timeseries_chart",
                alt=f"Aktivitas query DNS per menit pada {len(ts_df)} interval waktu menurut status",
            )
        else:
            pd_df = pd.DataFrame(
                [
                    {"Status": "Diblokir", "Jumlah": stats["pages_dev_blocked"]},
                    {"Status": "Aman", "Jumlah": stats["pages_dev_allowed"]},
                    {"Status": "Whitelist", "Jumlah": stats["pages_dev_whitelisted"]},
                ]
            )
            fig_pd = px.bar(
                pd_df,
                x="Status",
                y="Jumlah",
                color="Status",
                color_discrete_sequence=["#B91C1C", "#0F766E", "#0E6B8A"],
            )
            _style_plotly_fig(fig_pd, title="Lalu-Lintas *.pages.dev", height=265, xaxis_title="", yaxis_title="Query")
            st.plotly_chart(
                fig_pd,
                width="stretch",
                key="live_pagesdev_chart",
                alt=f"Ringkasan lalu lintas pages.dev: {stats['pages_dev_blocked']} diblokir, {stats['pages_dev_allowed']} aman",
            )

    top_blocked = db.get_top_blocked_domains(limit=10, exclude_whitelisted=True)
    if top_blocked:
        top_exp = st.expander("Top 10 Domain Terblokir", expanded=False, on_change="rerun")
        if top_exp.open:
            with top_exp:
                st.caption("Domain yang sudah masuk whitelist otomatis disembunyikan dari grafik ini.")
                top_df = pd.DataFrame(top_blocked).sort_values("hit_count", ascending=True)
                fig_top = px.bar(
                    top_df,
                    x="hit_count",
                    y="normalized_domain",
                    orientation="h",
                    color="max_risk_score",
                    color_continuous_scale=["#D97706", "#B91C1C"],
                    labels={"hit_count": "Jumlah Blokir", "normalized_domain": "Domain", "max_risk_score": "Skor Maks"},
                )
                _style_plotly_fig(
                    fig_top,
                    height=max(220, 28 * len(top_df) + 50),
                    xaxis_title="Jumlah Blokir",
                    yaxis_title="",
                    margin=dict(l=12, r=12, t=20, b=16),
                )
                st.plotly_chart(
                    fig_top,
                    width="stretch",
                    key="live_top_blocked_chart",
                    alt=f"Grafik Top {len(top_df)} domain terblokir terbanyak di luar whitelist",
                )
                tb_doms = [str(row["normalized_domain"]) for row in top_blocked if row.get("normalized_domain")]
                if tb_doms:
                    td1, td2 = st.columns([2.8, 1.3], vertical_alignment="bottom")
                    del_dom = td1.selectbox(
                        "Hapus domain dari riwayat blokir Top 10",
                        tb_doms,
                        key="top_blocked_del_select",
                    )
                    with td2:
                        with st.popover("Hapus Riwayat Blokir", width="stretch"):
                            st.warning(
                                f"Hapus seluruh riwayat blokir untuk `{del_dom}`? "
                                "Aturan whitelist dan log domain lain tetap utuh.",
                                title="Konfirmasi hapus riwayat blokir",
                            )
                            if st.button(
                                "Konfirmasi Hapus Log",
                                key="top_blocked_del_confirm_btn",
                                type="primary",
                                width="stretch",
                            ):
                                removed = db.delete_dns_logs_for_domain(del_dom, action="BLOCKED")
                                _push_flash("success", f"{removed} log blokir untuk `{del_dom}` dihapus.")
                                st.rerun()


def _render_whitelist_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
) -> None:
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"])
    prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))

    _render_section_heading("Manajemen Whitelist", "list-check")
    st.caption(
        f"Domain platform bersama otomatis exact-only · Instansi {', '.join(f'`*.{s}`' for s in prot_sufs)} "
        f"memakai guardrail ketat `>= {prot_thr:.2f}`."
    )

    last_deleted = st.session_state.get("palang_last_deleted_wl")
    if isinstance(last_deleted, dict) and last_deleted.get("domain"):
        u1, u2 = st.columns([3.4, 1.3], vertical_alignment="center")
        u1.info(f"Entri `{last_deleted['domain']}` baru saja dihapus dari whitelist.")
        if u2.button("Urungkan Penghapusan", key="wl_undo_btn", type="primary", width="stretch"):
            restored = db.add_whitelist(
                domain=last_deleted["domain"],
                match_subdomains=bool(last_deleted.get("match_subdomains", 0)),
                source=str(last_deleted.get("source") or "manual"),
                note=str(last_deleted.get("note") or ""),
            )
            classifier.invalidate_cache(restored)
            classifier.refresh_whitelist()
            st.session_state.pop("palang_last_deleted_wl", None)
            _push_flash("success", f"Penghapusan dibatalkan: `{restored}` dikembalikan ke whitelist.")
            st.rerun()

    with st.form("add_whitelist_form", clear_on_submit=False):
        c1, c2, c3, c4 = st.columns([2.1, 2.0, 1.35, 1.25], vertical_alignment="bottom")
        new_dom = c1.text_input(
            "Domain untuk di-whitelist",
            placeholder="contoh: example.pages.dev",
            key="wl_new_dom_in",
            help="Masukkan domain tanpa skema http/https.",
        )
        note = c2.text_input(
            "Catatan (opsional)",
            placeholder="Alasan pemulihan / situs sah",
            key="wl_new_note_in",
            help="Catat konteks verifikasi agar mudah diaudit operator lain.",
        )
        match_sub = c3.checkbox(
            "Termasuk *.subdomain",
            value=True,
            help="Otomatis dinonaktifkan (exact-only) untuk root hosting bersama seperti pages.dev atau jimdofree.com.",
        )
        add_btn = c4.form_submit_button("Tambah ke Whitelist", type="primary", width="stretch")

    if add_btn:
        if not new_dom.strip():
            st.warning("Isi nama domain sebelum menekan Tambah ke Whitelist.")
        else:
            try:
                saved = db.add_whitelist(
                    new_dom.strip(),
                    match_subdomains=match_sub,
                    source="dashboard_manual",
                    note=note.strip(),
                )
                classifier.invalidate_cache(saved)
                classifier.refresh_whitelist()
                _push_flash("success", f"Domain `{saved}` berhasil ditambahkan ke whitelist.")
                st.session_state["palang_clear_keys"] = ["wl_new_dom_in", "wl_new_note_in"]
                st.rerun()
            except ValueError as exc:
                st.error(
                    f"Gagal menambahkan whitelist: {exc}. Gunakan format domain valid (mis. `contoh.com`).",
                    title="Domain whitelist tidak valid",
                )

    all_entries = db.get_whitelist_entries()
    flt1, flt2, flt3 = st.columns([2.0, 2.25, 0.75], vertical_alignment="bottom")
    wl_search = flt1.text_input(
        "Filter daftar whitelist",
        type="search",
        placeholder="Cari domain atau catatan whitelist...",
        key="wl_search_input",
    )
    src_filter = (
        flt2.segmented_control(
            "Filter sumber aturan",
            ["Semua", "Seed Sistem", "1-Klik", "Manual"],
            default="Semua",
            selection_mode="single",
            required=True,
            key="wl_source_filter",
            help="Pisahkan aturan dasar Seed Sistem dari pemulihan 1-Klik dan Manual.",
        )
        or "Semua"
    )
    page_size = 15

    filtered = list(all_entries)
    if wl_search.strip():
        q = wl_search.strip().lower()
        filtered = [e for e in filtered if q in e["domain"].lower() or q in str(e.get("note", "")).lower()]
    if src_filter == "Seed Sistem":
        filtered = [e for e in filtered if e.get("source") == "seed"]
    elif src_filter == "1-Klik":
        filtered = [e for e in filtered if e.get("source") == "dashboard_1click"]
    elif src_filter == "Manual":
        filtered = [e for e in filtered if e.get("source") in ("dashboard_manual", "manual")]

    total_pages = max(1, (len(filtered) + page_size - 1) // page_size)
    wl_page = int(
        flt3.number_input(
            f"Halaman (/{total_pages})",
            min_value=1,
            max_value=total_pages,
            value=1,
            step=1,
            key="wl_page_num",
        )
    )
    start_i = (wl_page - 1) * page_size
    page_entries = filtered[start_i : start_i + page_size]

    # Batch action for non-seed entries only
    non_seed = [e for e in filtered if e.get("source") != "seed"]
    bar_l, bar_r = st.columns([3.4, 1.4], vertical_alignment="center")
    bar_l.caption(f"Menampilkan {len(page_entries)} dari {len(filtered)} entri whitelist (total {len(all_entries)}).")
    if non_seed:
        with bar_r:
            with st.popover(f"Hapus Non-Seed ({len(non_seed)})", width="stretch"):
                st.warning(
                    f"Menghapus {len(non_seed)} aturan non-seed pada filter saat ini (aturan Seed Sistem tetap dilindungi).",
                    title="Konfirmasi hapus massal",
                )
                if st.button("Konfirmasi Hapus Massal", type="primary", key="wl_batch_del_confirm", width="stretch"):
                    for item in non_seed:
                        db.remove_whitelist(item["domain"])
                    classifier.refresh_whitelist()
                    _push_flash("warning", f"{len(non_seed)} entri whitelist non-seed dihapus.")
                    st.rerun()

    for entry in page_entries:
        is_seed = entry.get("source") == "seed"
        badge_cls = (
            "palang-src-seed"
            if is_seed
            else ("palang-src-1click" if entry.get("source") == "dashboard_1click" else "palang-src-manual")
        )
        src_lbl = SOURCE_BADGE_LABELS.get(str(entry.get("source") or ""), str(entry.get("source") or "Manual"))
        scope_lbl = "Mencakup subdomain" if entry["match_subdomains"] else "Hanya domain persis"
        c_dom, c_meta, c_del = st.columns([2.6, 3.4, 0.95], vertical_alignment="center")
        c_dom.markdown(
            f"<span class='palang-source-badge {badge_cls}'>{html.escape(src_lbl)}</span>"
            f"<span class='mono-domain'>{html.escape(entry['domain'])}</span>",
            unsafe_allow_html=True,
        )
        c_meta.caption(f"{scope_lbl} · {entry.get('note') or '-'}")
        with c_del:
            with st.popover("Hapus", width="stretch"):
                if is_seed:
                    st.error(
                        f"`{entry['domain']}` adalah aturan **Seed Sistem** yang melindungi "
                        "situs kritikal seperti perbankan atau portal resmi.",
                        title="Aturan seed sistem dilindungi",
                    )
                else:
                    st.warning(
                        f"Hapus `{entry['domain']}` dari whitelist?",
                        title="Konfirmasi hapus entri",
                    )
                if st.button(
                    "Konfirmasi Hapus",
                    key=f"confirm_del_wl_{entry['id']}",
                    type="primary",
                    width="stretch",
                ):
                    st.session_state["palang_last_deleted_wl"] = dict(entry)
                    db.remove_whitelist(entry["domain"])
                    classifier.refresh_whitelist()
                    _push_flash(
                        "warning",
                        f"`{entry['domain']}` dihapus dari whitelist (gunakan Urungkan Penghapusan bila tidak sengaja).",
                    )
                    st.rerun()


def _render_router_guide_tab(cfg: dict, db: FirewallDB) -> None:
    dns_cfg = cfg.get("dns_firewall", {})
    live_svc = db.get_service_status(stale_after_sec=20.0)
    prev_ip = st.session_state.get("palang_last_known_lan_ip")
    net_diag = get_network_diagnostics(previous_lan_ip=prev_ip)
    local_ip = net_diag["primary_lan_ip"]
    st.session_state["palang_last_known_lan_ip"] = local_ip

    _render_section_heading("Panduan Router DNS Lokal", "router")

    with st.container(border=True):
        st.markdown(
            f'<div class="palang-card-title">{render_svg_icon("activity", size=17)}'
            "<span>Diagnostik Jaringan &amp; Status Server Langsung</span></div>",
            unsafe_allow_html=True,
        )
        svc_lbl = (
            f"Aktif ({live_svc.get('host')}:{live_svc.get('port')})"
            if live_svc.get("is_alive")
            else f"Standby (Port {dns_cfg.get('port', 53)} / 5353)"
        )
        iface_list = ", ".join(net_diag.get("all_lan_ipv4") or [local_ip])
        st.markdown(
            '<div class="palang-inline-metrics cols-3">'
            f'<div><div class="palang-im-lbl">IPv4 LAN Server</div><div class="palang-im-val">{html.escape(local_ip)}</div></div>'
            f'<div><div class="palang-im-lbl">Listener DNS (UDP+TCP)</div><div class="palang-im-val">{html.escape(svc_lbl)}</div></div>'
            f'<div><div class="palang-im-lbl">Antarmuka Terdeteksi</div>'
            f'<div class="palang-im-val">{net_diag.get("interface_count", 1)} adaptor</div>'
            f'<div class="palang-im-sub">{html.escape(iface_list)}</div></div>'
            "</div>",
            unsafe_allow_html=True,
        )
        if net_diag.get("warnings"):
            for warn in net_diag["warnings"]:
                st.warning(warn, title="Peringatan antarmuka jaringan")
        else:
            st.caption(f"Router dapat langsung menunjuk ke IPv4 LAN tunggal `{local_ip}` sebagai Primary DNS.")

    st.markdown(
        f"""
        1. **Jalankan DNS Server (Administrator):** `scripts\\run_dns.bat` (`0.0.0.0:53`) atau `--port 5353` untuk uji non-Admin.
        2. **Atur Router (contoh TP-Link AC1200):** Isi **Primary DNS = `{local_ip}`**, kosongkan Secondary DNS, dan nonaktifkan **IPv6**.
        3. **Buka Firewall Windows:** Jalankan `scripts\\setup_firewall_port53.bat` sebagai Administrator.
        4. **Verifikasi dari Klien:**
        """
    )
    st.code(
        f"nslookup google.com {local_ip}          # Diteruskan ke {dns_cfg.get('upstream_dns', '1.1.1.1')}\n"
        f"nslookup slotgacor88-demo.pages.dev {local_ip}  # Diblokir -> 0.0.0.0",
        language="powershell",
    )
    st.caption(
        "Batasan Responsible AI: perangkat yang mengaktifkan VPN, Private DNS / DoH eksternal, "
        "atau memakai paket data seluler akan memintas DNS router lokal."
    )


def _render_benchmark_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    stats: dict,
) -> None:
    _render_section_heading("Benchmark Intel OpenVINO IR vs PyTorch CPU (Fase 1)", "gauge")
    paths = cfg.get("paths", {})
    bm_json_path = PROJECT_ROOT / paths.get("benchmark_json", "data/processed/benchmark_results.json")
    bm_csv_path = PROJECT_ROOT / paths.get("benchmark_csv", "data/processed/benchmark_results.csv")

    bm_json, bm_csv = load_benchmark_bundle(bm_json_path, bm_csv_path)
    if bm_json is not None:
        hl = compute_int8_highlights(bm_json)

        k1, k2, k3, k4 = st.columns(4)
        k1.metric(
            "Latensi CPU INT8",
            f"{hl['latency_mean_ms']:.4f} ms",
            delta=f"{hl['latency_speedup']:.2f}x vs PyTorch",
            border=True,
            height="stretch",
        )
        k2.metric(
            "Sync Throughput",
            f"{hl['sync_throughput_dom_s']:,.0f} dom/s",
            delta=f"{hl['sync_throughput_speedup']:.2f}x · Async {hl['async_throughput_dom_s']:,.0f}",
            border=True,
            height="stretch",
        )
        k3.metric(
            "Ukuran Model (INT8)",
            f"{hl['int8_disk_kb']:.1f} KB",
            delta=f"-{hl['disk_savings_pct']:.1f}% vs PyTorch",
            delta_color="inverse",
            border=True,
            height="stretch",
        )
        k4.metric(
            f"F1 pages.dev (@ {hl['calibrated_threshold']:.2f})",
            f"{hl['pages_dev_f1']:.4f}",
            delta=f"FPR {hl['pages_dev_fpr'] * 100:.2f}% · Tranco {hl['tranco_fpr'] * 100:.2f}%",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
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
                marker_color="#0E6B8A",
            )
            fig_lat.add_bar(
                name="P95 Latency (ms)",
                x=perf_df["Backend"],
                y=perf_df["P95 Latency (ms)"],
                marker_color="#D97706",
            )
            _style_plotly_fig(fig_lat, title="Latensi Single-Query CPU (b=1, ms)", height=290, showlegend=True, yaxis_title="ms")
            fig_lat.update_layout(barmode="group")
            st.plotly_chart(
                fig_lat,
                width="stretch",
                key="bm_latency_chart",
                alt="Perbandingan latensi rata-rata dan P95 CPU antar backend PyTorch dan OpenVINO",
            )

        with g2:
            fig_tp = go.Figure()
            fig_tp.add_bar(
                name="Sync Throughput (dom/s)",
                x=perf_df["Backend"],
                y=perf_df["Sync Throughput (dom/s)"],
                marker_color="#0F766E",
            )
            fig_tp.add_bar(
                name="Async Throughput (dom/s)",
                x=perf_df["Backend"],
                y=perf_df["Async Throughput (dom/s)"],
                marker_color="#0E4D64",
            )
            _style_plotly_fig(fig_tp, title="Throughput Batch CPU (b=256, dom/s)", height=290, showlegend=True, yaxis_title="dom/s")
            fig_tp.update_layout(barmode="group")
            st.plotly_chart(
                fig_tp,
                width="stretch",
                key="bm_throughput_chart",
                alt="Perbandingan throughput sync dan async batch CPU antara PyTorch dan OpenVINO INT8",
            )

        bm_tbl_exp = st.expander(
            "Ukuran Model & Tabel Evaluasi Lengkap (`benchmark_results.csv`)",
            expanded=False,
            on_change="rerun",
        )
        if bm_tbl_exp.open:
            with bm_tbl_exp:
                fig_disk = px.bar(
                    perf_df,
                    x="Backend",
                    y="Disk Size (KB)",
                    color="Backend",
                    text="Disk Size (KB)",
                    color_discrete_sequence=["#64748B", "#0E6B8A", "#D97706", "#0F766E"],
                )
                _style_plotly_fig(fig_disk, title="Ukuran Artefak Model pada Disk (KB)", height=250, yaxis_title="KB")
                st.plotly_chart(
                    fig_disk,
                    width="stretch",
                    key="bm_disk_size_chart",
                    alt="Perbandingan ukuran file model pada disk dalam kilobyte antar backend",
                )

                if bm_csv is not None and not bm_csv.empty:
                    f1_col, f2_col = st.columns(2)
                    thr_modes = sorted(bm_csv["threshold_mode"].unique().tolist())
                    sel_thr = f1_col.selectbox("Mode Threshold", thr_modes, index=0)
                    subsets = ["ALL"] + sorted(bm_csv["subset"].unique().tolist())
                    sel_sub = f2_col.selectbox("Subset Evaluasi", subsets, index=0)

                    filtered = bm_csv[bm_csv["threshold_mode"] == sel_thr]
                    if sel_sub != "ALL":
                        filtered = filtered[filtered["subset"] == sel_sub]
                    st.dataframe(
                        filtered,
                        width="stretch",
                        hide_index=True,
                        alt=f"Tabel metrik evaluasi benchmark Fase 1 untuk mode threshold {sel_thr}",
                    )

        bm_err_exp = st.expander(
            "Held-Out Sanity Probe & Error Analysis pages.dev / Tranco",
            expanded=False,
            on_change="rerun",
        )
        if bm_err_exp.open:
            with bm_err_exp:
                probe_items = bm_json.get("sanity_probe", {}).get("items", [])
                if probe_items:
                    st.markdown("**Held-Out Test Split Sanity Probe (`openvino_int8`)**")
                    st.dataframe(
                        pd.DataFrame(probe_items),
                        width="stretch",
                        hide_index=True,
                        alt="Hasil uji sanity probe openvino_int8 pada sampel domain uji terpisah",
                    )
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
                            alt="Daftar false positive pada subset subdomain pages.dev",
                        )
                tr_err = bm_json.get("tranco_error_summary", {})
                if tr_err:
                    st.markdown(
                        f"**Error Analysis Tranco** — Total FP: `{tr_err.get('fp_count')}/{tr_err.get('total_tranco_test')}`, "
                        f"Top 10k FP: `{tr_err.get('top_10k_fp_count')}` "
                        "(catatan: `jimdofree.com` & `winamp.com` sudah masuk seed whitelist exact-only)"
                    )
                    if tr_err.get("top_10k_fps"):
                        st.markdown("*Top 10k False Positives*")
                        st.dataframe(
                            pd.DataFrame(tr_err["top_10k_fps"]),
                            width="stretch",
                            hide_index=True,
                            alt="Daftar false positive dari 10 ribu domain teratas Tranco",
                        )
                    if tr_err.get("lowest_rank_fps"):
                        st.markdown("*Sampel FP Rank Terendah di Tranco*")
                        st.dataframe(
                            pd.DataFrame(tr_err["lowest_rank_fps"]),
                            width="stretch",
                            hide_index=True,
                            alt="Sampel domain Tranco peringkat populer yang memicu false positive",
                        )
    else:
        st.warning(f"File benchmark belum ditemukan di `{bm_json_path}`.")

    # Section 2: Weakness & Drift Audit
    audit_path = _resolve_project_file(
        paths.get("weakness_audit_json", "data/processed/weakness_audit.json")
    )
    audit_data = load_weakness_audit(audit_path)
    with st.expander("Audit Kelemahan & Data Drift Eksternal (weakness_audit.json)", expanded=False):
        if audit_data and audit_data.get("status") in ("ok", "partial"):
            ext_a = audit_data.get("external_dorkly_audit") or {}
            loc_a = audit_data.get("local_heldout_audit") or {}
            st.caption(
                "Konteks Lapisan Pertahanan: Recall model leksikal Dorkly (`35.33%`) mencerminkan dominasi domain "
                "stealth tanpa kata kunci judi (`77.67%` dari FN) — segmen ini ditangani oleh Radar "
                "Sandbox, Visual Embedding, dan Graph Chokepoint Takedown, bukan menaikkan blokir agresif di DNS."
            )
            a1, a2, a3, a4 = st.columns(4)
            if ext_a:
                near_b = ext_a.get("near_threshold_band_0_70_to_0_89", {})
                inst_b = ext_a.get("institutional_guardrail_separation", {})
                a1.metric(
                    "External recall (Dorkly)",
                    f"{ext_a.get('overall_recall_pct', 0):.2f}%",
                    delta="Tanpa latih ulang",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )
                a2.metric(
                    "Strict unseen recall",
                    f"{ext_a.get('strict_unseen_recall_pct', 0):.2f}%",
                    delta="Domain baru",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )
                a3.metric(
                    "Near-threshold [0.70, 0.89)",
                    f"{near_b.get('overall_count', 0):,}",
                    delta=f"Plafon Eskalasi {near_b.get('potential_escalated_recall_ceiling_pct', 0):.2f}%",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )
                a4.metric(
                    f"Guardrail institusi ({inst_b.get('threshold', 0.97):.2f})",
                    f"{inst_b.get('total_domains', 0)} domain",
                    delta=f"DNS blocked: {inst_b.get('dns_blocked_count', 0)}",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )
                st.markdown(
                    render_threshold_ruler_html(
                        0.78,
                        mode="dns",
                        domain="ilustrasi pita near-threshold [0.70, 0.89)",
                        active_threshold=0.89,
                    ),
                    unsafe_allow_html=True,
                )
            elif loc_a:
                a1.metric(
                    "Local pages.dev F1",
                    f"{loc_a.get('pages_dev', {}).get('f1', 0):.4f}",
                    delta="Ambang 0.89",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )
                a2.metric(
                    "Local pages.dev near [0.70,0.89)",
                    f"{loc_a.get('pages_dev_near_threshold_count') or 0}",
                    delta="Pita eskalasi",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )

            mat = audit_data.get("recommended_mitigation_matrix") or []
            if mat:
                st.markdown("**Matriks Mitigasi Lapisan Lanjutan & Responsible AI**")
                st.dataframe(
                    pd.DataFrame(mat),
                    width="stretch",
                    hide_index=True,
                    alt="Matriks mitigasi kelemahan model leksikal per kategori risiko dan lapisan pertahanan",
                )
        else:
            st.caption("Jalankan `python scripts/audit_weaknesses.py` untuk membuat ringkasan audit.")

    # Section 3: Offline Curated Feedback HITL (moved cleanly into Intelligence & Investigation mode)
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"])
    prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))
    expand_curate = bool(st.session_state.pop("palang_curate_prefill", False))

    with st.expander("Kurasi Feedback Offline (Human-in-the-Loop)", expanded=expand_curate):
        cur_cfg = cfg.get("curated_feedback", {})
        export_rel = cfg.get("paths", {}).get(
            "curated_feedback_export_csv",
            cur_cfg.get("export_csv", "data/processed/curated_feedback_export.csv"),
        )
        export_path = _resolve_project_file(export_rel)
        st.caption(
            f"Mode luring terkendali (`auto_retrain={bool(cur_cfg.get('auto_retrain', False))}`) · "
            f"Zero PII (tanpa client_ip) · Domain institusi (`*.go.id`/`*.ac.id` @ `>= {prot_thr:.2f}`) "
            "dijaga agar tidak dilabeli judol penuh."
        )
        with st.form("curated_feedback_stage_form", clear_on_submit=False):
            cf1, cf2, cf3 = st.columns([2.3, 1.8, 2.1], vertical_alignment="bottom")
            cf_dom = cf1.text_input(
                "Domain Kandidat Kurasi",
                placeholder="contoh: https://contoh-situs.com/promo atau domain-fn.com",
                key="cf_dom_in",
                help="Menerima domain maupun URL penuh; otomatis terisi bila memakai jembatan aksi dari log/Radar/Sandbox.",
            )
            cf_lbl = cf2.selectbox(
                "Kategori Feedback",
                list(CURATION_LABEL_NAMES.keys()),
                format_func=lambda k: CURATION_LABEL_NAMES.get(k, k),
                key="cf_lbl_in",
                help="Domain .go.id/.ac.id/.sch.id/.mil.id otomatis terkunci ke subpath institusi.",
            )
            cf_note = cf3.text_input(
                "Catatan Analis",
                placeholder="Bukti ringkas / konteks",
                key="cf_note_in",
            )
            cf_submit = st.form_submit_button("Catat ke Antrean Review", type="primary")

        if cf_submit:
            if not cf_dom.strip():
                st.warning("Isi domain kandidat kurasi terlebih dahulu.")
            else:
                try:
                    staged = db.add_curated_feedback(
                        domain=cf_dom.strip(),
                        feedback_label=cf_lbl,
                        source="dashboard_manual_curation",
                        note=cf_note.strip(),
                        protected_suffixes=prot_sufs,
                    )
                    _push_flash(
                        "success",
                        f"`{staged['domain']}` dicatat dengan status `{staged['review_status']}` "
                        f"(label: `{CURATION_LABEL_NAMES.get(staged['feedback_label'], staged['feedback_label'])}`).",
                    )
                    st.session_state["palang_clear_keys"] = ["cf_dom_in", "cf_note_in"]
                    st.rerun()
                except ValueError as exc:
                    st.error(f"Gagal mencatat kurasi: {exc}")

        fb_rows = db.get_curated_feedback()
        if fb_rows:
            fb_df = pd.DataFrame(fb_rows)
            if "feedback_label" in fb_df.columns:
                fb_df["feedback_label_display"] = fb_df["feedback_label"].map(
                    lambda v: CURATION_LABEL_NAMES.get(str(v), str(v))
                )
            if "created_at" in fb_df.columns:
                fb_df["created_at"] = fb_df["created_at"].map(_format_wib_ts)
            show_fb_cols = [
                c
                for c in (
                    "id",
                    "domain",
                    "feedback_label_display",
                    "review_status",
                    "guardrail_flag",
                    "reviewer",
                    "source",
                    "note",
                    "created_at",
                )
                if c in fb_df.columns
            ]
            st.dataframe(
                fb_df[show_fb_cols],
                width="stretch",
                hide_index=True,
                alt=f"Daftar {len(fb_df)} kandidat kurasi feedback offline berstatus human-in-the-loop",
                column_config={
                    "id": st.column_config.NumberColumn("ID", width="small"),
                    "domain": st.column_config.TextColumn("Domain", width="medium"),
                    "feedback_label_display": st.column_config.TextColumn("Kategori", width="medium"),
                    "review_status": st.column_config.TextColumn("Status Review", width="small"),
                    "guardrail_flag": st.column_config.TextColumn("Guardrail", width="small"),
                    "reviewer": st.column_config.TextColumn("Reviewer", width="small"),
                    "source": st.column_config.TextColumn("Sumber", width="small"),
                    "note": st.column_config.TextColumn("Catatan", width="medium"),
                    "created_at": st.column_config.TextColumn("Waktu (WIB)", width="medium"),
                },
            )

            pick_opts = {
                f"#{r['id']} | {r['domain']} | {CURATION_LABEL_NAMES.get(r['feedback_label'], r['feedback_label'])} ({r['review_status']})": r["id"]
                for r in fb_rows
            }
            rv1, rv2, rv3, rv4 = st.columns([2.5, 1.6, 0.95, 0.95], vertical_alignment="bottom")
            sel_fb_lbl = rv1.selectbox("Pilih Entri Kurasi", list(pick_opts.keys()), key="cf_pick_select")
            cf_rev = rv2.text_input("Nama Reviewer", placeholder="contoh: Tim Analis", key="cf_reviewer_in")
            if rv3.button("Setujui", type="primary", width="stretch", key="cf_app_btn"):
                if not cf_rev.strip():
                    st.warning("Isi Nama Reviewer sebelum menyetujui entri kurasi.")
                else:
                    try:
                        db.review_curated_feedback(pick_opts[sel_fb_lbl], approve=True, reviewer=cf_rev)
                        _push_flash("success", "Entri kurasi disetujui (APPROVED_FOR_CURATION).")
                        st.rerun()
                    except ValueError as exc:
                        st.error(f"Gagal menyetujui kurasi: {exc}")
            if rv4.button("Tolak", width="stretch", key="cf_rej_btn"):
                if not cf_rev.strip():
                    st.warning("Isi Nama Reviewer sebelum menolak entri kurasi.")
                else:
                    try:
                        db.review_curated_feedback(pick_opts[sel_fb_lbl], approve=False, reviewer=cf_rev)
                        _push_flash("warning", "Entri kurasi ditolak (REJECTED).")
                        st.rerun()
                    except ValueError as exc:
                        st.error(f"Gagal menolak kurasi: {exc}")

            if st.button("Ekspor CSV Kurasi Terverifikasi (Offline)", key="cf_export_btn"):
                exp_res = db.export_curated_feedback_csv(export_path)
                st.info(
                    f"Ekspor selesai ke `{export_rel}`: {exp_res['exported_count']} disetujui "
                    f"(judol_fn={exp_res['judol_fn_count']}, benign_fp={exp_res['benign_fp_count']}, "
                    f"institusi dilewati={exp_res['skipped_institutional_count']}, "
                    f"belum disetujui={exp_res['skipped_unapproved_count']})."
                )
        else:
            st.caption("Belum ada kandidat kurasi feedback offline.")

    # Section 4: Demo Quick Tester & 2-Step Log Reset (isolated from Pak Hendra's daily screen)
    with st.expander("Demo Quick Tester & Reset Log", expanded=False):
        st.caption(
            "Simulasi aman 1-klik untuk demonstrasi (tanpa membuka situs asli). "
            "Tombol reset dipisahkan ke mode investigasi agar tidak tersentuh saat operasional harian."
        )
        qt_presets = [
            ("amazon.com", "amazon.com"),
            ("cryptaa.pages.dev", "cryptaa.pages.dev"),
            ("slotgacor88-demo.pages.dev", "slotgacor88-demo.pages.dev"),
            ("kemkes.go.id", "kemkes.go.id"),
        ]
        qt_cols = st.columns([1.0, 1.3, 1.75, 1.05])
        for q_idx, (q_dom, q_label) in enumerate(qt_presets):
            if qt_cols[q_idx].button(q_label, key=f"demo_qt_{q_idx}", width="stretch"):
                res_q = classifier.classify(q_dom)
                st.session_state["last_demo_result"] = res_q
                db.log_dns_query(
                    client_ip="demo-quick-tester",
                    query_domain=q_dom,
                    normalized_domain=res_q.normalized_domain or q_dom,
                    qtype="A",
                    action=res_q.action,
                    reason=res_q.reason,
                    risk_score=res_q.risk_score,
                    threshold=res_q.threshold,
                    is_pages_dev=res_q.is_pages_dev,
                    cache_hit=res_q.cache_hit,
                    inference_ms=res_q.inference_ms,
                    total_ms=res_q.inference_ms,
                    response_ip="0.0.0.0" if res_q.blocked else "127.0.0.1 (demo)",
                    upstream_server="demo-quick-tester",
                    backend=res_q.backend,
                )
                _push_flash(
                    "success",
                    f"Simulasi `{res_q.normalized_domain}` dicatat sebagai `{res_q.action}` (skor `{res_q.risk_score:.4f}`).",
                )
                st.rerun()

        last_demo = st.session_state.get("last_demo_result")
        if last_demo is not None:
            st.markdown(
                render_threshold_ruler_html(
                    last_demo.risk_score,
                    mode="dns",
                    domain=last_demo.normalized_domain,
                    active_threshold=last_demo.threshold,
                    is_protected_suffix=_is_protected_domain(last_demo.normalized_domain, prot_sufs),
                    is_whitelisted=bool(last_demo.whitelisted),
                    blocked=bool(last_demo.blocked),
                ),
                unsafe_allow_html=True,
            )

        rst1, rst2 = st.columns([3.4, 1.4], vertical_alignment="center")
        rst1.caption(
            f"Saat ini tersimpan **{stats['total_queries']:,}** baris pada tabel `dns_logs` "
            "(whitelist, model, dan kurasi offline tetap utuh)."
        )
        with rst2:
            with st.popover("Reset Log Demo", width="stretch"):
                st.warning(
                    f"Hapus permanen {stats['total_queries']:,} baris log DNS? "
                    "Aturan whitelist dan data kurasi tidak akan terhapus."
                )
                if st.button("Konfirmasi Reset Log", key="demo_reset_confirm_btn", type="primary", width="stretch"):
                    deleted = db.clear_dns_logs()
                    st.session_state.pop("last_probe_result", None)
                    st.session_state.pop("last_demo_result", None)
                    _push_flash("warning", f"{deleted:,} baris log DNS dibersihkan.")
                    st.rerun()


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
            line=dict(width=1.1, color="#94A3B8"),
            hoverinfo="none",
            showlegend=False,
        )
    )

    color_map = {
        "poisoned_pivot": "#B91C1C",
        "clean_pivot": "#0E6B8A",
        "domain": "#D97706",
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
                    line=dict(width=1.2, color="#FFFFFF"),
                ),
                text=[
                    f"{node_meta[nid]['label']} ({node_meta[nid]['group']})"
                    for nid in pts
                ],
                hoverinfo="text",
            )
        )

    title_txt = (
        "Sesudah: Klaster Terpisah Bersih"
        if show_after
        else f"Sebelum: Collapse oleh {bridge_demo.get('bridge_pivot', 'ln.run')}"
    )
    _style_plotly_fig(fig, title=title_txt, height=320, showlegend=True, margin=dict(l=12, r=12, t=42, b=12))
    fig.update_layout(legend=dict(orientation="h", y=-0.05))
    fig.update_xaxes(showgrid=False, zeroline=False, showticklabels=False)
    fig.update_yaxes(showgrid=False, zeroline=False, showticklabels=False)
    return fig


def _render_chokepoints_tab(cfg: dict) -> None:
    _render_section_heading("Pemetaan Titik Cekik Bandar", "network")
    paths = cfg.get("paths", {})
    gd_path = PROJECT_ROOT / paths.get("graph_denoising_json", "data/processed/graph_denoising_summary.json")
    cp_path = PROJECT_ROOT / paths.get("chokepoints_json", "data/processed/chokepoints_summary.json")
    cp_csv_path = PROJECT_ROOT / paths.get("chokepoints_csv", "data/processed/top_chokepoints.csv")

    gd_data, cp_data, _ = load_graph_intel_bundle(gd_path, cp_path, cp_csv_path)
    if gd_data is None or cp_data is None:
        st.warning(
            "Output Graph Denoiser / Chokepoint Mapper belum tersedia. "
            "Jalankan `python -m src.graph_intel.graph_denoiser` dan "
            "`python -m src.graph_intel.chokepoint_mapper`."
        )
        return

    hl = compute_denoising_highlights(gd_data, cp_data)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric(
        "LCC Sebelum Denoising",
        f"{hl['raw_strong_lcc']:,}",
        delta=f"{hl['raw_strong_clusters']:,} klaster",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
    )
    k2.metric(
        "LCC Core Sesudah",
        f"{hl['core_lcc']:,}",
        delta=f"-{hl['lcc_reduction_core_pct']:.1f}% · {hl['core_clusters']:,} klaster",
        delta_color="inverse",
        border=True,
        height="stretch",
    )
    k3.metric(
        "Edge Beracun Disaring",
        f"{hl['removed_extended_all_edges']:,}",
        delta="Poisoned pivots disaring",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
    )
    k4.metric(
        "Cakupan Top 100 Tracker",
        f"{hl['top_k_tracker_coverage_pct']:.2f}%",
        delta=f"{hl['top_k_tracker_coverage_domains']:,} domain",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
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
            color_discrete_sequence=["#64748B", "#B91C1C", "#D97706", "#0E6B8A", "#0F766E"],
        )
        _style_plotly_fig(fig_lcc, title="Penyusutan LCC Sebelum vs Sesudah Denoising", height=300, xaxis_title="", yaxis_title="LCC")
        st.plotly_chart(
            fig_lcc,
            width="stretch",
            key="gi_lcc_chart",
            alt="Penyusutan ukuran klaster terbesar LCC melalui tahapan graph denoising",
        )

    with c_right:
        fig_clu = px.bar(
            stage_df,
            x="Tahap",
            y="Total Klaster",
            color="Tahap",
            text="Total Klaster",
            color_discrete_sequence=["#64748B", "#B91C1C", "#D97706", "#0E6B8A", "#0F766E"],
        )
        _style_plotly_fig(fig_clu, title="Pemisahan Klaster Sindikat Bersih", height=300, xaxis_title="", yaxis_title="Klaster")
        st.plotly_chart(
            fig_clu,
            width="stretch",
            key="gi_clusters_chart",
            alt="Pertambahan jumlah klaster sindikat bersih setelah penghapusan pivot beracun",
        )

    bridge_demo = gd_data.get("bridge_demo_subgraph", {})
    if bridge_demo.get("nodes"):
        st.markdown(
            f"### Simulasi Subgraf Nyata: Efek Poisoned Pivot `{bridge_demo.get('bridge_pivot')}` "
            f"({bridge_demo.get('bridge_total_domains', 0):,} domain terhubung)"
        )
        b1, b2 = st.columns(2)
        with b1:
            st.plotly_chart(
                _build_bridge_graph_fig(bridge_demo, show_after=False),
                width="stretch",
                key="gi_bridge_before",
                alt="Subgraf sebelum denoising memperlihatkan keruntuhan klaster akibat pivot beracun",
            )
        with b2:
            st.plotly_chart(
                _build_bridge_graph_fig(bridge_demo, show_after=True),
                width="stretch",
                key="gi_bridge_after",
                alt="Subgraf sesudah denoising memisahkan klaster sindikat secara bersih",
            )

    gp_exp = st.expander(
        "Audit Poisoned Pivots & Perbandingan Klaster Mentah (`SYN-1F96161981`)",
        expanded=False,
        on_change="rerun",
    )
    if gp_exp.open:
        with gp_exp:
            audit_rows = gd_data.get("poisoned_pivot_audit", [])
            if audit_rows:
                st.markdown("**Pivot Beracun yang Disaring (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`, dll.)**")
                st.dataframe(
                    pd.DataFrame(audit_rows),
                    width="stretch",
                    hide_index=True,
                    alt="Audit daftar pivot beracun yang disaring untuk mencegah super-cluster collapse",
                )
            syn_top = gd_data.get("raw_syndicates_top10", [])
            if syn_top:
                st.markdown("**Top 10 Klaster Mentah `syndicates.csv` Sebelum Pembersihan Lintas-Graf**")
                st.dataframe(
                    pd.DataFrame(syn_top),
                    width="stretch",
                    hide_index=True,
                    alt="Sepuluh klaster sindikat mentah terbesar sebelum pembersihan graf",
                )

    st.divider()
    _render_section_heading("Ranking Top 100 Chokepoints Infrastruktur Bandar", "shield-alert")

    cat_options = {
        "tracker_id (Analitik/Ad-Tech)": "tracker_id",
        "livechat_id (Operator CS)": "livechat_id",
        "IP Non-Cloudflare (Origin Server)": "non_cloudflare_ip",
        "Klaster *.pages.dev": "pages_dev_cluster",
        "Gabungan (Impact Score)": "top_overall",
    }
    sel_col1, sel_col2 = st.columns([1.8, 2.2], vertical_alignment="bottom")
    sel_label = sel_col1.selectbox(
        "Kategori Chokepoint",
        list(cat_options.keys()),
        key="gi_cat_select",
        help="Pilih jenis indikator hulu; seluruh pivot beracun telah disaring dari peringkat ini.",
    )
    cp_search = sel_col2.text_input(
        "Cari nilai chokepoint / domain sampel / ASN",
        type="search",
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
            color_continuous_scale=["#99D0DF", "#0E6B8A", "#0A3B4E"],
            labels={"domain_count": "Jumlah Domain", "chokepoint_value": "Chokepoint", "impact_score": "Skor Dampak"},
        )
        _style_plotly_fig(fig_top, title=f"Top 15 Chokepoint — {sel_label}", height=360, xaxis_title="Jumlah Domain Terhubung", yaxis_title="")
        st.plotly_chart(
            fig_top,
            width="stretch",
            key=f"gi_bar_{cat_key}",
            alt=f"Lima belas titik cekik teratas pada kategori {sel_label} berdasarkan jumlah domain terhubung",
        )

        if cat_key == "tracker_id" and "cumulative_coverage_pct" in disp_df.columns:
            fig_cov = px.line(
                disp_df,
                x="rank",
                y="cumulative_coverage_pct",
                markers=False,
            )
            fig_cov.update_traces(line_color="#0E6B8A", line_width=2.5)
            _style_plotly_fig(
                fig_cov,
                title=f"Cakupan Kumulatif Top {len(disp_df)} tracker_id ({hl['top_k_tracker_coverage_pct']:.2f}%)",
                height=280,
                xaxis_title="Peringkat tracker_id",
                yaxis_title="Cakupan Domain (%)",
            )
            st.plotly_chart(
                fig_cov,
                width="stretch",
                key="gi_tracker_cov",
                alt=f"Kurva cakupan kumulatif Top {len(disp_df)} tracker_id mencapai {hl['top_k_tracker_coverage_pct']:.2f}% domain",
            )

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
        if "primary_asn" in view_df.columns:
            has_asn = view_df["primary_asn"].map(lambda x: str(x or "").strip() not in ("", "-", "None")).any()
            if not has_asn:
                view_df = view_df.drop(columns=["primary_asn"])
        if "sample_domains" in view_df.columns:
            view_df["sample_domains"] = view_df["sample_domains"].map(
                lambda x: ", ".join(x[:4]) if isinstance(x, list) else str(x)
            )
        st.dataframe(
            view_df,
            width="stretch",
            hide_index=True,
            alt=f"Tabel Top {len(view_df)} chokepoint sindikat untuk kategori {sel_label}",
        )

        with st.expander("Buat Draf Takedown dari Chokepoint Terpilih", expanded=False):
            options_map = {
                f"#{r.get('rank')} [{r.get('category')}] {r.get('chokepoint_value')} — {r.get('domain_count')} domain": r
                for r in rows[:50]
            }
            bd1, bd2 = st.columns([2.8, 1.3], vertical_alignment="bottom")
            chosen_lbl = bd1.selectbox(
                "Pilih Chokepoint (`PENDING_REVIEW`)",
                list(options_map.keys()),
                key="gi_pick_draft",
            )
            if bd2.button(
                "Buat Draf Takedown (Pending Review)",
                type="primary",
                key="gi_create_draft_btn",
                width="stretch",
            ):
                chosen_row = options_map[chosen_lbl]
                with st.spinner("Menyusun paket bukti..."):
                    builder = EvidenceBuilder.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    max_doms = int(cfg.get("takedown_agent", {}).get("max_evidence_domains", 50))
                    pkt = builder.build_for_chokepoint(chosen_row, max_domains=max_doms)
                    agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    new_draft = agent.create_draft(
                        pkt,
                        note="Dibuat dari Syndicate Chokepoints (menunggu review manusia).",
                    )
                st.session_state["palang_last_created_draft_id"] = new_draft["draft_id"]
                _push_flash(
                    "success",
                    f"Draf `{new_draft['draft_id']}` dibuat (`{new_draft['status']}`) dan dipilih otomatis di tab Takedown Drafts.",
                )
                st.rerun()
    else:
        st.info("Tidak ada chokepoint yang cocok dengan filter pencarian.")


def _render_takedown_tab(cfg: dict) -> None:
    _render_section_heading("Draf Bukti Siap Tinjau Manusia", "file-shield")
    st.caption("Kontrol Human-in-the-Loop Ketat Aktif — persetujuan reviewer wajib sebelum kirim atau ekspor.")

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
    m1.metric("Total Draf", f"{n_total}", border=True, height="stretch")
    m2.metric("Menunggu Review", f"{n_pending}", border=True, height="stretch")
    m3.metric("Disetujui (Siap Kirim)", f"{n_approved}", border=True, height="stretch")
    m4.metric("Terkirim / Ekspor Offline", f"{n_dispatched}", border=True, height="stretch")

    paths = cfg.get("paths", {})
    cp_path = PROJECT_ROOT / paths.get("chokepoints_json", "data/processed/chokepoints_summary.json")
    with st.expander("Buat Draf Baru dari Top Chokepoints"):
        if cp_path.is_file():
            cp_data = _read_json_cached(*_file_cache_key(cp_path)) or {}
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
                        help="Pastikan alamat abuse penerima valid sebelum disetujui.",
                    )
                    create_sub = st.form_submit_button(
                        "Rangkai Bukti & Simpan Draf (PENDING_REVIEW)", type="primary"
                    )
                if create_sub:
                    with st.spinner("Menyusun paket bukti SHA-256..."):
                        builder = EvidenceBuilder.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                        max_doms = int(cfg.get("takedown_agent", {}).get("max_evidence_domains", 50))
                        pkt = builder.build_for_chokepoint(opts[pick], max_domains=max_doms)
                        created = agent.create_draft(
                            pkt,
                            recipient=custom_to.strip() or None,
                            note="Dibuat manual dari tab Takedown Drafts.",
                        )
                    st.session_state["palang_last_created_draft_id"] = created["draft_id"]
                    _push_flash("success", f"Draf `{created['draft_id']}` dibuat (`PENDING_REVIEW`).")
                    st.rerun()
        else:
            st.caption("Jalankan `chokepoint_mapper` terlebih dahulu untuk memilih target otomatis.")

    if not all_drafts:
        st.info("Belum ada draf takedown. Buat dari tab Syndicate Chokepoints atau form di atas.")
        return

    f1, f2 = st.columns([1.15, 3.25], vertical_alignment="bottom")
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
    label_keys = list(draft_labels.keys())
    default_idx = 0
    pref_did = st.session_state.get("palang_last_created_draft_id")
    if pref_did:
        for i_k, lbl_k in enumerate(label_keys):
            if draft_labels[lbl_k] == pref_did:
                default_idx = i_k
                break

    selected_lbl = f2.selectbox(
        "Pilih Draf untuk Tinjauan",
        label_keys,
        index=default_idx,
        key="td_select",
    )
    draft = agent.get_draft(draft_labels[selected_lbl])
    pkt = draft["packet"]
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    guard = inspect_packet_guardrails(draft, prot_sufs)

    # TOP DECISION & GUARDRAIL SUMMARY CARD (flat strips inside single container, above collapsible evidence)
    with st.container(border=True):
        st.markdown(
            f'<div class="palang-card-title">{render_svg_icon("lock-guard", size=17)}'
            "<span>Ringkasan Guardrail &amp; Kelayakan Bukti (Human-in-the-Loop)</span></div>",
            unsafe_allow_html=True,
        )
        pii_txt = "Lulus (0 PII)" if guard["zero_pii_ok"] else "Periksa field IP"
        inst_txt = (
            "Bersih (0 institusi)"
            if guard["institutional_clear"]
            else f"Perhatian: {len(guard['institutional_domains'])} domain .go.id/.ac.id"
        )
        hash_txt = (
            f"SHA-256 Valid · {guard['unique_hash_count']}/{guard['total_domains']} unik"
            if guard["sha256_valid"]
            else "Hash tidak lengkap"
        )
        rec_txt = f"{draft['status']} · {guard['recipient']}"
        ok_ic = render_svg_icon("shield-check", size=14)
        warn_ic = render_svg_icon("alert-triangle", size=14)

        st.markdown(
            '<div class="palang-guard-strip">'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">Privasi Zero PII</div>'
            f'<div class="palang-guard-val palang-guard-ok">{ok_ic}<span>{html.escape(pii_txt)}</span></div></div>'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">Guardrail Institusi (0.97)</div>'
            f'<div class="palang-guard-val {"palang-guard-ok" if guard["institutional_clear"] else "palang-guard-warn"}">'
            f'{ok_ic if guard["institutional_clear"] else warn_ic}<span>{html.escape(inst_txt)}</span></div></div>'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">Integritas Hash</div>'
            f'<div class="palang-guard-val palang-guard-ok">{ok_ic}<span>{html.escape(hash_txt)}</span></div></div>'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">Status & Penerima</div>'
            f'<div class="palang-guard-val {"palang-guard-warn" if guard["recipient_is_invalid"] else ""}">'
            f'{(warn_ic if guard["recipient_is_invalid"] else "")}<span>{html.escape(rec_txt)}</span></div></div>'
            "</div>"
            '<div class="palang-inline-metrics">'
            f'<div><div class="palang-im-lbl">Total Domain Bukti</div><div class="palang-im-val">{pkt["total_domains"]}</div></div>'
            f'<div><div class="palang-im-lbl">Domain *.pages.dev</div><div class="palang-im-val">{pkt["pages_dev_count"]} ({pkt["pages_dev_share_pct"]}%)</div></div>'
            f'<div><div class="palang-im-lbl">HTML SHA-256 Unik</div><div class="palang-im-val">{pkt["unique_html_sha256_count"]} ({pkt["polymorphism_ratio_pct"]}%)</div></div>'
            f'<div><div class="palang-im-lbl">Rata-rata Risk Score (0-1)</div><div class="palang-im-val">{float(pkt["avg_risk_score"]) / 100.0:.4f}</div>'
            f'<div class="palang-im-sub">Setara {pkt["avg_risk_score"]}/100 (skala paket)</div></div>'
            "</div>",
            unsafe_allow_html=True,
        )

        if guard["recipient_is_invalid"]:
            st.warning(
                f"Penerima saat ini adalah alamat placeholder `{guard['recipient']}` (`.invalid`). "
                "Ganti ke email abuse/takedown terverifikasi sebelum mengirim keluar.",
                title="Alamat penerima placeholder",
            )

        st.markdown("### Keputusan Reviewer Manusia")
        r_col1, r_col2, r_col3 = st.columns([1.4, 2.1, 2.0], vertical_alignment="bottom")
        reviewer_name = r_col1.text_input(
            "Nama Reviewer",
            placeholder="contoh: Tim Analis PALANG.IN",
            key="td_reviewer",
            help="Wajib diisi agar setiap persetujuan atau penolakan tercatat di audit log.",
        )
        review_note = r_col2.text_input(
            "Catatan Review",
            placeholder="Bukti hash & screenshot terverifikasi",
            key="td_note",
        )
        override_to = r_col3.text_input(
            "Email Penerima",
            value=draft["recipient"],
            key=f"td_to_{draft['draft_id']}",
        )

        b_app, b_rej, _ = st.columns([1.4, 1.1, 2.5])
        if b_app.button("Setujui Draf (Approve)", type="primary", width="stretch", key="td_approve_btn"):
            if not reviewer_name.strip():
                st.warning("Nama reviewer wajib diisi sebelum menyetujui draf.")
            else:
                try:
                    agent.approve_draft(
                        draft["draft_id"],
                        reviewer_name=reviewer_name.strip(),
                        review_note=review_note.strip(),
                        recipient_override=override_to.strip() or None,
                    )
                    _push_flash(
                        "success",
                        f"Draf `{draft['draft_id']}` telah DISETUJUI oleh {reviewer_name.strip()}.",
                    )
                    st.rerun()
                except ValueError as exc:
                    st.error(f"Gagal menyetujui draf: {exc}")

        if b_rej.button("Tolak Draf (Reject)", width="stretch", key="td_reject_btn"):
            if not reviewer_name.strip():
                st.warning("Nama reviewer wajib diisi sebelum menolak draf.")
            else:
                try:
                    agent.reject_draft(
                        draft["draft_id"],
                        reviewer_name=reviewer_name.strip(),
                        reason=review_note.strip() or "Ditolak oleh reviewer",
                    )
                    _push_flash("warning", f"Draf `{draft['draft_id']}` ditolak (REJECTED).")
                    st.rerun()
                except ValueError as exc:
                    st.error(f"Gagal menolak draf: {exc}")

        is_approved = guard["is_approved"]
        if not is_approved:
            st.caption(
                "Prasyarat HITL: Setujui draf di atas (`APPROVED`) terlebih dahulu untuk membuka kanal pengiriman dan unduhan final."
            )
        else:
            st.markdown("### Pengiriman Terkontrol & Ekspor Final")
            d1, d2, d3 = st.columns([1.95, 2.35, 1.2], vertical_alignment="bottom")
            channel = (
                d1.segmented_control(
                    "Kanal Pengiriman",
                    ["offline", "smtp", "gmail_draft", "webhook"],
                    default="offline",
                    selection_mode="single",
                    required=True,
                    key="td_channel",
                )
                or "offline"
            )
            confirm_hitl = d2.checkbox(
                "Saya mengonfirmasi telah meninjau bukti dan menyetujui pengiriman/ekspor ini.",
                value=False,
                key="td_confirm_hitl",
            )
            if d3.button(
                "Eksekusi Kanal",
                width="stretch",
                key="td_send_btn",
            ):
                if not confirm_hitl:
                    st.warning("Centang kotak konfirmasi peninjauan bukti sebelum menekan Eksekusi Kanal.")
                else:
                    try:
                        res = agent.send_draft(
                            draft["draft_id"],
                            channel=channel,
                            confirm_human_approval=confirm_hitl,
                        )
                        _push_flash("success", f"Eksekusi selesai! Status terbaru: `{res['status']}`.")
                        st.rerun()
                    except HumanApprovalRequiredError as exc:
                        st.error(str(exc), title="Persetujuan manusia diperlukan")
                    except Exception as exc:
                        st.error(f"Gagal eksekusi: {exc}", title="Eksekusi kanal gagal")

            dl1, dl2, dl3 = st.columns(3)
            rendered_dl = render_draft_email(
                pkt,
                recipient=draft["recipient"],
                sender=draft.get("sender", "palang-in-abuse@localhost"),
                approved_by=draft.get("approved_by"),
                approved_at=draft.get("approved_at"),
            )
            dl1.download_button(
                "Unduh Final .eml",
                data=rendered_dl["eml_bytes"],
                file_name=f"{draft['draft_id']}.eml",
                mime="message/rfc822",
                width="stretch",
            )
            dl2.download_button(
                "Unduh Laporan .md",
                data=draft["body_markdown"],
                file_name=f"{draft['draft_id']}.md",
                mime="text/markdown",
                width="stretch",
            )
            dl3.download_button(
                "Unduh Paket .json",
                data=json.dumps(draft, indent=2),
                file_name=f"{draft['draft_id']}.json",
                mime="application/json",
                width="stretch",
            )

    # COLLAPSIBLE DEFANGED EVIDENCE PANEL (below primary decision card)
    td_ev_exp = st.expander(
        "Rincian Bukti Ter-defang (Aman Diklik — Tautan Dinonaktifkan)",
        expanded=False,
        on_change="rerun",
    )
    if td_ev_exp.open:
        with td_ev_exp:
            st.caption(
                f"SHA-256 Paket: `{pkt['evidence_bundle_sha256']}` · Seluruh URL eksternal di-defang menjadi `hxxps://`."
            )
            ev_mode = (
                st.segmented_control(
                    "Format Rincian Bukti",
                    [
                        "Ringkasan Laporan (Ter-defang)",
                        "Tabel Bukti Domain",
                        "Raw RFC 5322 (.eml)",
                        "JSON Paket",
                    ],
                    default="Ringkasan Laporan (Ter-defang)",
                    selection_mode="single",
                    required=True,
                    key="td_ev_view",
                )
                or "Ringkasan Laporan (Ter-defang)"
            )
            if ev_mode == "Ringkasan Laporan (Ter-defang)":
                defanged_md = defang_evidence_markdown(draft["body_markdown"])
                with st.container(height=360):
                    st.markdown(defanged_md)
            elif ev_mode == "Tabel Bukti Domain":
                ev_items = pkt.get("evidence_items", [])
                if ev_items:
                    ev_df = pd.DataFrame(ev_items).copy()
                    if "screenshot_url" in ev_df.columns:
                        ev_df["screenshot_url"] = ev_df["screenshot_url"].map(_defang_url)
                    st.dataframe(
                        ev_df,
                        width="stretch",
                        hide_index=True,
                        alt=f"Tabel bukti ter-defang berisi {len(ev_df)} domain dalam paket {draft['draft_id']}",
                    )
            elif ev_mode == "Raw RFC 5322 (.eml)":
                rendered = render_draft_email(
                    pkt,
                    recipient=draft["recipient"],
                    sender=draft.get("sender", "palang-in-abuse@localhost"),
                    approved_by=draft.get("approved_by"),
                    approved_at=draft.get("approved_at"),
                )
                st.code(_defang_url(rendered["eml_bytes"].decode("utf-8", errors="replace")), language="text")
            else:
                st.json(pkt)

    td_audit_exp = st.expander(
        "Audit Log Takedown Agent (Human-in-the-Loop)",
        expanded=False,
        on_change="rerun",
    )
    if td_audit_exp.open:
        with td_audit_exp:
            audit = agent.get_audit_log(limit=50)
            if audit:
                st.dataframe(
                    pd.DataFrame(audit),
                    width="stretch",
                    hide_index=True,
                    alt="Jejak audit aksi persetujuan, penolakan, dan pengiriman draf takedown",
                )


def _render_radar_sandbox_tab(cfg: dict, classifier: DomainClassifierClient) -> None:
    paths = cfg.get("paths", {})
    radar_cfg = cfg.get("radar_sandbox", {})
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    bundle = load_radar_visual_bundle(cfg)
    hl = compute_radar_visual_highlights(bundle)

    _render_section_heading("Radar CertStream, Playwright Sandbox & Visual AI OpenVINO", "radar")

    if st.session_state.get("rs_sub_view") not in RADAR_SUB_VIEWS:
        st.session_state["rs_sub_view"] = RADAR_SUB_VIEWS[0]

    sub_view = st.radio(
        "Modul Investigasi",
        list(RADAR_SUB_VIEWS),
        horizontal=True,
        key="rs_sub_view",
        help="Pilih tahapan investigasi tanpa tab bertingkat.",
    )

    if sub_view == "CertStream Radar":
        cs_data = bundle.get("certstream")
        cs_thr = float(dns_cfg.get("risk_threshold", 0.89))
        m1, m2, m3, m4 = st.columns(4)
        m1.metric(
            "Domain Dipindai",
            f"{hl['cs_scored']:,}",
            delta="Sertifikat unik",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )
        m2.metric(
            "Berisiko Diblokir",
            f"{hl['cs_blocked']:,}",
            delta=f"Ambang {cs_thr:.2f}",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )
        m3.metric(
            "*.pages.dev Terpantau",
            f"{hl['cs_pages_dev_total']:,}",
            delta=f"{hl['cs_pages_dev_blocked']} diblokir",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )
        m4.metric(
            "Antrean Sandbox",
            f"{hl['cs_sandbox_queue']:,}",
            delta=f"{hl['cs_mean_ms']:.2f} ms/dom",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )

        ctl1, ctl2, ctl3 = st.columns([2.2, 1.1, 1.8], vertical_alignment="bottom")
        replay_limit = ctl1.slider(
            "Jumlah Sampel Replay",
            15,
            100,
            int(radar_cfg.get("replay_sample_count", 60)),
            5,
            key="rs_cs_limit",
            help="Banyaknya sertifikat SSL sintetis/terkurasi untuk simulasi pemindaian.",
        )
        replay_seed = int(
            ctl2.number_input(
                "Seed Sampel",
                min_value=1,
                max_value=9999,
                value=42,
                step=1,
                key="rs_cs_seed",
                help="Seed deterministik agar sampel uji ulang konsisten saat demo.",
            )
        )
        if ctl3.button("Jalankan Simulasi Replay CertStream", type="primary", width="stretch", key="rs_cs_run"):
            with st.spinner("Menjalankan simulasi replay CertStream (OpenVINO INT8)..."):
                run_replay(
                    config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                    limit=replay_limit,
                    seed=replay_seed,
                    output_path=_resolve_project_file(
                        paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json")
                    ),
                    classifier=classifier,
                )
            _read_json_cached.clear()
            _push_flash("success", f"Simulasi CertStream replay selesai ({replay_limit} domain).")
            st.rerun()

        if cs_data and cs_data.get("events"):
            transports = cs_data.get("transports", {})
            st.caption(
                f"Transport aktif: `{transports.get('preferred_transport', 'websocket-client')}` "
                f"(Python `{transports.get('python_version', '3.14')}`) · Mode laporan: `{cs_data.get('mode', 'replay')}` · "
                f"Backend skor: `{cs_data.get('backend', classifier.backend)}`"
            )
            ev_df = pd.DataFrame(cs_data["events"]).copy()
            if "is_pages_dev" in ev_df.columns:
                ev_df["Kategori Host"] = ev_df["is_pages_dev"].map(
                    lambda v: "Subdomain pages.dev" if bool(v) else "Domain Umum"
                )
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
                    color_discrete_map={"BLOCKED": "#B91C1C", "ALLOWED": "#0F766E", "WHITELISTED": "#0E6B8A"},
                )
                _style_plotly_fig(fig_act, title="Keputusan Radar CertStream (OpenVINO INT8)", height=285, xaxis_title="", yaxis_title="Jumlah")
                st.plotly_chart(
                    fig_act,
                    width="stretch",
                    key="rs_cs_act_chart",
                    alt="Distribusi keputusan pemindaian CertStream menurut status blokir, izin, dan whitelist",
                )
            with ch_r:
                fig_hist = px.histogram(
                    ev_df,
                    x="risk_score",
                    nbins=20,
                    color="Kategori Host" if "Kategori Host" in ev_df.columns else None,
                    color_discrete_map={"Subdomain pages.dev": "#D97706", "Domain Umum": "#0E6B8A"},
                )
                fig_hist.add_vline(x=float(cs_data.get("threshold", 0.89)), line_dash="dash", line_color="#B91C1C")
                fig_hist.add_vline(x=float(radar_cfg.get("sandbox_queue_near_threshold_min_score", 0.70)), line_dash="dot", line_color="#D97706")
                _style_plotly_fig(fig_hist, title="Distribusi Skor Risiko Domain CertStream", height=285, showlegend=True, xaxis_title="Skor Risiko", yaxis_title="Domain")
                st.plotly_chart(
                    fig_hist,
                    width="stretch",
                    key="rs_cs_hist_chart",
                    alt="Histogram skor risiko domain CertStream beserta garis ambang 0.70 dan 0.89",
                )

            queue_rows = cs_data.get("sandbox_queue", [])
            if queue_rows:
                st.markdown("### Antrean Domain Prioritas ke Playwright Sandbox")
                q_cols = [c for c in ["domain", "action", "risk_score", "is_pages_dev", "is_wildcard", "queue_reason", "issuer"] if c in queue_rows[0]]
                st.dataframe(
                    pd.DataFrame(queue_rows)[q_cols].head(20),
                    width="stretch",
                    hide_index=True,
                    alt="Antrean domain prioritas dari CertStream untuk inspeksi Playwright Sandbox",
                )

                # Cross-tab bridge bar: CertStream -> Sandbox or Curation (pre-fill only, no live exec)
                sb_data_check = bundle.get("sandbox") or {}
                sb_doms = {r.get("domain") for r in (sb_data_check.get("reports") or [])}
                queued_dom_list = [str(r.get("domain")) for r in queue_rows[:30] if r.get("domain")]
                if queued_dom_list:
                    br1, br2, br3 = st.columns([2.3, 1.35, 1.35], vertical_alignment="bottom")
                    pick_q = br1.selectbox("Aksi Lintas-Modul dari Antrean", queued_dom_list, key="rs_cs_bridge_dom")
                    if br2.button(
                        "Inspeksi di Sandbox",
                        key="rs_cs_to_sb_btn",
                        width="stretch",
                        help="Membuka hasil mock Sandbox terisolasi untuk domain terpilih (atau sampel mock terdekat).",
                    ):
                        target_sb = pick_q if pick_q in sb_doms else (next(iter(sb_doms)) if sb_doms else None)
                        _request_navigation(
                            MODE_INTEL,
                            rs_sub_view="Playwright Sandbox",
                            sandbox_domain=target_sb,
                            flash_msg=(
                                f"Menampilkan inspeksi mock Sandbox untuk `{target_sb}`."
                                if pick_q in sb_doms
                                else f"Sampel mock untuk `{pick_q}` belum direkam; membuka `{target_sb}` tanpa eksekusi live (`ALLOW_LIVE_SANDBOX=false`)."
                            ),
                        )
                    if br3.button(
                        "Catat ke Kurasi Offline",
                        key="rs_cs_to_curate_btn",
                        width="stretch",
                    ):
                        q_match = next((r for r in queue_rows if r.get("domain") == pick_q), {})
                        _request_navigation(
                            MODE_INTEL,
                            curate_domain=pick_q,
                            curate_label="judol_fn" if q_match.get("action") == "ALLOWED" else "benign_fp",
                            curate_note=f"Dari antrean CertStream ({q_match.get('queue_reason', '-')}, skor {q_match.get('risk_score', 0):.4f})",
                            flash_msg=f"Domain `{pick_q}` sudah diisi di tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                        )

            cs_log_exp = st.expander("Log Lengkap Event CertStream", expanded=False, on_change="rerun")
            if cs_log_exp.open:
                with cs_log_exp:
                    show_cols = [c for c in ["domain", "raw_domain", "action", "risk_score", "is_pages_dev", "whitelisted", "inference_ms", "issuer"] if c in ev_df.columns]
                    st.dataframe(
                        ev_df[show_cols],
                        width="stretch",
                        hide_index=True,
                        alt=f"Log lengkap {len(ev_df)} event penerbitan sertifikat CertStream",
                    )
        else:
            st.warning("Belum ada data `certstream_events.json`. Klik tombol simulasi di atas untuk membuatnya.")

    elif sub_view == "Playwright Sandbox":
        sb_data = bundle.get("sandbox")
        s1, s2, s3, s4 = st.columns(4)
        s1.metric("Halaman Dianalisis", f"{hl['sb_analyzed']}", border=True, height="stretch")
        s2.metric("HTML SHA-256 Unik", f"{hl['sb_unique_sha']} / {hl['sb_analyzed']}", border=True, height="stretch")
        s3.metric("Domain Stealth Terdeteksi", f"{hl['sb_stealth']}", border=True, height="stretch")
        s4.metric(
            "Batas Keamanan Sandbox",
            f"{int(radar_cfg.get('playwright_timeout_ms', 15000)) // 1000}s / {radar_cfg.get('max_redirects', 10)} hop",
            border=True,
            height="stretch",
        )

        sb_c1, sb_c2 = st.columns([3.2, 1.4], vertical_alignment="center")
        sb_c1.caption("Mode Mock · `ALLOW_LIVE_SANDBOX=false` · Timeout `15s` · Max `10` hop.")
        if sb_c2.button("Regenerasi Sampel Mock Sandbox", width="stretch", key="rs_sb_regen"):
            with st.spinner("Membuat ulang sampel laporan & tangkapan layar mock Sandbox..."):
                generate_mock_sandbox_reports(
                    config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                    output_dir=_resolve_project_file(paths.get("radar_output_dir", "data/processed/radar_sandbox")),
                    output_json=_resolve_project_file(paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json")),
                    classifier=classifier,
                )
            _read_json_cached.clear()
            _push_flash("success", "Laporan & screenshot mock Playwright Sandbox diperbarui.")
            st.rerun()

        if sb_data and sb_data.get("reports"):
            reports = sb_data["reports"]
            dom_options = [r["domain"] for r in reports]
            sel_dom = st.selectbox("Inspeksi Hasil Sandbox Domain", dom_options, key="rs_sb_dom_select")
            rep = next((r for r in reports if r["domain"] == sel_dom), reports[0])

            left_col, right_col = st.columns([1.45, 1.15])
            with left_col:
                lex_score = float(rep.get("lexical_risk_score", 0))
                lex_thr = float(rep.get("lexical_threshold", 0.89))
                if rep.get("is_stealth_domain"):
                    st.error(
                        f"Skor nama leksikal rendah (`{lex_score:.4f} < {lex_thr:.2f}`), "
                        f"namun muatan & redirect berisiko (`stealth_score={rep.get('stealth_score', 0):.2f}`).",
                        title="Domain stealth terdeteksi",
                    )
                elif rep.get("is_suspicious_content"):
                    st.warning(
                        f"Skor leksikal `{lex_score:.4f}`, `stealth_score={rep.get('stealth_score', 0):.2f}`.",
                        title="Halaman judol terkonfirmasi",
                    )
                else:
                    st.success(
                        f"Skor leksikal `{lex_score:.4f}` di bawah ambang risiko.",
                        title="Halaman bersih / non-judol",
                    )

                st.markdown(
                    render_threshold_ruler_html(
                        lex_score,
                        mode="dns",
                        domain=rep.get("domain", ""),
                        active_threshold=lex_thr,
                        is_protected_suffix=_is_protected_domain(rep.get("domain", ""), prot_sufs),
                        blocked=lex_score >= lex_thr,
                    ),
                    unsafe_allow_html=True,
                )

                kv_items = [
                    ("domain", rep.get("domain") or "-"),
                    ("final_url", _defang_url(str(rep.get("final_url") or "-"))),
                    ("html_sha256", rep.get("html_sha256") or "-"),
                    ("favicon_mmh3", str(rep.get("favicon_mmh3") or "-")),
                    ("redirect_hops", f"{rep.get('redirect_hops', 0)} (batas {rep.get('max_redirects', 10)})"),
                    ("tracker_ids", ", ".join(rep.get("tracker_ids") or ["-"])),
                    ("livechat_ids", ", ".join(rep.get("livechat_ids") or ["-"])),
                    ("chokepoints", ", ".join(rep.get("chokepoint_matches") or ["-"])),
                    ("cta_hosts", ", ".join(rep.get("cta_hosts") or ["-"])),
                    ("stealth_reasons", ", ".join(rep.get("stealth_reasons") or ["-"])),
                ]
                kv_rows_html = "".join(
                    f'<div class="palang-kv-row"><div class="palang-kv-key">{html.escape(k)}</div>'
                    f'<div class="palang-kv-val">{html.escape(str(v))}</div></div>'
                    for k, v in kv_items
                )
                st.markdown(f'<div class="palang-kv-card">{kv_rows_html}</div>', unsafe_allow_html=True)

                # Bridge buttons from Sandbox -> Curation or Takedown
                sb_br1, sb_br2 = st.columns([1.3, 1.8])
                if sb_br1.button("Catat ke Kurasi Offline", key="rs_sb_to_curate", width="stretch"):
                    lbl = "judol_fn" if (rep.get("is_stealth_domain") or rep.get("is_suspicious_content")) else "benign_fp"
                    _request_navigation(
                        MODE_INTEL,
                        curate_domain=rep.get("domain"),
                        curate_label=lbl,
                        curate_note=f"Temuan Sandbox: stealth={rep.get('stealth_score', 0):.2f}, sha256={str(rep.get('html_sha256', ''))[:12]}",
                        flash_msg=f"Domain `{rep.get('domain')}` sudah diisi pada tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                    )
                if sb_br2.button("Siapkan Draf Takedown (Pending Review)", key="rs_sb_to_td", width="stretch"):
                    agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    drafts_cur = agent.list_drafts()
                    matched = next(
                        (
                            d["draft_id"]
                            for d in drafts_cur
                            if any(str(ch) in str(d.get("packet", {}).get("target_value", "")) for ch in (rep.get("chokepoint_matches") or []))
                        ),
                        drafts_cur[0]["draft_id"] if drafts_cur else None,
                    )
                    _request_navigation(
                        MODE_INTEL,
                        takedown_draft_id=matched,
                        flash_msg=(
                            f"Buka tab Takedown Drafts untuk meninjau paket `{matched}` (tidak otomatis disetujui/dikirim)."
                            if matched
                            else "Buka tab Syndicate Chokepoints atau Takedown Drafts untuk membuat draf baru."
                        ),
                    )

                chain = rep.get("redirect_chain") or []
                if chain:
                    st.markdown("**Rantai Redirect AMP / CTA (Ter-defang):**")
                    for idx_hop, hop in enumerate(chain, start=1):
                        st.caption(
                            f"{idx_hop}. [{hop.get('status')}] `{_defang_url(hop.get('from_url', ''))}` -> `{_defang_url(hop.get('to_url', ''))}`"
                        )
            with right_col:
                shot_rel = rep.get("screenshot_path")
                shot_abs = _resolve_project_file(shot_rel) if shot_rel else None
                if shot_abs is not None and shot_abs.exists():
                    st.image(
                        str(shot_abs),
                        caption=f"Tangkapan Layar Sandbox: {rep.get('domain')} ({rep.get('template_group', '-')})",
                        width="stretch",
                        alt=f"Tangkapan layar mock Playwright Sandbox untuk {rep.get('domain')} grup template {rep.get('template_group', '-')}",
                    )
                else:
                    st.caption("Screenshot lokal tidak ditemukan untuk domain ini.")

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
            st.dataframe(
                sb_tbl,
                width="stretch",
                hide_index=True,
                alt=f"Ringkasan {len(sb_tbl)} laporan analisis Playwright Sandbox beserta skor stealth dan hash HTML",
            )
        else:
            st.warning("Belum ada data `sandbox_reports.json`. Jalankan generator mock di atas.")

    else:
        vis_data = bundle.get("visual")
        vis_backend_labels = {
            "openvino_visual_fp16": "OpenVINO FP16",
            "openvino_visual_fp32": "OpenVINO FP32",
            "numpy_fallback": "Fallback NumPy",
        }
        vis_thr = float((vis_data or {}).get("threshold", 0.85))
        v1, v2, v3, v4 = st.columns(4)
        v1.metric(
            "Backend Visual",
            vis_backend_labels.get(hl["vis_backend"], hl["vis_backend"]),
            delta="CPU lokal",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )
        v2.metric(
            "Mean Latency CPU",
            f"{hl['vis_mean_ms']:.3f} ms",
            delta="OpenVINO IR",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )
        v3.metric(
            "Pasangan Polimorfik",
            f"{hl['vis_poly_pairs']}",
            delta="Hash beda, visual identik",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )
        v4.metric(
            "Klaster Visual",
            f"{hl['vis_clusters']}",
            delta=f"Ambang {vis_thr:.2f}",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
        )

        if hl["vis_same_min"] is not None and hl["vis_benign_max"] is not None:
            st.caption(
                f"Separasi Kosinus: pasangan template sama min **`{hl['vis_same_min']:.4f}`** vs "
                f"judol-vs-sah maks **`{hl['vis_benign_max']:.4f}`** (ambang visual `{(vis_data or {}).get('threshold', 0.85):.2f}`)."
            )

        if st.button("Re-analisis Embedding Visual OpenVINO", key="rs_vis_rerun"):
            sb_file = _resolve_project_file(paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json"))
            if sb_file.exists():
                with st.spinner("Menghitung ulang embedding visual OpenVINO FP16..."):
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
                _read_json_cached.clear()
                _push_flash("success", "Analisis embedding visual OpenVINO diperbarui.")
                st.rerun()

        if vis_data and vis_data.get("domains") and vis_data.get("similarity_matrix"):
            doms = vis_data["domains"]
            sim_mat = vis_data["similarity_matrix"]
            thr_val = float(vis_data.get("threshold", 0.85))
            # Calibrate heatmap stop directly on 0.85 (`(-0.5..1.0)` span -> normalized 0.90)
            fig_hm = go.Figure(
                data=go.Heatmap(
                    z=sim_mat,
                    x=doms,
                    y=doms,
                    zmin=-0.5,
                    zmax=1.0,
                    colorscale=[
                        [0.0, "#F1F6F8"],
                        [0.45, "#D9E8EE"],
                        [0.899, "#94C3D4"],
                        [0.90, "#D97706"],
                        [1.0, "#B91C1C"],
                    ],
                    text=[[f"{v:.2f}" for v in row] for row in sim_mat],
                    texttemplate="%{text}",
                    hovertemplate="%{y} vs %{x}<br>Cosine Similarity: %{z:.4f}<extra></extra>",
                )
            )
            _style_plotly_fig(
                fig_hm,
                title=f"Matriks Cosine Similarity Visual AI (Ambang >= {thr_val:.2f})",
                height=480,
                margin=dict(l=24, r=24, t=48, b=115),
            )
            fig_hm.update_xaxes(tickangle=-32, automargin=True)
            fig_hm.update_yaxes(automargin=True)
            st.plotly_chart(
                fig_hm,
                width="stretch",
                key="rs_vis_heatmap",
                alt=f"Matriks heatmap kemiripan kosinus visual OpenVINO untuk {len(doms)} domain terhadap ambang {thr_val:.2f}",
            )

            st.markdown("### Komparator Screenshot Polimorfik Side-by-Side")
            items_list = vis_data.get("items", [])
            items_by_dom = {item["domain"]: item for item in items_list}
            default_b_idx = 3 if len(doms) > 3 else min(1, len(doms) - 1)
            cmp1, cmp2 = st.columns(2, vertical_alignment="bottom")
            dom_a = cmp1.selectbox("Domain A", doms, index=0, key="rs_vis_dom_a")
            dom_b = cmp2.selectbox("Domain B", doms, index=default_b_idx, key="rs_vis_dom_b")

            idx_a = doms.index(dom_a)
            idx_b = doms.index(dom_b)
            pair_sim = float(sim_mat[idx_a][idx_b])
            item_a = items_by_dom[dom_a]
            item_b = items_by_dom[dom_b]
            same_hash = item_a["html_sha256"] == item_b["html_sha256"]

            if dom_a != dom_b and not same_hash and pair_sim >= thr_val:
                st.error(
                    f"Cosine Similarity = **`{pair_sim:.4f}`** (>= `{thr_val:.2f}`) "
                    f"meskipun `html_sha256` berbeda 100%! "
                    f"({'Memuat domain Stealth!' if (item_a.get('is_stealth_domain') or item_b.get('is_stealth_domain')) else 'Klon template sindikat'})",
                    title="Polimorfik terdeteksi",
                )
            elif pair_sim >= thr_val:
                st.info(f"Cosine Similarity = **`{pair_sim:.4f}`** (visual serupa).")
            else:
                st.success(f"Cosine Similarity = **`{pair_sim:.4f}`** (tampilan visual berbeda di bawah ambang `{thr_val:.2f}`).")

            st.markdown(
                render_threshold_ruler_html(
                    pair_sim,
                    mode="visual",
                    domain=f"{dom_a} vs {dom_b}",
                    active_threshold=thr_val,
                ),
                unsafe_allow_html=True,
            )

            img_c1, img_c2 = st.columns(2)
            with img_c1:
                st.caption(
                    f"**{dom_a}** · `sha256: {item_a['html_sha256'][:16]}...` · `stealth={item_a['is_stealth_domain']}`"
                )
                pa = _resolve_project_file(item_a["screenshot_path"]) if item_a.get("screenshot_path") else None
                if pa and pa.exists():
                    st.image(
                        str(pa),
                        width="stretch",
                        alt=f"Screenshot perbandingan sisi kiri untuk {dom_a} (stealth={item_a['is_stealth_domain']})",
                    )
                if st.button(f"Catat `{dom_a}` ke Kurasi", key="rs_vis_cur_a", width="stretch"):
                    _request_navigation(
                        MODE_INTEL,
                        curate_domain=dom_a,
                        curate_label="judol_fn" if item_a.get("is_stealth_domain") else "benign_fp",
                        curate_note=f"Perbandingan Visual AI vs {dom_b} (cosine {pair_sim:.4f})",
                        flash_msg=f"Domain `{dom_a}` sudah diisi di tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                    )
            with img_c2:
                st.caption(
                    f"**{dom_b}** · `sha256: {item_b['html_sha256'][:16]}...` · `stealth={item_b['is_stealth_domain']}`"
                )
                pb = _resolve_project_file(item_b["screenshot_path"]) if item_b.get("screenshot_path") else None
                if pb and pb.exists():
                    st.image(
                        str(pb),
                        width="stretch",
                        alt=f"Screenshot perbandingan sisi kanan untuk {dom_b} (stealth={item_b['is_stealth_domain']})",
                    )
                if st.button(f"Catat `{dom_b}` ke Kurasi", key="rs_vis_cur_b", width="stretch"):
                    _request_navigation(
                        MODE_INTEL,
                        curate_domain=dom_b,
                        curate_label="judol_fn" if item_b.get("is_stealth_domain") else "benign_fp",
                        curate_note=f"Perbandingan Visual AI vs {dom_a} (cosine {pair_sim:.4f})",
                        flash_msg=f"Domain `{dom_b}` sudah diisi di tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                    )

            if vis_data.get("visual_clusters"):
                st.markdown("### Klaster Visual Polimorfik Terdeteksi")
                st.dataframe(
                    pd.DataFrame(vis_data["visual_clusters"]),
                    width="stretch",
                    hide_index=True,
                    alt="Daftar klaster situs polimorfik hasil pengelompokan embedding visual OpenVINO",
                )

            bench = vis_data.get("benchmark") or {}
            if bench.get("results"):
                vis_bench_exp = st.expander(
                    "Benchmark CPU Visual Embedding (OpenVINO FP32/FP16 vs PyTorch)",
                    expanded=False,
                    on_change="rerun",
                )
                if vis_bench_exp.open:
                    with vis_bench_exp:
                        st.dataframe(
                            pd.DataFrame(bench["results"]),
                            width="stretch",
                            hide_index=True,
                            alt="Hasil benchmark latensi dan ukuran visual embedding antara OpenVINO dan PyTorch",
                        )
        else:
            st.warning("Belum ada ringkasan `visual_similarity_summary.json`.")


def main() -> None:
    page_icon = build_brand_logo_data_uri(icon_only=True, theme="light") or None
    st.set_page_config(
        page_title="PALANG.IN — Local AI-DNS Firewall",
        page_icon=page_icon,
        layout="wide",
        initial_sidebar_state="auto",
    )
    st.markdown(f"<style>\n{load_dashboard_css()}\n</style>", unsafe_allow_html=True)
    if load_dotenv is not None:
        load_dotenv()
    if not _render_login_gate():
        st.stop()

    _apply_pending_navigation()
    _apply_pending_form_clears()

    cfg, db, classifier = _init_runtime_resources()
    dns_cfg = cfg.get("dns_firewall", {})
    brand_cfg = cfg.get("brand", {})
    svc_status = db.get_service_status(stale_after_sec=20.0)
    stats = db.get_summary_stats()

    if st.session_state.get("palang_work_mode") not in (MODE_OPERATIONAL, MODE_INTEL):
        st.session_state["palang_work_mode"] = MODE_OPERATIONAL

    # Committed Deep Petroleum-Teal Navigation Rail
    with st.sidebar:
        work_mode = st.radio(
            "Mode Tugas",
            [MODE_OPERATIONAL, MODE_INTEL],
            key="palang_work_mode",
            help=(
                "Operasional Harian: pantau log DNS, pulihkan false positive, & atur router. "
                "Intelijen & Investigasi: Radar Sandbox, Chokepoints, Takedown Drafts, Benchmark, & Demo."
            ),
        )

        if svc_status.get("is_alive"):
            bind_lbl = f"{html.escape(str(svc_status.get('host')))}:{svc_status.get('port')}"
            st.markdown(
                f'<div class="palang-sidebar-status palang-sidebar-on">'
                f'{render_svg_icon("shield-check", size=15)}'
                f"<div>Palang Aktif · <code>{bind_lbl}</code></div>"
                f"</div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f'<div class="palang-sidebar-status palang-sidebar-off">'
                f'{render_svg_icon("shield-pause", size=15)}'
                "<div>DNS Standby (Lokal/Uji)</div>"
                "</div>",
                unsafe_allow_html=True,
            )

        st.markdown(
            f'<div class="palang-kv-list">'
            f'<span class="k">Backend</span> <code>{html.escape(str(classifier.backend))}</code><br/>'
            f'<span class="k">Ambang</span> <code>{classifier.threshold:.2f}</code> · '
            f'<code>{float(dns_cfg.get("protected_suffix_threshold", 0.97)):.2f}</code><br/>'
            f'<span class="k">Visual AI</span> <code>0.85</code> kosinus<br/>'
            f'<span class="k">Upstream</span> <code>{html.escape(str(dns_cfg.get("upstream_dns", "1.1.1.1")))}</code>'
            f"</div>",
            unsafe_allow_html=True,
        )

        if st.button("Muat Ulang Data", width="stretch", key="palang_refresh_btn"):
            st.rerun()

        auto_refresh = st.toggle("Auto-refresh", value=False, key="palang_auto_refresh")
        refresh_sec = st.slider("Interval (detik)", 2, 15, 5, key="palang_refresh_sec") if auto_refresh else 5
        if is_dashboard_auth_enabled():
            if st.button("Keluar", width="stretch", key="palang_logout_btn"):
                st.session_state["palang_auth_ok"] = False
                st.rerun()

    st.markdown(
        render_wordmark_html(
            tagline=brand_cfg.get("tagline", "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar."),
            is_alive=None,
        ),
        unsafe_allow_html=True,
    )
    _render_flash_banner()

    if work_mode == MODE_OPERATIONAL:
        tab_live, tab_wl, tab_router = st.tabs(
            [
                "Live Firewall & Log",
                "Whitelist (Human-in-the-Loop)",
                "Panduan Router DNS",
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
        with tab_router:
            _render_router_guide_tab(cfg, db)
    else:
        tab_radar, tab_choke, tab_td, tab_bm = st.tabs(
            [
                "Radar, Sandbox & Visual AI",
                "Syndicate Chokepoints",
                "Takedown Drafts",
                "Benchmark, Kurasi & Demo",
            ]
        )
        with tab_radar:
            _render_radar_sandbox_tab(cfg, classifier)
        with tab_choke:
            _render_chokepoints_tab(cfg)
        with tab_td:
            _render_takedown_tab(cfg)
        with tab_bm:
            _render_benchmark_tab(cfg, db, classifier, stats)


if __name__ == "__main__":
    main()
