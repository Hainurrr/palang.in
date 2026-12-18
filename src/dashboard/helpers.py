"""Pure, test-sensitive helper functions extracted from the PALANG.IN dashboard.

`src/dashboard/app.py` re-exports every symbol here so existing tests and callers
keep working unchanged (backwards-compatible modularization).
"""

from __future__ import annotations

import base64
import functools
import hmac
import html
import json
import os
import re
import xml.etree.ElementTree as ET
from collections.abc import Mapping
from datetime import timedelta, timezone
from pathlib import Path

from src.data_prep.fetch_negatives import normalize_domain
from src.dns_firewall.dns_server import detect_primary_lan_ip

PROJECT_ROOT = Path(__file__).resolve().parents[2]
LOGO_SVG_PATH = PROJECT_ROOT / "logo-palang.in.svg"
WIB_TZ = timezone(timedelta(hours=7))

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

    from src.dashboard.i18n import tr

    if mode == "visual":
        pct = _map_visual_ruler_pct(val)
        tick_000 = _map_visual_ruler_pct(0.0)
        tick_thr = _map_visual_ruler_pct(active_threshold)
        if val >= active_threshold:
            fill_cls = "palang-fill-blocked"
            badge_cls = "palang-rb-blocked"
            badge_icon = "alert-triangle"
            badge_txt = tr(
                f"KLON POLIMORFIK >= {active_threshold:.2f}",
                f"POLYMORPHIC CLONE >= {active_threshold:.2f}",
            )
        else:
            fill_cls = "palang-fill-safe"
            badge_cls = "palang-rb-safe"
            badge_icon = "shield-check"
            badge_txt = tr(
                f"VISUAL BERBEDA < {active_threshold:.2f}",
                f"DISTINCT VISUAL < {active_threshold:.2f}",
            )

        dom_meta = f" · {safe_dom}" if safe_dom else ""
        return (
            '<div class="palang-ruler-card">'
            '<div class="palang-ruler-head">'
            '<span class="palang-ruler-score">'
            f'<span class="palang-ruler-score-num">{val:.4f}</span>'
            f'<span class="palang-ruler-score-meta">{tr("Skor Kosinus Visual · Ambang", "Visual Cosine Score · Threshold")} {active_threshold:.2f}{dom_meta}</span>'
            "</span>"
            + f'<span class="palang-ruler-badge {badge_cls}">{render_svg_icon(badge_icon, size=13)}<span>{html.escape(badge_txt)}</span></span>'
            + "</div>"
            + '<div class="palang-ruler-track" role="img" '
            + f'aria-label="{tr("Penggaris skor kemiripan visual", "Visual similarity ruler")} {val:.4f} {tr("terhadap ambang", "against threshold")} {active_threshold:.2f}">'
            + f'<div class="palang-ruler-fill {fill_cls}" style="width: {pct:.1f}%;"></div>'
            + f'<div class="palang-ruler-tick" style="left: {tick_000:.1f}%;" title="{tr("0.00 Netral", "0.00 Neutral")}"></div>'
            + f'<div class="palang-ruler-tick" style="left: {tick_thr:.1f}%;" title="{active_threshold:.2f} {tr("Ambang Visual", "Visual Threshold")}"></div>'
            + f'<div class="palang-ruler-marker" style="left: {pct:.1f}%;"></div>'
            + "</div>"
            + '<div class="palang-ruler-scale">'
            + '<span class="palang-ruler-lbl palang-ruler-lbl-start">-0.50</span>'
            + f'<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: {tick_000:.1f}%;">{tr("0.00 Netral", "0.00 Neutral")}</span>'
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
        badge_txt = tr(f"LULUS WHITELIST (Ambang {active_threshold:.2f})", f"WHITELISTED (Threshold {active_threshold:.2f})")
    elif blocked:
        fill_cls = "palang-fill-blocked"
        badge_cls = "palang-rb-blocked"
        badge_icon = "shield-alert"
        badge_txt = (
            tr(f"DIPALANG INSTITUSI >= {active_threshold:.2f}", f"INSTITUTIONAL BLOCK >= {active_threshold:.2f}")
            if is_protected_suffix
            else tr(f"DIPALANG >= {active_threshold:.2f}", f"BLOCKED >= {active_threshold:.2f}")
        )
    elif held_by_institutional_guardrail:
        fill_cls = "palang-fill-guardrail"
        badge_cls = "palang-rb-guardrail"
        badge_icon = "lock-guard"
        badge_txt = tr(
            f"TERTAHAN GUARDRAIL INSTITUSI {active_threshold:.2f}",
            f"HELD BY INSTITUTIONAL GUARDRAIL {active_threshold:.2f}",
        )
    elif val >= 0.70:
        fill_cls = "palang-fill-near"
        badge_cls = "palang-rb-near"
        badge_icon = "activity"
        badge_txt = tr(
            f"PITA ESKALASI SANDBOX 0.70-{active_threshold:.2f}",
            f"SANDBOX ESCALATION BAND 0.70-{active_threshold:.2f}",
        )
    else:
        fill_cls = "palang-fill-safe"
        badge_cls = "palang-rb-safe"
        badge_icon = "shield-check"
        badge_txt = tr(f"AMAN (Ambang Aktif {active_threshold:.2f})", f"SAFE (Active Threshold {active_threshold:.2f})")

    suffix_note = (
        tr(
            " · Mode Guardrail Institusi (.go.id/.ac.id/.sch.id/.mil.id)",
            " · Institutional Guardrail Mode (.go.id/.ac.id/.sch.id/.mil.id)",
        )
        if is_protected_suffix
        else ""
    )
    return (
        '<div class="palang-ruler-card">'
        '<div class="palang-ruler-head">'
        '<span class="palang-ruler-score">'
        f'<span class="palang-ruler-score-num">{val:.4f}</span>'
        f'<span class="palang-ruler-score-meta">{tr("Skor Risiko DNS · Ambang Aktif", "DNS Risk Score · Active Threshold")} {active_threshold:.2f}{html.escape(suffix_note)}</span>'
        "</span>"
        + f'<span class="palang-ruler-badge {badge_cls}">{render_svg_icon(badge_icon, size=13)}<span>{html.escape(badge_txt)}</span></span>'
        + "</div>"
        + '<div class="palang-ruler-track" role="img" '
        + f'aria-label="{tr("Penggaris ambang keputusan: skor", "Decision threshold ruler: score")} {val:.4f}, 0.70 sandbox {tr("pada", "at")} 40%, 0.89 {tr("blokir DNS pada", "DNS block at")} 64%, 0.97 {tr("guardrail institusi pada", "institutional guardrail at")} 84%">'
        + f'<div class="palang-ruler-fill {fill_cls}" style="width: {pct:.1f}%;"></div>'
        + f'<div class="palang-ruler-tick" style="left: 40%;" title="{tr("0.70 Eskalasi Sandbox", "0.70 Sandbox Escalation")}"></div>'
        + f'<div class="palang-ruler-tick" style="left: 64%;" title="{tr("0.89 Ambang DNS Standar", "0.89 Standard DNS Threshold")}"></div>'
        + f'<div class="palang-ruler-tick" style="left: 84%;" title="{tr("0.97 Guardrail Institusi", "0.97 Institutional Guardrail")}"></div>'
        + f'<div class="palang-ruler-marker" style="left: {pct:.1f}%;"></div>'
        + "</div>"
        + '<div class="palang-ruler-scale">'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-start">0.00</span>'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: 40%;">0.70 Sandbox</span>'
        + '<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: 64%;">0.89 DNS</span>'
        + f'<span class="palang-ruler-lbl palang-ruler-lbl-mid" style="left: 84%;">{tr("0.97 Institusi", "0.97 Institutional")}</span>'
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

    defanged = re.sub(r"\[([^\]]+)\]\((https?://[^)\s]+)\)", _repl_md_link, text, flags=re.IGNORECASE)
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

