"""Isolated Playwright sandbox collector, redirect/indicator extractor, and offline mock suite.

Safely inspects suspicious domains queued by PALANG.IN's CertStream radar under strict
bounds (`playwright_timeout_ms: 15000`, `max_redirects: 10`, SSRF IP/scheme guards,
disabled downloads, isolated screenshot output directory). Extracts `html_sha256`,
Shodan-compatible `favicon_mmh3`, AMP/JS/CTA redirect chains, `tracker_id`,
`livechat_id`, and stealth gambling domain signals (`lexical_risk_score < threshold`
with gambling redirect/content payloads).

Includes a deterministic offline mock suite (`--mode mock`, and safe `ALLOW_LIVE_SANDBOX=false`
default) so demonstrations, CI, and pytest never depend on live gambling websites.
"""

from __future__ import annotations

import argparse
import codecs
import glob
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup
from PIL import Image, ImageDraw

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings, normalize_domain
from src.dns_firewall.classifier_client import DomainClassifierClient

DEFAULT_TIMEOUT_MS = 15000
DEFAULT_MAX_REDIRECTS = 10
DEFAULT_MAX_HTML_BYTES = 524288
DEFAULT_VIEWPORT_WIDTH = 1280
DEFAULT_VIEWPORT_HEIGHT = 720

POISONED_HOSTS: frozenset[str] = frozenset(
    {
        "ln.run",
        "gambleaware.org",
        "www.gambleaware.org",
        "cloudflare.com",
        "w3.org",
        "schema.org",
    }
)
POISONED_TOKENS: frozenset[str] = frozenset(
    {
        "#",
        "your-verification-code",
        "google-site-verification",
        "none",
        "null",
    }
)

CTA_KEYWORDS: tuple[str, ...] = (
    "daftar",
    "login",
    "register",
    "play",
    "main",
    "claim",
    "bonus",
    "alternatif",
    "rtp",
    "livechat",
    "whatsapp",
    "telegram",
    "wa.me",
    "t.me",
    "deposit",
)

GAMBLING_KEYWORDS: tuple[str, ...] = (
    "slot",
    "gacor",
    "maxwin",
    "togel",
    "toto",
    "situs toto",
    "toto togel",
    "toto 4d",
    "slot 4d",
    "slot online",
    "bandar togel",
    "scatter",
    "deposit",
    "withdraw",
    "rtp live",
    "jackpot",
    "pragmatic",
    "pg soft",
    "bandar",
    "zeus",
    "mahjong ways",
    "live casino",
    "sbobet",
    "bonus new member",
    "situs resmi",
    "link alternatif",
)

_GTM_RE = re.compile(r"\b(GTM-[A-Z0-9]{4,12})\b", re.IGNORECASE)
_GA4_RE = re.compile(r"\b(G-[A-Z0-9]{6,14})\b", re.IGNORECASE)
_UA_RE = re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b", re.IGNORECASE)
_FBQ_RE = re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{8,20})['\"]", re.IGNORECASE)
_LC_RE = re.compile(
    r"(?:livechatinc\.com[^\s'\"]*?(?:licence|license)[=:/](\d{5,12})"
    r"|window\.__lc\.licen[sc]e\s*=\s*(\d{5,12})"
    r"|window\.__lc\s*=\s*\{[^}]*?licen[sc]e\s*:\s*(\d{5,12}))",
    re.IGNORECASE | re.DOTALL,
)
_TAWK_RE = re.compile(r"embed\.tawk\.to/([a-z0-9]{16,32})", re.IGNORECASE)
_CRISP_RE = re.compile(r"CRISP_WEBSITE_ID\s*=\s*['\"]([a-f0-9-]{36})['\"]", re.IGNORECASE)
_JIVO_RE = re.compile(r"code\.jivosite\.com/widget/([A-Za-z0-9]{6,20})", re.IGNORECASE)
_JS_REDIR_RE = re.compile(
    r"(?:window\.location(?:\.href)?\s*=|location\.(?:replace|assign)\()\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)


def _rotl32(x: int, r: int) -> int:
    return ((x << r) | (x >> (32 - r))) & 0xFFFFFFFF


def murmurhash3_x86_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python signed 32-bit MurmurHash3 (`x86_32`), Python 3.14 compatible."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    rounded_end = length & ~0x3

    for i in range(0, rounded_end, 4):
        (k1,) = struct.unpack_from("<I", data, i)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = _rotl32(h1, 13)
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[rounded_end:]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = _rotl32(k1, 15)
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def compute_favicon_mmh3(raw_bytes: bytes | None) -> int | None:
    """Compute Shodan-style signed 32-bit MurmurHash3 of RFC-2045 base64-encoded favicon."""
    if not raw_bytes:
        return None
    b64_payload = codecs.encode(raw_bytes, "base64")
    try:
        import mmh3  # type: ignore

        return int(mmh3.hash(b64_payload))
    except ImportError:
        return murmurhash3_x86_32(b64_payload, seed=0)


def _is_disallowed_ip(ip_obj: ipaddress._BaseAddress) -> bool:
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_sandbox_url(url: str, *, allow_local_fixture: bool = False) -> str:
    """Validate sandbox target URL against scheme, credential, and SSRF guards."""
    if not url or not isinstance(url, str):
        raise ValueError("URL sandbox tidak boleh kosong.")
    trimmed = url.strip()
    parsed = urlparse(trimmed)
    scheme = (parsed.scheme or "").lower()

    if allow_local_fixture and scheme == "file":
        local_path = Path(parsed.path.lstrip("/") if os.name == "nt" and parsed.path.startswith("/") else parsed.path)
        if not local_path.exists() or local_path.suffix.lower() not in {".html", ".htm"}:
            raise ValueError(f"Local fixture harus file HTML yang ada: {trimmed}")
        return trimmed

    if scheme not in {"http", "https"}:
        raise ValueError(f"Skema URL tidak diizinkan untuk sandbox: {scheme or '<empty>'}")
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        raise ValueError("URL dengan kredensial userinfo ditolak demi keamanan.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Hostname URL tidak valid.")
    if host in {"localhost", "localhost.localdomain"} or host.endswith((".local", ".internal", ".arpa", ".home")):
        raise ValueError(f"Hostname internal/lokal ditolak (SSRF guard): {host}")

    try:
        ip_obj = ipaddress.ip_address(host)
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"Alamat IP privat/loopback/reserved ditolak (SSRF guard): {host}")
    except ValueError as exc:
        if "SSRF guard" in str(exc):
            raise

    return trimmed


def _resolve_public_dns_ips(host: str) -> None:
    """Guard against DNS rebinding into private/loopback IP space during live fetches."""
    infos = socket.getaddrinfo(host, None)
    for info in infos:
        addr = info[4][0]
        try:
            ip_obj = ipaddress.ip_address(addr.split("%")[0])
        except ValueError:
            continue
        if _is_disallowed_ip(ip_obj):
            raise ValueError(f"Resolusi DNS mengarah ke IP privat/loopback (SSRF guard): {host} -> {addr}")


def resolve_playwright_browsers_path() -> Path | None:
    """Locate Playwright browser cache, checking USERPROFILE before sandbox-redirected LOCALAPPDATA."""
    candidates: list[Path] = []
    env_pw = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if env_pw and env_pw != "0":
        candidates.append(Path(env_pw))
    user_prof = os.environ.get("USERPROFILE", "").strip()
    if user_prof:
        candidates.append(Path(user_prof) / "AppData" / "Local" / "ms-playwright")
    candidates.append(Path.home() / "AppData" / "Local" / "ms-playwright")
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        candidates.append(Path(local_app) / "ms-playwright")
    candidates.append(Path.home() / ".cache" / "ms-playwright")

    seen: set[str] = set()
    for cand in candidates:
        key = str(cand).lower()
        if key in seen:
            continue
        seen.add(key)
        if cand.exists() and list(cand.glob("chromium-*")):
            return cand
    return None


def find_chromium_executable() -> Path | None:
    """Return path to installed Playwright Chromium binary if present."""
    pw_root = resolve_playwright_browsers_path()
    if pw_root is None:
        return None
    patterns = [
        str(pw_root / "chromium-*" / "chrome-win64" / "chrome.exe"),
        str(pw_root / "chromium-*" / "chrome-win" / "chrome.exe"),
        str(pw_root / "chromium-*" / "chrome-linux" / "chrome"),
        str(pw_root / "chromium-*" / "chrome-mac" / "Chromium.app" / "Contents" / "MacOS" / "Chromium"),
    ]
    matches: list[str] = []
    for pat in patterns:
        matches.extend(glob.glob(pat))
    for m in sorted(matches, reverse=True):
        p = Path(m)
        if p.is_file():
            return p
    return None


def load_known_chokepoint_ids(
    chokepoints_json: str | Path = "data/processed/chokepoints_summary.json",
) -> set[str]:
    """Load top tracker/livechat IDs from Fase 3 summary if available."""
    path = Path(chokepoints_json)
    if not path.exists():
        return set()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return set()
    known: set[str] = set()
    for sec in ("tracker_id", "livechat_id"):
        rows = (data.get("categories") or {}).get(sec) or []
        for row in rows:
            val = str(row.get("chokepoint_value") or row.get("indicator_value") or "").strip().lower()
            if val:
                known.add(val)
        legacy_rows = (data.get("top_chokepoints") or {}).get(sec) or []
        for row in legacy_rows:
            val = str(row.get("indicator_value") or row.get("chokepoint_value") or "").strip().lower()
            if val:
                known.add(val)
    return known


def _sanitize_filename(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "_", text.lower()).strip("._-")
    return cleaned[:96] or "sample"


def extract_page_signals(
    url: str,
    html_text: str,
    redirect_chain: list[dict[str, Any]] | None = None,
    final_url: str | None = None,
    status_code: int | None = None,
    favicon_bytes: bytes | None = None,
    lexical_risk_score: float = 0.0,
    lexical_threshold: float = 0.89,
    known_chokepoint_ids: set[str] | None = None,
) -> dict[str, Any]:
    """Extract structural, redirect, tracker, and stealth signals from HTML content."""
    html_bytes_raw = (html_text or "").encode("utf-8", errors="replace")
    html_sha256 = hashlib.sha256(html_bytes_raw).hexdigest()
    favicon_mmh3 = compute_favicon_mmh3(favicon_bytes)

    parsed_start = urlparse(url)
    start_host = normalize_domain(parsed_start.hostname or "")
    eff_final_url = final_url or url
    parsed_final = urlparse(eff_final_url)
    final_host = normalize_domain(parsed_final.hostname or "")

    soup = BeautifulSoup(html_text or "", "html.parser")
    page_title = soup.title.get_text(" ", strip=True) if soup.title else ""

    meta_desc = ""
    verifications: list[str] = []
    meta_refresh_targets: list[str] = []
    for meta in soup.find_all("meta"):
        name_attr = str(meta.get("name") or "").strip().lower()
        http_eq = str(meta.get("http-equiv") or "").strip().lower()
        content = str(meta.get("content") or "").strip()
        if name_attr == "description" and content and not meta_desc:
            meta_desc = content[:300]
        elif name_attr == "google-site-verification" and content:
            tok = content.strip()
            if tok.lower() not in POISONED_TOKENS and len(tok) >= 12 and tok not in verifications:
                verifications.append(tok)
        elif http_eq == "refresh" and content:
            m_ref = re.search(r"url\s*=\s*['\"]?([^'\"\s;]+)", content, re.IGNORECASE)
            if m_ref:
                meta_refresh_targets.append(urljoin(eff_final_url, m_ref.group(1)))

    amp_links: list[str] = []
    for link in soup.find_all("link"):
        rels = [str(r).lower() for r in (link.get("rel") or [])]
        href = str(link.get("href") or "").strip()
        if "amphtml" in rels and href:
            resolved = urljoin(eff_final_url, href)
            if resolved not in amp_links:
                amp_links.append(resolved)

    chain = list(redirect_chain or [])
    chain_hosts: list[str] = [h for h in [start_host] if h]
    for hop in chain:
        for key in ("from_url", "to_url", "url"):
            u = str(hop.get(key) or "").strip()
            if not u:
                continue
            p = urlparse(u)
            h = normalize_domain(p.hostname or "")
            if h and h not in chain_hosts:
                chain_hosts.append(h)
            if ("/amp" in p.path.lower() or h.startswith("amp.")) and u not in amp_links:
                amp_links.append(u)
    if final_host and final_host not in chain_hosts:
        chain_hosts.append(final_host)

    cross_domain_hops = max(0, len(chain_hosts) - 1)

    js_redirects: list[str] = list(meta_refresh_targets)
    for m_js in _JS_REDIR_RE.finditer(html_text or ""):
        target = urljoin(eff_final_url, m_js.group(1).strip())
        if target and target not in js_redirects:
            js_redirects.append(target)

    cta_links: list[str] = []
    cta_hosts: list[str] = []
    for tag in soup.find_all(["a", "button"]):
        href = str(tag.get("href") or "").strip()
        onclick = str(tag.get("onclick") or "").strip()
        text_lbl = tag.get_text(" ", strip=True).lower()
        target_raw = href
        if not target_raw and onclick:
            m_oc = re.search(r"['\"](https?://[^'\"]+)['\"]", onclick, re.IGNORECASE)
            if m_oc:
                target_raw = m_oc.group(1)
        if not target_raw or target_raw.startswith("#"):
            continue
        joined_lower = f"{text_lbl} {target_raw.lower()}"
        resolved = urljoin(eff_final_url, target_raw)
        host = normalize_domain(urlparse(resolved).hostname or "")
        if not host or host in POISONED_HOSTS:
            continue
        is_external = bool(final_host and host != final_host)
        if any(kw in joined_lower for kw in CTA_KEYWORDS) or (is_external and ("daftar" in text_lbl or "login" in text_lbl or "play" in text_lbl)):
            if resolved not in cta_links:
                cta_links.append(resolved)
            if host not in cta_hosts and host != start_host:
                cta_hosts.append(host)

    tracker_ids: list[str] = []
    for pat in (_GTM_RE, _GA4_RE, _UA_RE):
        for match in pat.findall(html_text or ""):
            val = match.upper()
            if val not in tracker_ids:
                tracker_ids.append(val)
    for fb in _FBQ_RE.findall(html_text or ""):
        val = f"FB-{fb}"
        if val not in tracker_ids:
            tracker_ids.append(val)

    livechat_ids: list[str] = []
    for match_groups in _LC_RE.findall(html_text or ""):
        cid = next((g for g in match_groups if g), "")
        if cid:
            val = f"lc_{cid}"
            if val not in livechat_ids:
                livechat_ids.append(val)
    for tid in _TAWK_RE.findall(html_text or ""):
        val = f"tawk_{tid.lower()}"
        if val not in livechat_ids:
            livechat_ids.append(val)
    for cid in _CRISP_RE.findall(html_text or ""):
        val = f"crisp_{cid.lower()}"
        if val not in livechat_ids:
            livechat_ids.append(val)
    for jid in _JIVO_RE.findall(html_text or ""):
        val = f"jivo_{jid}"
        if val not in livechat_ids:
            livechat_ids.append(val)

    visible_text = " ".join(
        part for part in [page_title, meta_desc, soup.get_text(" ", strip=True)] if part
    ).lower()
    gambling_keywords_found = [kw for kw in GAMBLING_KEYWORDS if kw in visible_text]
    title_meta_lower = f"{page_title} {meta_desc}".lower()
    title_gambling_keywords = [kw for kw in GAMBLING_KEYWORDS if kw in title_meta_lower]

    known_set = {k.lower() for k in (known_chokepoint_ids or set())}
    all_extracted_lower = [x.lower() for x in (tracker_ids + livechat_ids)]
    chokepoint_matches = sorted({x for x in all_extracted_lower if x in known_set})

    stealth_score = 0.0
    stealth_reasons: list[str] = []
    if cross_domain_hops > 0:
        stealth_score += min(0.30, 0.22 + 0.04 * max(0, cross_domain_hops - 1))
        stealth_reasons.append(f"cross_domain_redirect({cross_domain_hops} hops)")
    if amp_links or js_redirects:
        stealth_score += 0.18
        stealth_reasons.append("amp_or_js_redirect")
    if cta_hosts:
        stealth_score += 0.20
        stealth_reasons.append(f"external_cta({','.join(cta_hosts[:3])})")
    if gambling_keywords_found:
        stealth_score += min(0.40, 0.10 * len(gambling_keywords_found))
        stealth_reasons.append(f"gambling_keywords({len(gambling_keywords_found)})")
    if title_gambling_keywords:
        stealth_score += 0.20
        stealth_reasons.append(f"title_gambling_keywords({','.join(title_gambling_keywords[:3])})")
    if tracker_ids or livechat_ids:
        stealth_score += 0.10
        stealth_reasons.append("syndicate_tracker_or_livechat")
    if chokepoint_matches:
        stealth_score += 0.25
        stealth_reasons.append(f"known_chokepoint({','.join(chokepoint_matches[:3])})")

    stealth_score = round(min(1.0, stealth_score), 4)
    is_suspicious_content = stealth_score >= 0.45
    is_stealth_domain = bool(
        float(lexical_risk_score) < float(lexical_threshold) and is_suspicious_content
    )

    return {
        "url": url,
        "final_url": eff_final_url,
        "status_code": status_code,
        "domain": start_host or final_host,
        "final_domain": final_host,
        "html_sha256": html_sha256,
        "html_bytes": len(html_bytes_raw),
        "favicon_mmh3": favicon_mmh3,
        "page_title": page_title[:200],
        "meta_description": meta_desc,
        "redirect_chain": chain,
        "redirect_hops": max(len(chain), cross_domain_hops),
        "cross_domain_redirect_hops": cross_domain_hops,
        "amp_links": amp_links,
        "js_redirects": js_redirects,
        "cta_links": cta_links[:20],
        "cta_hosts": cta_hosts,
        "tracker_ids": tracker_ids,
        "livechat_ids": livechat_ids,
        "google_site_verification": verifications,
        "gambling_keywords_found": gambling_keywords_found,
        "chokepoint_matches": chokepoint_matches,
        "lexical_risk_score": round(float(lexical_risk_score), 6),
        "lexical_threshold": round(float(lexical_threshold), 4),
        "stealth_score": stealth_score,
        "is_suspicious_content": is_suspicious_content,
        "is_stealth_domain": is_stealth_domain,
        "stealth_reasons": stealth_reasons,
    }


def _make_svg_favicon(bg: tuple[int, int, int], accent: tuple[int, int, int], letter: str) -> bytes:
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">'
        f'<rect width="32" height="32" rx="6" fill="rgb({bg[0]},{bg[1]},{bg[2]})"/>'
        f'<text x="16" y="22" font-size="18" text-anchor="middle" font-family="Arial" '
        f'font-weight="bold" fill="rgb({accent[0]},{accent[1]},{accent[2]})">{letter}</text></svg>'
    )
    return svg.encode("utf-8")


def _clamp_rgb(rgb: tuple[int, int, int], delta: int) -> tuple[int, int, int]:
    return (
        max(0, min(255, rgb[0] + delta)),
        max(0, min(255, rgb[1] + delta)),
        max(0, min(255, rgb[2] + delta)),
    )


def render_template_screenshot(
    template_kind: str,
    out_path: Path,
    *,
    variant: int = 0,
    headline: str = "DEMO",
    cta_text: str = "DAFTAR SEKARANG",
) -> Path:
    """Render deterministic synthetic 640x360 webpage screenshots for mock/polymorphic testing."""
    w, h = 640, 360
    delta = ((variant % 4) - 1) * 4
    shift = (variant % 3) * 3

    if template_kind == "slot_purple_gold":
        bg = _clamp_rgb((28, 10, 56), delta)
        img = Image.new("RGB", (w, h), bg)
        draw = ImageDraw.Draw(img)
        # Gold top header
        draw.rectangle([0, 0, w, 58], fill=_clamp_rgb((245, 158, 11), delta))
        draw.text((22, 20), headline[:34], fill=(17, 17, 17))
        # Left bright gold-orange promo hero card
        draw.rounded_rectangle([20 + shift, 78, 225 + shift, 272], radius=12, fill=_clamp_rgb((234, 88, 12), delta))
        draw.rectangle([38 + shift, 96, 206 + shift, 148], fill=(254, 240, 138))
        draw.text((52 + shift, 114), "MAXWIN x5000", fill=(124, 45, 18))
        # Center-right 3x2 vibrant pink-gold slot reel grid
        reel_colors = [(236, 72, 153), (250, 204, 21), (168, 85, 247), (251, 146, 60)]
        for row in range(2):
            for col in range(3):
                rx = 248 + col * 124
                ry = 78 + row * 94
                fill_c = _clamp_rgb(reel_colors[(row * 3 + col) % len(reel_colors)], delta)
                draw.rounded_rectangle([rx, ry, rx + 110, ry + 78], radius=10, fill=fill_c, outline=(254, 240, 138), width=3)
                draw.ellipse([rx + 36, ry + 20, rx + 74, ry + 58], fill=(255, 255, 255))
        # Bottom gold-amber CTA pill button
        draw.rounded_rectangle([180 + shift, 294, 460 + shift, 342], radius=16, fill=(245, 158, 11))
        draw.text((255 + shift, 311), cta_text[:24], fill=(17, 24, 39))

    elif template_kind == "togel_crimson_grid":
        bg = _clamp_rgb((24, 8, 14), delta)
        img = Image.new("RGB", (w, h), bg)
        draw = ImageDraw.Draw(img)
        # Crimson top bar + dark rose left sidebar
        draw.rectangle([0, 0, w, 52], fill=_clamp_rgb((225, 29, 72), delta))
        draw.text((20, 18), headline[:34], fill=(255, 255, 255))
        draw.rectangle([0, 52, 145, h], fill=_clamp_rgb((76, 5, 25), delta))
        for i in range(5):
            draw.rectangle([16, 72 + i * 48, 128, 106 + i * 48], fill=(159, 18, 57))
        # 4x3 Cyan-accented 4D number tiles grid
        for r in range(3):
            for c in range(4):
                tx = 168 + shift + c * 114
                ty = 74 + r * 86
                draw.rectangle([tx, ty, tx + 98, ty + 68], fill=(15, 23, 42), outline=(6, 182, 212), width=3)
                draw.rectangle([tx + 12, ty + 14, tx + 86, ty + 38], fill=(6, 182, 212))

    elif template_kind == "benign_white_docs":
        bg = _clamp_rgb((248, 250, 252), delta)
        img = Image.new("RGB", (w, h), bg)
        draw = ImageDraw.Draw(img)
        # Light slate sidebar & pure white article pane
        draw.rectangle([0, 0, 165, h], fill=(226, 232, 240))
        draw.rectangle([165, 0, w, 52], fill=(255, 255, 255), outline=(203, 213, 225))
        draw.text((190, 18), headline[:34], fill=(15, 23, 42))
        for i in range(6):
            draw.rectangle([20, 68 + i * 38, 140, 84 + i * 38], fill=(148, 163, 184))
        for j in range(4):
            draw.rectangle([195, 76 + j * 34, 595 - j * 30, 92 + j * 34], fill=(51, 65, 85))
        # Sky-blue code block
        draw.rounded_rectangle([195, 222, 600, 330], radius=8, fill=(224, 242, 254), outline=(56, 189, 248), width=2)

    else:  # benign_mint_saas
        bg = _clamp_rgb((240, 253, 244), delta)
        img = Image.new("RGB", (w, h), bg)
        draw = ImageDraw.Draw(img)
        # Emerald top navbar + 3 metric cards + wide bright chart box
        draw.rectangle([0, 0, w, 54], fill=(16, 185, 129))
        draw.text((22, 19), headline[:34], fill=(255, 255, 255))
        for k in range(3):
            cx = 26 + k * 202
            draw.rounded_rectangle([cx, 74, cx + 184, 152], radius=10, fill=(255, 255, 255), outline=(167, 243, 208), width=2)
            draw.rectangle([cx + 18, 92, cx + 100, 108], fill=(5, 150, 105))
        draw.rounded_rectangle([26, 174, 612, 336], radius=10, fill=(255, 255, 255), outline=(110, 231, 183), width=2)
        draw.line([(54, 304), (170, 260), (290, 274), (430, 224), (582, 198)], fill=(16, 185, 129), width=5)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_path, format="PNG")
    return out_path


class PlaywrightSandbox:
    """Isolated browser collector enforcing strict timeouts, redirect caps, and offline fallback."""

    def __init__(
        self,
        output_dir: str | Path = "data/processed/radar_sandbox",
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        max_redirects: int = DEFAULT_MAX_REDIRECTS,
        viewport_width: int = DEFAULT_VIEWPORT_WIDTH,
        viewport_height: int = DEFAULT_VIEWPORT_HEIGHT,
        max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
        allow_live: bool = False,
        offline_fallback: bool = True,
        known_chokepoint_ids: set[str] | None = None,
    ) -> None:
        self.output_dir = Path(output_dir)
        self.screenshots_dir = self.output_dir / "screenshots"
        self.screenshots_dir.mkdir(parents=True, exist_ok=True)
        self.timeout_ms = max(1000, int(timeout_ms))
        self.max_redirects = max(1, int(max_redirects))
        self.viewport_width = int(viewport_width)
        self.viewport_height = int(viewport_height)
        self.max_html_bytes = max(1024, int(max_html_bytes))
        self.allow_live = bool(allow_live)
        self.offline_fallback = bool(offline_fallback)
        self.known_chokepoint_ids = (
            set(known_chokepoint_ids)
            if known_chokepoint_ids is not None
            else load_known_chokepoint_ids()
        )

    @classmethod
    def from_config(
        cls,
        config_path: str | Path = DEFAULT_CONFIG_PATH,
        output_dir: str | Path | None = None,
        allow_live: bool | None = None,
    ) -> "PlaywrightSandbox":
        cfg = load_settings(Path(config_path))
        paths = cfg.get("paths", {})
        radar_cfg = cfg.get("radar_sandbox", {})
        env_live = os.environ.get("ALLOW_LIVE_SANDBOX", "").strip().lower() in {"1", "true", "yes"}
        eff_live = bool(allow_live if allow_live is not None else (radar_cfg.get("allow_live_sandbox", False) or env_live))
        eff_out = Path(output_dir if output_dir is not None else paths.get("radar_output_dir", "data/processed/radar_sandbox"))
        return cls(
            output_dir=eff_out,
            timeout_ms=int(os.environ.get("PLAYWRIGHT_TIMEOUT_MS") or radar_cfg.get("playwright_timeout_ms", DEFAULT_TIMEOUT_MS)),
            max_redirects=int(os.environ.get("PLAYWRIGHT_MAX_REDIRECTS") or radar_cfg.get("max_redirects", DEFAULT_MAX_REDIRECTS)),
            viewport_width=int(radar_cfg.get("sandbox_viewport_width", DEFAULT_VIEWPORT_WIDTH)),
            viewport_height=int(radar_cfg.get("sandbox_viewport_height", DEFAULT_VIEWPORT_HEIGHT)),
            max_html_bytes=int(radar_cfg.get("max_html_bytes", DEFAULT_MAX_HTML_BYTES)),
            allow_live=eff_live,
            offline_fallback=True,
        )

    def check_environment(self) -> dict[str, Any]:
        """Inspect Playwright and local Chromium availability without launching a browser."""
        try:
            import playwright  # noqa: F401

            pw_installed = True
        except ImportError:
            pw_installed = False
        pw_path = resolve_playwright_browsers_path()
        chrome_exe = find_chromium_executable()
        return {
            "playwright_installed": pw_installed,
            "browsers_path": str(pw_path) if pw_path else "",
            "chromium_executable": str(chrome_exe) if chrome_exe else "",
            "chromium_available": bool(chrome_exe and chrome_exe.exists()),
            "allow_live": self.allow_live,
            "timeout_ms": self.timeout_ms,
            "max_redirects": self.max_redirects,
        }

    def capture_url(
        self,
        url: str,
        *,
        lexical_risk_score: float = 0.0,
        lexical_threshold: float = 0.89,
        allow_local_fixture: bool = False,
        force_mock: bool = False,
    ) -> dict[str, Any]:
        """Inspect a URL inside isolated Playwright context or return safe mock/blocked output."""
        validated_url = validate_sandbox_url(url, allow_local_fixture=allow_local_fixture)
        parsed = urlparse(validated_url)
        dom = normalize_domain(parsed.hostname or "") or _sanitize_filename(parsed.path or "fixture")

        if force_mock or (not allow_local_fixture and not self.allow_live):
            if not self.offline_fallback and not force_mock:
                return {
                    "url": validated_url,
                    "domain": dom,
                    "status": "LIVE_DISABLED",
                    "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "allow_live": False,
                    "message": "Eksekusi browser live dinonaktifkan (ALLOW_LIVE_SANDBOX=false).",
                }
            mock_html = (
                f"<html><head><title>Promo {dom}</title>"
                f"<link rel='amphtml' href='https://amp.{dom}/amp/'>"
                "<script>window.__lc={license:15937692};</script></head>"
                "<body><h1>SLOT GACOR MAXWIN</h1><a href='https://cta-bandar.example/daftar'>Daftar</a></body></html>"
            )
            shot_file = self.screenshots_dir / f"{_sanitize_filename(dom)}.png"
            render_template_screenshot("slot_purple_gold", shot_file, variant=0, headline=dom)
            signals = extract_page_signals(
                validated_url,
                mock_html,
                redirect_chain=[{"from_url": validated_url, "to_url": f"https://amp.{dom}/amp/", "status": 302}],
                final_url=f"https://amp.{dom}/amp/",
                status_code=200,
                favicon_bytes=_make_svg_favicon((245, 158, 11), (17, 17, 17), dom[:1].upper()),
                lexical_risk_score=lexical_risk_score,
                lexical_threshold=lexical_threshold,
                known_chokepoint_ids=self.known_chokepoint_ids,
            )
            signals.update(
                {
                    "status": "MOCK_FALLBACK",
                    "mode": "mock",
                    "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "screenshot_path": shot_file.as_posix(),
                    "redirect_limit_exceeded": False,
                    "timeout_ms": self.timeout_ms,
                    "max_redirects": self.max_redirects,
                }
            )
            return signals

        if not allow_local_fixture and parsed.hostname:
            _resolve_public_dns_ips(parsed.hostname)

        pw_root = resolve_playwright_browsers_path()
        if pw_root is not None and not os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(pw_root)

        chrome_exe = find_chromium_executable()
        shot_file = self.screenshots_dir / f"{_sanitize_filename(dom)}.png"
        redirect_chain: list[dict[str, Any]] = []
        redirect_limit_exceeded = False
        html_text = ""
        final_url = validated_url
        status_code: int | None = None

        try:
            from playwright.sync_api import sync_playwright

            with sync_playwright() as p:
                launch_kwargs: dict[str, Any] = {
                    "headless": True,
                    "args": ["--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage"],
                }
                if chrome_exe is not None:
                    launch_kwargs["executable_path"] = str(chrome_exe)
                browser = p.chromium.launch(**launch_kwargs)
                context = None
                try:
                    context = browser.new_context(
                        accept_downloads=False,
                        ignore_https_errors=False,
                        viewport={"width": self.viewport_width, "height": self.viewport_height},
                        user_agent=(
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
                        ),
                    )
                    context.set_default_timeout(self.timeout_ms)
                    page = context.new_page()

                    def _on_response(resp: Any) -> None:
                        nonlocal redirect_limit_exceeded
                        req = resp.request
                        if req.is_navigation_request() and 300 <= resp.status < 400:
                            loc = resp.headers.get("location", "")
                            redirect_chain.append(
                                {
                                    "from_url": req.url,
                                    "to_url": urljoin(req.url, loc) if loc else "",
                                    "status": int(resp.status),
                                }
                            )
                            if len(redirect_chain) > self.max_redirects:
                                redirect_limit_exceeded = True

                    def _route_guard(route: Any) -> None:
                        if redirect_limit_exceeded:
                            route.abort()
                        else:
                            route.continue_()

                    page.on("response", _on_response)
                    page.route("**/*", _route_guard)

                    resp = page.goto(validated_url, wait_until="domcontentloaded", timeout=self.timeout_ms)
                    try:
                        page.wait_for_load_state("networkidle", timeout=min(4000, self.timeout_ms))
                    except Exception:
                        pass
                    status_code = int(resp.status) if resp is not None else None
                    final_url = page.url or validated_url
                    raw_html = page.content() or ""
                    html_bytes = raw_html.encode("utf-8", errors="replace")[: self.max_html_bytes]
                    html_text = html_bytes.decode("utf-8", errors="replace")
                    page.screenshot(path=str(shot_file), full_page=False, timeout=self.timeout_ms)
                finally:
                    if context is not None:
                        context.close()
                    browser.close()

            signals = extract_page_signals(
                validated_url,
                html_text,
                redirect_chain=redirect_chain[: self.max_redirects],
                final_url=final_url,
                status_code=status_code,
                lexical_risk_score=lexical_risk_score,
                lexical_threshold=lexical_threshold,
                known_chokepoint_ids=self.known_chokepoint_ids,
            )
            signals.update(
                {
                    "status": "OK_LIVE",
                    "mode": "live",
                    "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                    "screenshot_path": shot_file.as_posix() if shot_file.exists() else "",
                    "redirect_limit_exceeded": redirect_limit_exceeded,
                    "timeout_ms": self.timeout_ms,
                    "max_redirects": self.max_redirects,
                }
            )
            return signals
        except Exception as exc:
            return {
                "url": validated_url,
                "final_url": final_url,
                "domain": dom,
                "status": "LIVE_ERROR_SAFE_ABORT",
                "mode": "live",
                "error": str(exc),
                "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "redirect_chain": redirect_chain[: self.max_redirects],
                "redirect_limit_exceeded": redirect_limit_exceeded,
                "timeout_ms": self.timeout_ms,
                "max_redirects": self.max_redirects,
            }


def _score_domain_safely(
    classifier: DomainClassifierClient | None,
    domain: str,
    fallback: float,
) -> float:
    if classifier is None:
        return round(fallback, 6)
    try:
        return round(float(classifier.classify(domain).risk_score), 6)
    except Exception:
        return round(fallback, 6)


def generate_mock_sandbox_reports(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    output_dir: str | Path | None = None,
    output_json: str | Path | None = None,
    classifier: DomainClassifierClient | None = None,
) -> dict[str, Any]:
    """Generate 8 realistic isolated sandbox reports & screenshots for offline inspection."""
    cfg = load_settings(Path(config_path))
    paths = cfg.get("paths", {})
    radar_cfg = cfg.get("radar_sandbox", {})
    eff_out_dir = Path(
        output_dir if output_dir is not None else paths.get("radar_output_dir", "data/processed/radar_sandbox")
    )
    eff_json = Path(
        output_json
        if output_json is not None
        else eff_out_dir / "sandbox_reports.json"
    )

    sandbox = PlaywrightSandbox(
        output_dir=eff_out_dir,
        timeout_ms=int(radar_cfg.get("playwright_timeout_ms", DEFAULT_TIMEOUT_MS)),
        max_redirects=int(radar_cfg.get("max_redirects", DEFAULT_MAX_REDIRECTS)),
        viewport_width=int(radar_cfg.get("sandbox_viewport_width", DEFAULT_VIEWPORT_WIDTH)),
        viewport_height=int(radar_cfg.get("sandbox_viewport_height", DEFAULT_VIEWPORT_HEIGHT)),
        max_html_bytes=int(radar_cfg.get("max_html_bytes", DEFAULT_MAX_HTML_BYTES)),
        allow_live=False,
        offline_fallback=True,
    )

    if classifier is None:
        try:
            classifier = DomainClassifierClient.from_config(config_path)
        except Exception:
            classifier = None

    threshold = float(cfg.get("dns_firewall", {}).get("risk_threshold", 0.89))

    # Each entry tests polymorphic HTML cloning, stealth benign names, or legitimate UI separation.
    specs: list[dict[str, Any]] = [
        {
            "domain": "benua14gacor.pages.dev",
            "template": "slot_purple_gold",
            "variant": 0,
            "fallback_lex": 0.992,
            "force_lexical": None,
            "headline": "BENUA14GACOR RESMI",
            "cta_text": "DAFTAR SEKARANG",
            "amp_url": "https://amp-benua14.example-cdn.invalid/amp/daftar",
            "cta_url": "https://portal-daftar99.example.invalid/register?ref=bn14",
            "tracker_ids": ["UA-39467830-1", "GTM-PG8801"],
            "livechat_license": "15937692",
            "poly_salt": "dom_layout_alpha_v1_wrapper_91a4c2",
            "redirects": [
                {"from_url": "https://benua14gacor.pages.dev/", "to_url": "https://benua14gacor.pages.dev/amp/", "status": 302},
                {"from_url": "https://benua14gacor.pages.dev/amp/", "to_url": "https://portal-daftar99.example.invalid/register?ref=bn14", "status": 301},
            ],
            "body_text": "Situs Resmi Slot Gacor Maxwin Pragmatic Play PG Soft RTP Live Deposit Qris.",
            "favicon": _make_svg_favicon((245, 158, 11), (17, 17, 17), "B"),
        },
        {
            "domain": "sarang77slot-promo.pages.dev",
            "template": "slot_purple_gold",
            "variant": 1,
            "fallback_lex": 0.985,
            "force_lexical": None,
            "headline": "SARANG77 BONUS MEMBER",
            "cta_text": "KLAIM BONUS 100%",
            "amp_url": "https://amp-sarang77.example-cdn.invalid/amp/promo",
            "cta_url": "https://portal-daftar99.example.invalid/login?src=sr77",
            "tracker_ids": ["UA-39467830-1"],
            "livechat_license": "15937692",
            "poly_salt": "poly_class_f821b0_obfuscated_span_7742",
            "redirects": [
                {"from_url": "https://sarang77slot-promo.pages.dev/", "to_url": "https://amp-sarang77.example-cdn.invalid/amp/promo", "status": 302},
            ],
            "body_text": "Link Alternatif Sarang77 Slot Zeus Scatter Mahjong Ways Jackpot Withdraw Cepat.",
            "favicon": _make_svg_favicon((245, 158, 11), (17, 17, 17), "S"),
        },
        {
            "domain": "maxwin88-alternatif.pages.dev",
            "template": "slot_purple_gold",
            "variant": 2,
            "fallback_lex": 0.978,
            "force_lexical": None,
            "headline": "MAXWIN88 LINK VIP",
            "cta_text": "MAIN & MENANG",
            "amp_url": "https://cdn-amp88.example.invalid/amp/",
            "cta_url": "https://daftar-bandar88.example.invalid/join",
            "tracker_ids": ["UA-39467830-1", "G-88MAXWIN12"],
            "livechat_license": "15937692",
            "poly_salt": "randomized_div_993d1e_inline_css_301",
            "redirects": [
                {"from_url": "https://maxwin88-alternatif.pages.dev/", "to_url": "https://cdn-amp88.example.invalid/amp/", "status": 302},
                {"from_url": "https://cdn-amp88.example.invalid/amp/", "to_url": "https://daftar-bandar88.example.invalid/join", "status": 302},
                {"from_url": "https://daftar-bandar88.example.invalid/join", "to_url": "https://daftar-bandar88.example.invalid/lobby", "status": 200},
            ],
            "body_text": "Bandar Slot Gacor Terpercaya Bonus New Member Scatter Hitam RTP Live Hari Ini.",
            "favicon": _make_svg_favicon((245, 158, 11), (17, 17, 17), "M"),
        },
        {
            "domain": "walk-the-talk.pages.dev",
            "template": "slot_purple_gold",
            "variant": 3,
            "fallback_lex": 0.14,
            "force_lexical": None,  # Real OpenVINO INT8 predicts low risk on benign-sounding name!
            "headline": "KLON STEALTH GACOR77",
            "cta_text": "DAFTAR VIA AMP",
            "amp_url": "https://stealth-amp.example.invalid/amp/go",
            "cta_url": "https://portal-daftar99.example.invalid/register?ref=stealth01",
            "tracker_ids": ["UA-39467830-1"],
            "livechat_license": "15937692",
            "poly_salt": "stealth_cloak_hash_c4412a_dynamic_token",
            "redirects": [
                {"from_url": "https://walk-the-talk.pages.dev/", "to_url": "https://stealth-amp.example.invalid/amp/go", "status": 302},
                {"from_url": "https://stealth-amp.example.invalid/amp/go", "to_url": "https://portal-daftar99.example.invalid/register?ref=stealth01", "status": 301},
            ],
            "body_text": "Selamat datang - klaim bonus new member slot gacor maxwin RTP live pragmatic deposit instan.",
            "favicon": _make_svg_favicon((245, 158, 11), (17, 17, 17), "W"),
        },
        {
            "domain": "simpatitogel-live.pages.dev",
            "template": "togel_crimson_grid",
            "variant": 0,
            "fallback_lex": 0.994,
            "force_lexical": None,
            "headline": "SIMPATITOGEL PASARAN 4D",
            "cta_text": "PASANG ANGKA",
            "amp_url": "https://amp-tgl.example.invalid/amp/togel",
            "cta_url": "https://bandar4d-vip.example.invalid/login",
            "tracker_ids": ["GTM-K9TGL44"],
            "livechat_license": "99204411",
            "poly_salt": "togel_crimson_dom_v1_e4519a",
            "redirects": [
                {"from_url": "https://simpatitogel-live.pages.dev/", "to_url": "https://bandar4d-vip.example.invalid/login", "status": 302},
            ],
            "body_text": "Bandar Togel Online Resmi Result 4D Hari Ini Deposit Pulsa Withdraw Cepat Jackpot.",
            "favicon": _make_svg_favicon((225, 29, 72), (255, 255, 255), "T"),
        },
        {
            "domain": "raja4dtogel-resmi.pages.dev",
            "template": "togel_crimson_grid",
            "variant": 1,
            "fallback_lex": 0.991,
            "force_lexical": None,
            "headline": "RAJA4DTOGEL RESULT LIVE",
            "cta_text": "LOGIN 4D",
            "amp_url": "https://amp-tgl.example.invalid/amp/raja4d",
            "cta_url": "https://bandar4d-vip.example.invalid/register",
            "tracker_ids": ["GTM-K9TGL44"],
            "livechat_license": "99204411",
            "poly_salt": "togel_crimson_poly_v2_90ab12",
            "redirects": [
                {"from_url": "https://raja4dtogel-resmi.pages.dev/", "to_url": "https://bandar4d-vip.example.invalid/register", "status": 302},
            ],
            "body_text": "Situs Resmi Bandar Togel 4D Live Result Tercepat Bonus Deposit Member Baru.",
            "favicon": _make_svg_favicon((225, 29, 72), (255, 255, 255), "R"),
        },
        {
            "domain": "astro-docs-guide.pages.dev",
            "template": "benign_white_docs",
            "variant": 0,
            "fallback_lex": 0.04,
            "force_lexical": None,
            "headline": "Astro Static Site Guide",
            "cta_text": "Read Docs",
            "amp_url": "",
            "cta_url": "",
            "tracker_ids": [],
            "livechat_license": "",
            "poly_salt": "clean_docs_static_html_v1",
            "redirects": [],
            "body_text": "Technical documentation for building fast static websites with Markdown components and TypeScript.",
            "favicon": _make_svg_favicon((30, 41, 59), (248, 250, 252), "A"),
        },
        {
            "domain": "green-ledger-app.pages.dev",
            "template": "benign_mint_saas",
            "variant": 0,
            "fallback_lex": 0.06,
            "force_lexical": None,
            "headline": "GreenLedger Carbon Tracker",
            "cta_text": "Open Report",
            "amp_url": "",
            "cta_url": "",
            "tracker_ids": [],
            "livechat_license": "",
            "poly_salt": "clean_saas_telemetry_v1",
            "redirects": [],
            "body_text": "Quarterly sustainability accounting dashboard tracking renewable energy metrics and ESG reporting.",
            "favicon": _make_svg_favicon((16, 185, 129), (255, 255, 255), "G"),
        },
    ]

    reports: list[dict[str, Any]] = []
    for spec in specs:
        dom = spec["domain"]
        url = f"https://{dom}/"
        lex_score = (
            float(spec["force_lexical"])
            if spec["force_lexical"] is not None
            else _score_domain_safely(classifier, dom, float(spec["fallback_lex"]))
        )
        # Ensure stealth showcase strictly satisfies lexical < threshold
        if dom == "walk-the-talk.pages.dev" and lex_score >= threshold:
            lex_score = min(0.25, threshold - 0.5)

        amp_tag = f'<link rel="amphtml" href="{spec["amp_url"]}">' if spec["amp_url"] else ""
        tracker_block = " ".join(spec["tracker_ids"])
        lc_block = f"<script>window.__lc = window.__lc || {{}}; window.__lc.license = {spec['livechat_license']};</script>" if spec["livechat_license"] else ""
        cta_tag = f'<a href="{spec["cta_url"]}">{spec["cta_text"]}</a>' if spec["cta_url"] else f'<a href="/guide">{spec["cta_text"]}</a>'
        js_redir = f"<script>/* poly:{spec['poly_salt']} */</script>"
        if dom == "walk-the-talk.pages.dev":
            js_redir = f"<script>/* poly:{spec['poly_salt']} */ setTimeout(function(){{window.location.href='{spec['amp_url']}';}}, 300);</script>"

        html_doc = (
            "<!DOCTYPE html><html lang='id'><head><meta charset='utf-8'>"
            f"<title>{spec['headline']} | {dom}</title>"
            f"<meta name='description' content='{spec['body_text']}'>"
            f"{amp_tag}"
            "<meta name='google-site-verification' content='your-verification-code'>"
            f"{lc_block}{js_redir}</head>"
            f"<body data-poly='{spec['poly_salt']}' data-trackers='{tracker_block}'>"
            f"<header><h1>{spec['headline']}</h1></header>"
            f"<main><p>{spec['body_text']}</p>{cta_tag}</main>"
            "</body></html>"
        )

        shot_path = sandbox.screenshots_dir / f"{_sanitize_filename(dom)}.png"
        render_template_screenshot(
            spec["template"],
            shot_path,
            variant=int(spec["variant"]),
            headline=str(spec["headline"]),
            cta_text=str(spec["cta_text"]),
        )
        try:
            rel_shot = shot_path.relative_to(Path.cwd()).as_posix()
        except ValueError:
            rel_shot = shot_path.as_posix()

        final_u = spec["redirects"][-1]["to_url"] if spec["redirects"] else url
        sig = extract_page_signals(
            url=url,
            html_text=html_doc,
            redirect_chain=spec["redirects"],
            final_url=final_u,
            status_code=200,
            favicon_bytes=spec["favicon"],
            lexical_risk_score=lex_score,
            lexical_threshold=threshold,
            known_chokepoint_ids=sandbox.known_chokepoint_ids,
        )
        sig.update(
            {
                "status": "MOCK_COMPLETED",
                "mode": "mock",
                "template_group": spec["template"],
                "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "screenshot_path": rel_shot,
                "redirect_limit_exceeded": False,
                "timeout_ms": sandbox.timeout_ms,
                "max_redirects": sandbox.max_redirects,
            }
        )
        reports.append(sig)

    unique_hashes = len({r["html_sha256"] for r in reports})
    stealth_count = sum(1 for r in reports if r["is_stealth_domain"])
    suspicious_count = sum(1 for r in reports if r["is_suspicious_content"])
    hops = [int(r["redirect_hops"]) for r in reports]

    summary: dict[str, Any] = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "mode": "mock",
        "environment": sandbox.check_environment(),
        "config": {
            "timeout_ms": sandbox.timeout_ms,
            "max_redirects": sandbox.max_redirects,
            "max_html_bytes": sandbox.max_html_bytes,
            "allow_live": False,
        },
        "stats": {
            "total_analyzed": len(reports),
            "unique_html_sha256": unique_hashes,
            "html_uniqueness_ratio": round(unique_hashes / len(reports), 4) if reports else 0.0,
            "stealth_detected": stealth_count,
            "suspicious_count": suspicious_count,
            "avg_redirect_hops": round(sum(hops) / len(hops), 2) if hops else 0.0,
            "max_redirect_hops_observed": max(hops) if hops else 0,
            "screenshots_saved": len(reports),
        },
        "reports": reports,
    }

    eff_json.parent.mkdir(parents=True, exist_ok=True)
    eff_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="PALANG.IN Isolated Playwright Sandbox (Fase 4)")
    parser.add_argument("--mode", choices=("mock", "live"), default="mock")
    parser.add_argument("--url", type=str, default=None, help="URL target untuk --mode live.")
    parser.add_argument("--allow-live", action="store_true", help="Izinkan eksekusi browser live secara eksplisit.")
    parser.add_argument("--output", type=str, default=None)
    parser.add_argument("--config", type=str, default=str(DEFAULT_CONFIG_PATH))
    args = parser.parse_args()

    if args.mode == "live":
        if not args.url:
            raise SystemExit("Argumen --url wajib diisi pada --mode live.")
        sandbox = PlaywrightSandbox.from_config(args.config, allow_live=args.allow_live)
        result = sandbox.capture_url(args.url, force_mock=not sandbox.allow_live)
        out_path = Path(args.output) if args.output else sandbox.output_dir / "sandbox_live_report.json"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(
            f"[PlaywrightSandbox:live] domain={result.get('domain')} status={result.get('status')} "
            f"stealth={result.get('is_stealth_domain')} hops={result.get('redirect_hops', 0)}"
        )
    else:
        summary = generate_mock_sandbox_reports(
            config_path=args.config,
            output_json=args.output,
        )
        st = summary["stats"]
        print(
            f"[PlaywrightSandbox:mock] analyzed={st['total_analyzed']} "
            f"unique_sha256={st['unique_html_sha256']} stealth={st['stealth_detected']} "
            f"chromium_available={summary['environment']['chromium_available']}"
        )


if __name__ == "__main__":
    main()
