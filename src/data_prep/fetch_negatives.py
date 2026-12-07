"""Automated negative dataset preparation for PALANG.IN (Fase 1).

Prepares:
1. `data/raw/tranco_top100k.csv` (headerless `rank,domain`, cleaned and capped at 100k).
2. `data/raw/legitimate_pages_dev.csv` (`domain,source,collected_at`) collected from
   high-trust developer/community sources (HackerNews, GitHub, npm, crates.io, Wikidata,
   with strictly-filtered CrUX/Wayback fallback) and filtered against judol/spam domains.
3. `data/processed/fetch_summary.json` summarizing counts and drops per source.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit

import pandas as pd
import requests
import yaml

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


DEFAULT_CONFIG_PATH = Path("config/settings.yaml")
USER_AGENT = "PALANG-IN-DataPrep/1.0 (+https://github.com/palang-in)"

# Benign words that intentionally contain short gambling-like substrings
# (e.g., `bet`, `win`, `slot`, `toto`) so legitimate developer sites survive filtering.
BENIGN_SUBSTRING_ALLOWLIST: tuple[str, ...] = (
    "alphabet",
    "bethesda",
    "better",
    "bettington",
    "tibet",
    "tailwind",
    "windows",
    "window",
    "sloth",
    "slotted",
    "slotting",
    "timeslot",
    "totoro",
    "prototype",
    "prototyping",
    "phototype",
    "aristotle",
    "teetotal",
    "spine",
    "spindle",
    "bootstrap",
    "typescript",
    "javascript",
    "github",
    "gitlab",
    "cloudflare",
    "database",
    "metadata",
    "update",
    "candidate",
    "mandate",
    "golden",
    "richmond",
    "superhero",
    "megabyte",
    "amp-toolkit",
    "amphtml",
)

BASE_GAMBLING_SUBSTRINGS: tuple[str, ...] = (
    "togel",
    "gacor",
    "maxwin",
    "judol",
    "judi",
    "casino",
    "kasino",
    "sbobet",
    "pragmatic",
    "habanero",
    "pgsoft",
    "joker123",
    "idnplay",
    "pay4d",
    "baccarat",
    "roulette",
    "sabung",
    "parlay",
    "taruhan",
    "bokep",
    "freebet",
    "freespin",
    "lotto",
    "lotre",
    "poipet",
    "boskode",
    "rtpkhu",
    "poker",
    "jackpot",
    "scatter",
    "qiuqiu",
    "capsa",
    "ceme",
    "linkalternatif",
    "link-alternatif",
    "mahjongways",
    "gateofolympus",
    "gatesofolympus",
    "starlightprincess",
    "infini88",
    "serverthailand",
    "server-thailand",
    "serverkamboja",
    "depo10k",
    "depo25k",
    "depositpulsa",
    "angkajitu",
    "angka-jitu",
    "totomacau",
    "totogel",
    "togelers",
    "paito",
    "livedraw",
    "live-draw",
    "bonusnewmember",
    "sweetbonanza",
    "wildbandito",
    "spaceman88",
    "zeus88",
    "olympus88",
    "sportsbook",
    "sv388",
    "s128",
    "cockfight",
    "sicbo",
    "dingdong",
    "dominoqq",
    "pkvgames",
    "porn",
    "xxx",
    "hentai",
    "escort",
    "seksbot",
    "doodstream",
    "videyi",
    "videyl",
    "videyn",
    "videylokal",
    "xemchua",
    "antinawala",
    "nawala",
    "cskh",
    "78win",
    "new88",
    "hi88",
    "f168",
    "mb66",
    "jun88",
    "bandot",
    "wdbos",
    "olxkilat",
    "pinjol",
    "phish",
    "bandar",
    "rungkad",
    "wede",
    "autojp",
    "jamgacor",
    "mixparlay",
    "hkpools",
    "sgppools",
    "sdypools",
    "alexistogel",
    "mawartoto",
    "olxtoto",
    "dewabet",
    "royaltoto",
    "sultantoto",
    "rajatoto",
    "macantoto",
    "nagatoto",
    "briototo",
    "bobototo",
    "hokibet",
    "cuanbet",
    "betify",
    "bosplay",
    "slotmania",
    "slotozilla",
    "slotcatalog",
    "freeslots",
    "demoslot",
)

_SLOT_RE = re.compile(r"(?<!time)slot(?!h|ted|ting)")
_BASE_TOKEN_RE = re.compile(
    r"(?:^|[-.])(toto|rtp|mpo|hoki|cuan|4d|qq|jp|depo|betting|bet\d+|win\d+|"
    r"toto\d+|slot\d+|king\d+|dewa\d+|raja\d+|sultan\d+|bos\d+|vip\d+|pro\d+)(?:$|[-.])"
)
_BASE_TOTO_RE = re.compile(r"toto")
_BASE_MIRROR_RE = re.compile(
    r"(?:-(?:com|net|xyz|cfd|icu|bet|win|club|asia)(?:-[a-z0-9]{2,8})?|"
    r"-(?:org|id|site|online|vip|pro|live|info|top|me|cc|shop|store)-[0-9a-f]{4,8})$"
)

_STRICT_MIRROR_RE = re.compile(
    r"-(?:com|net|org|id|xyz|site|online|vip|pro|live|info|top|me|cc|win|bet|club|asia|shop|store|cfd|icu)(?:-[a-z0-9]{2,8})?$"
)
_STRICT_PREFIX_RE = re.compile(
    r"^(?:login|daftar|link|alternatif|situs|agen|rtp|amp|lp|promo|bonus|official|resmi|"
    r"server|dewa|raja|sultan|bos|kakek|petir|mahjong|garuda|macan|naga|harimau|kaisar|"
    r"juragan|jawara|mantap|gampang|menang|untung|receh|jepe|pola|syair|prediksi|keluaran|"
    r"colok|shio|bola|spbo|livescore|poipet|kamboja|thailand|kripto|dana|ovo|gopay|qris|pulsa)-"
)
_STRICT_LUCKY_NUM_RE = re.compile(
    r"(?:33|69|77|88|89|99|123|138|168|178|188|189|228|303|365|368|555|666|699|777|"
    r"808|888|899|999|1234|4d|3d|2d)"
)
_STRICT_AMP_RE = re.compile(r"(?:^|[-0-9])amp|amp(?:[-0-9]|$)|amp[a-z]{3,}")
_STRICT_EMBEDDED_RE = re.compile(
    r"(?:bet|toto|hoki|cuan|dewa|raja|sultan|win\d|vip|gacor|bonanza|olympus|zeus|"
    r"aztec|neko|mahjong|macau|hk-|sgp-|sdy-|idn|mpo|qq|pkv|dana|pulsa|jitu|resmi|"
    r"daftar|login|linkalt|alternatif|situs|agen|play\d|spin\d|luck\d|cash|money|rich|"
    r"gold\d|mega\d|super\d|uytin|khuyenmai|dangky|dangnhap|nhacai|linkvao|xoso|nohu|"
    r"taixiu|kekalahan|asuransi|bermain|eksklusif|kenapa|bingung|udah|cakap|capek|"
    r"pemuda|percayakan|selamat|sukses|gokil|mantap|aseli|bosku|preman|sikat|warung|"
    r"badak|pohonemas|datok|suhu|shio|kilat|silapak|olx|warga|senang|sering|iptv|"
    r"stream|flix|kino|movie|anime|crack|hack|cheat|modapk)"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-f]{8,}$")
_TRAILING_HEX_HASH_RE = re.compile(r"-[0-9a-f]{6,}$")
_STRICT_SHORT_RAND_SUFFIX_RE = re.compile(r"-(?:cd|0[0-9]|(?=[a-z0-9]{3}$)[a-z]*[0-9][a-z0-9]*)$")
_VALID_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PAGES_DEV_URL_RE = re.compile(r"https?://([a-z0-9.-]+\.pages\.dev)", re.IGNORECASE)
_SEO_SPAM_RE = re.compile(
    r"(?:affordable|low-?cost|cheap)[a-z0-9-]*(?:auto-?|car-?)?insurance"
)
_INTL_BETTING_RE = re.compile(
    r"(?:^|[-.])(?:bet365|bet88|betway|betfair|betano|betsson|betclic|betmgm|"
    r"1xbet|22bet|10bet|888sport|888casino|bwin|unibet|paddypower|draftkings|fanduel|"
    r"roobet|bcgame|dafabet|fun88|w88|m88|fb88|parimatch|melbet|mostbet|linebet|"
    r"sportingbet|williamhill|ladbrokes|skybet|betvictor|codere|superbet|novibet|"
    r"betfred|marathonbet|bodog|bovada|betonline|mybookie|cloudbet|okbet|takbet|"
    r"jugabet|apuesta|betking|bet9ja|sportybet|1win|4rabet|rajabets|sizzling-hot)(?:$|[.-]|[0-9])"
)
_UNAMBIGUOUS_TOKEN_RE = re.compile(
    r"(?:^|[-.])(betting|bet\d+|toto\d+|slot\d+)(?:$|[-.])"
)

SOURCE_PRIORITY: dict[str, int] = {
    "github_api": 1,
    "hackernews": 2,
    "npm_registry": 3,
    "crates_io": 4,
    "wikidata": 5,
    "crux_top_lists": 6,
    "wayback_cdx": 7,
    "existing_cache": 8,
}


def load_settings(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    """Load YAML project configuration."""
    with Path(config_path).open("r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def normalize_domain(raw: str) -> str:
    """Normalize raw URL/domain into lowercase hostname without scheme or leading www."""
    if not isinstance(raw, str):
        return ""
    text = raw.strip().lower()
    if not text:
        return ""

    if "://" in text:
        text = text.split("://", 1)[1]
    elif text.startswith("//"):
        text = text[2:]

    for sep in ("/", "?", "#"):
        if sep in text:
            text = text.split(sep, 1)[0]

    if "@" in text:
        text = text.rsplit("@", 1)[-1]

    # Strip explicit :port only when a single colon separates host and numeric port.
    if text.count(":") == 1:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            text = host_part

    while text.startswith("*."):
        text = text[2:]
    text = text.strip(". \t\r\n")
    if not text:
        return ""

    try:
        text = text.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""

    labels = text.split(".")
    if labels[0] == "www" and len(labels) >= 3:
        text = ".".join(labels[1:])
    return text


def is_valid_hostname(domain: str) -> bool:
    """Validate normalized RFC-like hostname (rejects IPs, localhost, invalid labels)."""
    if not domain or len(domain) < 4 or len(domain) > 253:
        return False
    if ":" in domain:
        return False
    try:
        ipaddress.ip_address(domain)
        return False
    except ValueError:
        pass

    labels = domain.split(".")
    if len(labels) < 2:
        return False
    for label in labels:
        if not _VALID_LABEL_RE.fullmatch(label):
            return False

    tld = labels[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    if not (tld.isalpha() or tld.startswith("xn--")):
        return False
    return True


def extract_hostname_from_url(value: str) -> str:
    """Extract and validate a normalized hostname from a URL or bare domain string."""
    if not isinstance(value, str):
        return ""
    raw = value.strip()
    if not raw or raw.startswith(("mailto:", "javascript:", "data:")):
        return ""

    candidate = raw
    if "://" not in candidate and any(ch in candidate for ch in ("/", "?", "#")):
        candidate = f"http://{candidate.lstrip('/')}"
    if "://" in candidate:
        try:
            parsed = urlsplit(candidate)
            host = parsed.hostname or parsed.netloc
        except ValueError:
            host = candidate
    else:
        host = candidate

    norm = normalize_domain(host or "")
    return norm if is_valid_hostname(norm) else ""


def canonicalize_pages_dev(domain: str) -> str | None:
    """Normalize a `.pages.dev` hostname and collapse 8-hex preview deployment hashes."""
    norm = normalize_domain(domain)
    if not is_valid_hostname(norm) or norm == "pages.dev" or not norm.endswith(".pages.dev"):
        return None
    labels = norm.split(".")
    if len(labels) >= 4 and re.fullmatch(r"[0-9a-f]{8}", labels[0]):
        collapsed = ".".join(labels[1:])
        if collapsed != "pages.dev" and collapsed.endswith(".pages.dev") and is_valid_hostname(collapsed):
            return collapsed
    return norm


def _mask_benign_words(text: str) -> str:
    allow_set = set(BENIGN_SUBSTRING_ALLOWLIST)
    parts = re.split(r"([.-])", text)
    masked_parts: list[str] = []
    for part in parts:
        if part in (".", "-", ""):
            masked_parts.append(part)
        elif part in allow_set:
            masked_parts.append("~")
        else:
            masked_parts.append(part)
    return "".join(masked_parts)


def is_unambiguous_gambling_or_adult(domain: str) -> tuple[bool, str]:
    """High-precision filter safe to apply across all Tranco ranks including <= 10k."""
    norm = normalize_domain(domain)
    if not norm:
        return True, "empty_domain"

    masked = _mask_benign_words(norm)
    sub = norm[: -len(".pages.dev")] if norm.endswith(".pages.dev") else norm.rsplit(".", 1)[0]
    sub_masked = _mask_benign_words(sub)

    for kw in BASE_GAMBLING_SUBSTRINGS:
        if kw in masked:
            return True, f"kw:{kw}"
    if _SLOT_RE.search(masked):
        return True, "kw:slot"
    if _BASE_TOTO_RE.search(masked):
        return True, "kw:toto"
    if _INTL_BETTING_RE.search(norm):
        return True, "intl_betting"
    tok = _UNAMBIGUOUS_TOKEN_RE.search(sub_masked)
    if tok:
        return True, f"token:{tok.group(1)}"
    return False, ""


def is_suspicious_domain(domain: str, strict: bool = False) -> tuple[bool, str]:
    """Return `(True, reason)` if domain matches gambling/adult/spam patterns."""
    norm = normalize_domain(domain)
    if not norm:
        return True, "empty_domain"

    unamb_flag, unamb_reason = is_unambiguous_gambling_or_adult(norm)
    if unamb_flag:
        return True, unamb_reason

    sub = norm[: -len(".pages.dev")] if norm.endswith(".pages.dev") else norm.rsplit(".", 1)[0]
    sub_masked = _mask_benign_words(sub)

    if _SEO_SPAM_RE.search(sub):
        return True, "seo_spam_insurance"

    token_match = _BASE_TOKEN_RE.search(sub_masked)
    if token_match:
        return True, f"token:{token_match.group(1)}"

    if _BASE_MIRROR_RE.search(sub):
        return True, "mirror_suffix"

    if strict:
        if _STRICT_MIRROR_RE.search(sub):
            return True, "strict_mirror_suffix"
        if _STRICT_PREFIX_RE.search(sub):
            return True, "strict_prefix"
        if _STRICT_AMP_RE.search(sub_masked):
            return True, "strict_amp"
        if _STRICT_LUCKY_NUM_RE.search(sub):
            return True, "strict_lucky_num"
        if _STRICT_EMBEDDED_RE.search(sub_masked):
            return True, "strict_embedded_kw"

        first_label = sub.split(".")[0]
        if _HEX_ONLY_RE.fullmatch(first_label):
            return True, "strict_pure_hex"
        if _TRAILING_HEX_HASH_RE.search(first_label):
            return True, "strict_hex_hash"
        if _STRICT_SHORT_RAND_SUFFIX_RE.search(first_label) and len(first_label) >= 8:
            return True, "strict_short_rand_suffix"
        digit_count = sum(ch.isdigit() for ch in first_label)
        if len(first_label) >= 5 and (digit_count / len(first_label)) >= 0.40:
            return True, "strict_high_digit_ratio"
        if len(first_label) >= 18 and "-" not in first_label and (digit_count / len(first_label)) >= 0.25:
            return True, "strict_long_dense_digits"

    return False, ""


def _text_has_gambling_terms(text: str) -> bool:
    if not text:
        return False
    low = _mask_benign_words(text.lower())
    for kw in BASE_GAMBLING_SUBSTRINGS:
        if kw in low:
            return True
    if _SLOT_RE.search(low) or _BASE_TOTO_RE.search(low):
        return True
    for word in ("judol", "togel", "gacor", "maxwin", "slot", "casino", "sbobet", "bokep", "taruhan"):
        if word in low:
            return True
    return False


def load_tranco_csv(path: Path) -> pd.DataFrame:
    """Load Tranco CSV (`rank,domain`), automatically detecting an optional header."""
    with Path(path).open("r", encoding="utf-8", errors="ignore") as fh:
        first_line = fh.readline().strip().lower()
    has_header = first_line.startswith("rank,") or "domain" in first_line
    df = pd.read_csv(
        path,
        header=0 if has_header else None,
        names=["rank", "domain"] if not has_header else None,
        dtype={"domain": str},
        low_memory=False,
    )
    if list(df.columns[:2]) != ["rank", "domain"]:
        df = df.iloc[:, :2].copy()
        df.columns = ["rank", "domain"]
    df["rank"] = pd.to_numeric(df["rank"], errors="coerce")
    df = df.dropna(subset=["rank", "domain"]).copy()
    df["rank"] = df["rank"].astype(int)
    return df


def _load_positive_domain_sets(domains_csv: Path) -> tuple[set[str], set[str]]:
    if not domains_csv.exists():
        return set(), set()
    df = pd.read_csv(domains_csv, usecols=["fqdn"], dtype={"fqdn": str}, low_memory=False)
    pos_fqdns: set[str] = set()
    pos_pages_projects: set[str] = set()
    for raw in df["fqdn"].dropna():
        norm = normalize_domain(str(raw))
        if norm:
            pos_fqdns.add(norm)
            canon_pd = canonicalize_pages_dev(norm)
            if canon_pd:
                pos_pages_projects.add(".".join(canon_pd.split(".")[-3:]))
    return pos_fqdns, pos_pages_projects


def prepare_tranco(
    tranco_csv: Path,
    tranco_backup_csv: Path,
    domains_csv: Path,
    tranco_url: str,
    top_n: int = 100_000,
    safe_rank_cutoff: int = 10_000,
    timeout_sec: int = 20,
    force_download: bool = False,
    offline: bool = False,
) -> dict:
    """Ensure clean `tranco_top100k.csv` (backing up original 1M file first)."""
    tranco_backup_csv.parent.mkdir(parents=True, exist_ok=True)
    tranco_csv.parent.mkdir(parents=True, exist_ok=True)

    source_mode = "local_existing"
    if tranco_csv.exists() and not force_download:
        df_existing = load_tranco_csv(tranco_csv)
        if len(df_existing) > top_n:
            if not tranco_backup_csv.exists():
                df_existing.to_csv(tranco_backup_csv, index=False, header=False)
            df_raw = df_existing
            source_mode = "trimmed_from_local_1m"
        elif tranco_backup_csv.exists():
            df_raw = load_tranco_csv(tranco_backup_csv)
            source_mode = "rebuilt_from_local_backup"
        else:
            df_raw = df_existing
    elif tranco_backup_csv.exists() and not force_download:
        df_raw = load_tranco_csv(tranco_backup_csv)
        source_mode = "rebuilt_from_local_backup"
    else:
        if offline:
            raise FileNotFoundError(
                f"Tranco file missing at {tranco_csv} and --offline specified."
            )
        resp = requests.get(
            tranco_url,
            headers={"User-Agent": USER_AGENT},
            timeout=timeout_sec,
        )
        resp.raise_for_status()
        with zipfile.ZipFile(io.BytesIO(resp.content)) as zf:
            csv_names = [n for n in zf.namelist() if n.endswith(".csv")]
            if not csv_names:
                raise ValueError("Downloaded Tranco archive does not contain a CSV file.")
            with zf.open(csv_names[0]) as csv_fh:
                tranco_backup_csv.write_bytes(csv_fh.read())
        df_raw = load_tranco_csv(tranco_backup_csv)
        source_mode = "downloaded_tranco_1m"

    pos_fqdns, _ = _load_positive_domain_sets(domains_csv)
    raw_count = int(len(df_raw))
    df_raw = df_raw.sort_values("rank", kind="mergesort")

    kept_rows: list[tuple[int, str]] = []
    seen_domains: set[str] = set()
    dropped_invalid = 0
    dropped_dup = 0
    dropped_overlap = 0
    dropped_suspicious_top = 0
    dropped_suspicious = 0

    for rank, raw_dom in zip(df_raw["rank"].tolist(), df_raw["domain"].tolist()):
        dom = normalize_domain(str(raw_dom))
        if not is_valid_hostname(dom):
            dropped_invalid += 1
            continue
        if dom in seen_domains:
            dropped_dup += 1
            continue
        if rank <= safe_rank_cutoff:
            unamb_susp, _ = is_unambiguous_gambling_or_adult(dom)
            if unamb_susp:
                dropped_suspicious_top += 1
                continue
        else:
            if dom in pos_fqdns:
                dropped_overlap += 1
                continue
            suspicious, _ = is_suspicious_domain(dom, strict=False)
            if suspicious:
                dropped_suspicious += 1
                continue
        seen_domains.add(dom)
        kept_rows.append((int(rank), dom))
        if len(kept_rows) >= top_n:
            break

    out_df = pd.DataFrame(kept_rows, columns=["rank", "domain"])
    out_df.to_csv(tranco_csv, index=False, header=False)

    return {
        "source_mode": source_mode,
        "raw_rows": raw_count,
        "output_rows": int(len(out_df)),
        "backup_path": str(tranco_backup_csv) if tranco_backup_csv.exists() else None,
        "dropped_invalid": dropped_invalid,
        "dropped_duplicate": dropped_dup,
        "dropped_pos_overlap_gt_cutoff": dropped_overlap,
        "dropped_suspicious_top_cutoff": dropped_suspicious_top,
        "dropped_suspicious_gt_cutoff": dropped_suspicious,
        "safe_rank_cutoff": safe_rank_cutoff,
    }


def collect_github_pages_dev(timeout_sec: int = 20) -> tuple[list[str], str | None]:
    """Collect real `.pages.dev` project homepages from GitHub Repository Search API."""
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"

    queries: list[tuple[str, str, int]] = [
        ('"pages.dev" in:homepage stars:>=5', "stars", 3),
        ('"pages.dev" in:homepage stars:1..4', "updated", 3),
        ('"pages.dev" in:homepage stars:0', "updated", 2),
    ]

    found: list[str] = []
    errors: list[str] = []
    for query_str, sort_by, max_pages in queries:
        for page in range(1, max_pages + 1):
            try:
                resp = requests.get(
                    "https://api.github.com/search/repositories",
                    params={
                        "q": query_str,
                        "sort": sort_by,
                        "order": "desc",
                        "per_page": 100,
                        "page": page,
                    },
                    headers=headers,
                    timeout=timeout_sec,
                )
                if resp.status_code in (403, 429):
                    errors.append(f"HTTP {resp.status_code} rate-limited at '{query_str}' p{page}")
                    return found, "; ".join(errors)
                resp.raise_for_status()
                items = resp.json().get("items", [])
                if not items:
                    break
                for item in items:
                    meta_text = f"{item.get('name', '')} {item.get('description') or ''}"
                    if _text_has_gambling_terms(meta_text):
                        continue
                    hp = item.get("homepage") or ""
                    host = extract_hostname_from_url(hp)
                    if host and host.endswith(".pages.dev"):
                        found.append(host)
                remaining = int(resp.headers.get("X-RateLimit-Remaining", "1"))
                if not token and remaining <= 1:
                    break
                if not token:
                    time.sleep(0.8)
            except Exception as exc:
                errors.append(f"'{query_str}' p{page}: {exc}")
                break

    return found, "; ".join(errors) if errors else None


def collect_hackernews_pages_dev(timeout_sec: int = 20) -> tuple[list[str], str | None]:
    """Collect `.pages.dev` domains from Hacker News stories and comments across time slices."""
    found: list[str] = []
    errors: list[str] = []

    # Time slices (epoch seconds) cover 2021..2027 without hitting Algolia's 1000-hit window cap.
    time_windows: tuple[tuple[int, int], ...] = (
        (1609459200, 1704067200),  # 2021-01-01 to 2024-01-01
        (1704067200, 1735689600),  # 2024-01-01 to 2025-01-01
        (1735689600, 1767225600),  # 2025-01-01 to 2026-01-01
        (1767225600, 1830297600),  # 2026-01-01 to 2028-01-01
    )

    for endpoint in (
        "https://hn.algolia.com/api/v1/search_by_date",
        "https://hn.algolia.com/api/v1/search",
    ):
        for tag in ("story", "comment"):
            slices = time_windows if endpoint.endswith("search_by_date") else ((0, 1893456000),)
            for start_ts, end_ts in slices:
                try:
                    params = {
                        "query": "pages.dev",
                        "tags": tag,
                        "hitsPerPage": 1000,
                    }
                    if start_ts > 0:
                        params["numericFilters"] = f"created_at_i>={start_ts},created_at_i<{end_ts}"
                    resp = requests.get(
                        endpoint,
                        params=params,
                        headers={"User-Agent": USER_AGENT},
                        timeout=timeout_sec,
                    )
                    resp.raise_for_status()
                    hits = resp.json().get("hits", [])
                    for hit in hits:
                        title = hit.get("title") or hit.get("story_title") or ""
                        if _text_has_gambling_terms(title):
                            continue
                        url_val = hit.get("url") or ""
                        if url_val:
                            host = extract_hostname_from_url(url_val)
                            if host and host.endswith(".pages.dev"):
                                found.append(host)
                        text_blob = f"{hit.get('story_text') or ''} {hit.get('comment_text') or ''}"
                        if "pages.dev" in text_blob.lower():
                            for match in _PAGES_DEV_URL_RE.findall(text_blob):
                                host = extract_hostname_from_url(match)
                                if host and host.endswith(".pages.dev"):
                                    found.append(host)
                except Exception as exc:
                    errors.append(f"{tag} [{start_ts},{end_ts}): {exc}")

    return found, "; ".join(errors) if errors else None


def collect_npm_pages_dev(timeout_sec: int = 20) -> tuple[list[str], str | None]:
    """Collect `.pages.dev` package documentation/homepages from npm registry."""
    found: list[str] = []
    errors: list[str] = []
    for offset in (0, 250, 500, 750, 1000):
        try:
            resp = requests.get(
                "https://registry.npmjs.org/-/v1/search",
                params={"text": "pages.dev", "size": 250, "from": offset},
                headers={"User-Agent": USER_AGENT},
                timeout=timeout_sec,
            )
            resp.raise_for_status()
            objects = resp.json().get("objects", [])
            if not objects:
                break
            for obj in objects:
                pkg = obj.get("package", {})
                meta = f"{pkg.get('name', '')} {pkg.get('description', '')}"
                if _text_has_gambling_terms(meta):
                    continue
                links = pkg.get("links") or {}
                for key in ("homepage", "documentation", "repository"):
                    host = extract_hostname_from_url(links.get(key) or "")
                    if host and host.endswith(".pages.dev"):
                        found.append(host)
        except Exception as exc:
            errors.append(f"offset={offset}: {exc}")
            break
    return found, "; ".join(errors) if errors else None


def collect_crates_pages_dev(timeout_sec: int = 20) -> tuple[list[str], str | None]:
    """Collect `.pages.dev` Rust crate homepages/documentation from crates.io API."""
    found: list[str] = []
    errors: list[str] = []
    for page in (1, 2, 3):
        try:
            resp = requests.get(
                "https://crates.io/api/v1/crates",
                params={"q": "pages.dev", "per_page": 100, "page": page},
                headers={"User-Agent": USER_AGENT},
                timeout=timeout_sec,
            )
            resp.raise_for_status()
            crates = resp.json().get("crates", [])
            if not crates:
                break
            for crate in crates:
                meta = f"{crate.get('name', '')} {crate.get('description') or ''}"
                if _text_has_gambling_terms(meta):
                    continue
                for key in ("homepage", "documentation"):
                    host = extract_hostname_from_url(crate.get(key) or "")
                    if host and host.endswith(".pages.dev"):
                        found.append(host)
        except Exception as exc:
            errors.append(f"page={page}: {exc}")
            break
    return found, "; ".join(errors) if errors else None


def collect_wikidata_pages_dev(timeout_sec: int = 35) -> tuple[list[str], str | None]:
    """Collect official `.pages.dev` websites linked from Wikidata entities."""
    sparql = (
        "SELECT DISTINCT ?site WHERE { "
        "?item wdt:P856 ?site . "
        'FILTER(CONTAINS(LCASE(STR(?site)), ".pages.dev")) '
        "} LIMIT 2000"
    )
    try:
        resp = requests.get(
            "https://query.wikidata.org/sparql",
            params={"query": sparql, "format": "json"},
            headers={
                "User-Agent": USER_AGENT,
                "Accept": "application/sparql-results+json",
            },
            timeout=timeout_sec,
        )
        resp.raise_for_status()
        bindings = resp.json().get("results", {}).get("bindings", [])
        found = []
        for row in bindings:
            uri = row.get("site", {}).get("value", "")
            host = extract_hostname_from_url(uri)
            if host and host.endswith(".pages.dev"):
                found.append(host)
        return found, None
    except Exception as exc:
        return [], str(exc)


def collect_crux_pages_dev(
    timeout_sec: int = 30,
    max_items: int = 12000,
) -> tuple[list[str], str | None]:
    """Stream CrUX global top-list CSV.gz and extract `.pages.dev` origins."""
    urls = (
        "https://github.com/zakird/crux-top-lists/raw/main/data/global/current.csv.gz",
        "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz",
    )
    errors: list[str] = []
    for url in urls:
        try:
            with requests.get(
                url,
                headers={"User-Agent": USER_AGENT},
                stream=True,
                timeout=timeout_sec,
            ) as resp:
                resp.raise_for_status()
                resp.raw.decode_content = False
                found: list[str] = []
                with gzip.GzipFile(fileobj=resp.raw) as gz:
                    for raw_line in io.TextIOWrapper(gz, encoding="utf-8", errors="ignore"):
                        if ".pages.dev" not in raw_line.lower():
                            continue
                        origin = raw_line.strip().split(",", 1)[0]
                        host = extract_hostname_from_url(origin)
                        if host and host.endswith(".pages.dev"):
                            found.append(host)
                            if len(found) >= max_items:
                                break
                return found, None
        except Exception as exc:
            errors.append(f"{url}: {exc}")
    return [], "; ".join(errors)


def collect_wayback_pages_dev(
    timeout_sec: int = 30,
    limit: int = 5000,
) -> tuple[list[str], str | None]:
    """Query Wayback Machine CDX API for HTTP 200 `.pages.dev` hostnames."""
    try:
        resp = requests.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": "*.pages.dev",
                "matchType": "domain",
                "output": "json",
                "fl": "original",
                "collapse": "urlkey",
                "filter": "statuscode:200",
                "limit": limit,
            },
            headers={"User-Agent": USER_AGENT},
            timeout=timeout_sec,
        )
        resp.raise_for_status()
        rows = resp.json()
        found: list[str] = []
        for row in rows[1:]:
            if not row:
                continue
            host = extract_hostname_from_url(str(row[0]))
            if host and host.endswith(".pages.dev"):
                found.append(host)
        return found, None
    except Exception as exc:
        return [], str(exc)


def clean_and_filter_pages_dev(
    candidates: Iterable[tuple[str, str]],
    pos_fqdns: set[str],
    pos_pages_projects: set[str],
    strict_sources: set[str] | None = None,
    target_count: int | None = None,
) -> tuple[list[tuple[str, str]], dict]:
    """Canonicalize, filter suspicious/overlapping `.pages.dev` domains, and deduplicate."""
    if strict_sources is None:
        strict_sources = {"crux_top_lists", "wayback_cdx"}

    # Sort candidates by source trust priority so higher-trust provenance wins on ties.
    ordered = sorted(
        candidates,
        key=lambda item: (SOURCE_PRIORITY.get(item[1], 99), item[0]),
    )

    stats = {
        "raw_candidates": 0,
        "dropped_invalid": 0,
        "dropped_suspicious": 0,
        "dropped_positive_overlap": 0,
        "dropped_duplicate": 0,
        "by_source": {},
    }

    def _bump(source: str, field: str) -> None:
        entry = stats["by_source"].setdefault(
            source,
            {
                "raw": 0,
                "kept": 0,
                "dropped_invalid": 0,
                "dropped_suspicious": 0,
                "dropped_positive_overlap": 0,
                "dropped_duplicate": 0,
            },
        )
        entry[field] += 1

    seen: set[str] = set()
    kept: list[tuple[str, str]] = []

    for raw_domain, source in ordered:
        stats["raw_candidates"] += 1
        _bump(source, "raw")

        canon = canonicalize_pages_dev(raw_domain)
        if not canon:
            stats["dropped_invalid"] += 1
            _bump(source, "dropped_invalid")
            continue

        project_key = ".".join(canon.split(".")[-3:])
        if canon in pos_fqdns or project_key in pos_pages_projects:
            stats["dropped_positive_overlap"] += 1
            _bump(source, "dropped_positive_overlap")
            continue

        use_strict = source in strict_sources
        suspicious, _ = is_suspicious_domain(canon, strict=use_strict)
        if suspicious:
            stats["dropped_suspicious"] += 1
            _bump(source, "dropped_suspicious")
            continue

        if canon in seen:
            stats["dropped_duplicate"] += 1
            _bump(source, "dropped_duplicate")
            continue

        seen.add(canon)
        kept.append((canon, source))
        _bump(source, "kept")

    if target_count is not None and len(kept) > target_count:
        kept = kept[:target_count]

    kept.sort(key=lambda item: (item[0], item[1]))
    stats["final_kept"] = len(kept)
    return kept, stats


def run_fetch_negatives(
    config_path: Path = DEFAULT_CONFIG_PATH,
    offline: bool = False,
    force_tranco: bool = False,
    target_pages_dev: int | None = None,
) -> dict:
    """Execute full negative-data collection and filtering pipeline."""
    if load_dotenv is not None:
        load_dotenv()

    cfg = load_settings(config_path)
    paths = cfg["paths"]
    dp_cfg = cfg["data_prep"]

    domains_csv = Path(paths["domains_csv"])
    tranco_csv = Path(paths["tranco_csv"])
    tranco_backup_csv = Path(paths["tranco_backup_csv"])
    legit_pages_csv = Path(paths["legitimate_pages_dev_csv"])
    fetch_summary_json = Path(paths["fetch_summary_json"])

    target_count = (
        target_pages_dev
        if target_pages_dev is not None
        else int(dp_cfg.get("target_pages_dev_count", 8000))
    )
    min_high_trust_target = int(dp_cfg.get("min_pages_dev_count", 500))
    timeout_sec = int(dp_cfg.get("request_timeout_sec", 20))

    tranco_summary = prepare_tranco(
        tranco_csv=tranco_csv,
        tranco_backup_csv=tranco_backup_csv,
        domains_csv=domains_csv,
        tranco_url=dp_cfg["tranco_url"],
        top_n=int(dp_cfg.get("tranco_top_n", 100_000)),
        safe_rank_cutoff=int(dp_cfg.get("tranco_safe_rank_cutoff", 10_000)),
        timeout_sec=timeout_sec,
        force_download=force_tranco,
        offline=offline,
    )

    pos_fqdns, pos_pages_projects = _load_positive_domain_sets(domains_csv)
    collected: list[tuple[str, str]] = []
    source_errors: dict[str, str] = {}

    if offline:
        if legit_pages_csv.exists():
            existing_df = pd.read_csv(legit_pages_csv, dtype=str)
            for _, row in existing_df.iterrows():
                collected.append(
                    (str(row.get("domain", "")), str(row.get("source", "existing_cache")))
                )
    else:
        primary_collectors = [
            ("hackernews", lambda: collect_hackernews_pages_dev(timeout_sec=timeout_sec)),
            ("github_api", lambda: collect_github_pages_dev(timeout_sec=timeout_sec)),
            ("npm_registry", lambda: collect_npm_pages_dev(timeout_sec=timeout_sec)),
            ("crates_io", lambda: collect_crates_pages_dev(timeout_sec=timeout_sec)),
            ("wikidata", lambda: collect_wikidata_pages_dev(timeout_sec=max(timeout_sec, 35))),
        ]
        for source_name, fn in primary_collectors:
            domains, err = fn()
            if err:
                source_errors[source_name] = err
            for d in domains:
                collected.append((d, source_name))

        # Only tap noisy global traffic lists (CrUX / Wayback) with strict filtering
        # if high-trust developer sources did not reach `min_high_trust_target`.
        prelim_kept, _ = clean_and_filter_pages_dev(
            collected,
            pos_fqdns=pos_fqdns,
            pos_pages_projects=pos_pages_projects,
            target_count=None,
        )
        if len(prelim_kept) < min_high_trust_target:
            crux_domains, crux_err = collect_crux_pages_dev(timeout_sec=max(timeout_sec, 30))
            if crux_err:
                source_errors["crux_top_lists"] = crux_err
            for d in crux_domains:
                collected.append((d, "crux_top_lists"))

            prelim_kept, _ = clean_and_filter_pages_dev(
                collected,
                pos_fqdns=pos_fqdns,
                pos_pages_projects=pos_pages_projects,
                target_count=None,
            )
            if len(prelim_kept) < min_high_trust_target:
                wb_domains, wb_err = collect_wayback_pages_dev(timeout_sec=max(timeout_sec, 30))
                if wb_err:
                    source_errors["wayback_cdx"] = wb_err
                for d in wb_domains:
                    collected.append((d, "wayback_cdx"))

    kept, pages_stats = clean_and_filter_pages_dev(
        collected,
        pos_fqdns=pos_fqdns,
        pos_pages_projects=pos_pages_projects,
        target_count=target_count,
    )

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    legit_pages_csv.parent.mkdir(parents=True, exist_ok=True)
    preserved_existing = False
    if (
        len(kept) == 0
        and source_errors
        and legit_pages_csv.exists()
        and legit_pages_csv.stat().st_size > 0
    ):
        preserved_existing = True
        print(
            f"[fetch_negatives] Warning: 0 domains fetched due to network/source errors; "
            f"preserving existing {legit_pages_csv}.",
            file=sys.stderr,
        )
    else:
        with legit_pages_csv.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow(["domain", "source", "collected_at"])
            for dom, src in kept:
                writer.writerow([dom, src, now_iso])

    summary = {
        "generated_at": now_iso,
        "offline_mode": offline,
        "preserved_existing_file": preserved_existing,
        "tranco": tranco_summary,
        "pages_dev": pages_stats,
        "source_errors": source_errors,
        "outputs": {
            "tranco_csv": str(tranco_csv),
            "legitimate_pages_dev_csv": str(legit_pages_csv),
        },
    }
    fetch_summary_json.parent.mkdir(parents=True, exist_ok=True)
    fetch_summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Prepare Tranco Top 100k and legitimate pages.dev negative datasets."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--offline", action="store_true")
    parser.add_argument("--force-tranco", action="store_true")
    parser.add_argument("--target-pages-dev", type=int, default=None)
    args = parser.parse_args()

    summary = run_fetch_negatives(
        config_path=args.config,
        offline=args.offline,
        force_tranco=args.force_tranco,
        target_pages_dev=args.target_pages_dev,
    )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
