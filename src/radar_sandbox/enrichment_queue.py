"""Out-of-band post-DNS enrichment queue for stealth domain detection (Fase D).

DNS stays fast (<1ms): domains that were ALLOWED with a near-threshold score are
queued asynchronously, enriched via lightweight HTTP fetch + HTML signal extraction,
and high-confidence verdicts are staged into the human-confirmed blocklist.
"""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any, Callable

from src.data_prep.fetch_negatives import normalize_domain
from src.dns_firewall.db import FirewallDB

# Indonesian gambling lexical markers used for lightweight HTML signal scoring.
JUDOL_HTML_MARKERS: tuple[str, ...] = (
    "slot",
    "gacor",
    "togel",
    "jackpot",
    "rtp",
    "maxwin",
    "deposit",
    "withdraw",
    "bonus",
    "scatter",
    "pragmatic",
    "pgsoft",
    "livechat",
    "whatsapp",
    "daftar",
    "login",
    "situs",
    "bandar",
    "taruhan",
    "menang",
)

DEFAULT_ENRICHMENT_MIN_SCORE = 0.50
DEFAULT_ENRICHMENT_BLOCK_SCORE = 0.75


def score_html_signals(html_text: str, title: str = "") -> tuple[float, list[str]]:
    """Return (score 0..1, matched markers) from lightweight HTML text signals."""
    haystack = f"{title} {html_text}".lower()
    if not haystack.strip():
        return 0.0, []
    matched = [m for m in JUDOL_HTML_MARKERS if m in haystack]
    score = min(1.0, len(matched) / 6.0)
    return round(score, 4), matched


def fetch_lightweight_signals(
    domain: str,
    timeout_sec: float = 5.0,
) -> dict[str, Any]:
    """Fetch a domain over HTTP(S) and extract lightweight signals (no browser)."""
    import requests

    url = f"https://{domain}/"
    try:
        resp = requests.get(
            url,
            timeout=timeout_sec,
            allow_redirects=True,
            headers={"User-Agent": "PALANG.IN-Enrichment/1.0"},
        )
        html = resp.text[:200_000] if resp.text else ""
        title = ""
        try:
            from bs4 import BeautifulSoup

            soup = BeautifulSoup(html, "html.parser")
            title = soup.title.get_text(" ", strip=True) if soup.title else ""
        except Exception:
            pass
        score, markers = score_html_signals(html, title)
        return {
            "ok": True,
            "status": int(resp.status_code),
            "final_url": str(resp.url),
            "title": title[:200],
            "score": score,
            "markers": markers,
        }
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}", "score": 0.0, "markers": []}


class EnrichmentQueue:
    """Thread-safe out-of-band enrichment queue backed by SQLite."""

    def __init__(
        self,
        db: FirewallDB,
        min_score: float = DEFAULT_ENRICHMENT_MIN_SCORE,
        block_score: float = DEFAULT_ENRICHMENT_BLOCK_SCORE,
        fetcher: Callable[[str], dict[str, Any]] | None = None,
    ) -> None:
        self.db = db
        self.min_score = float(min_score)
        self.block_score = float(block_score)
        self._fetcher = fetcher or fetch_lightweight_signals
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def enqueue(self, domain: str, risk_score: float = 0.0) -> bool:
        """Queue a domain for enrichment if not already present."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        return self.db.enqueue_enrichment(norm, risk_score=risk_score)

    def process_pending(self, limit: int = 20) -> dict[str, int]:
        """Process pending queue items; stage high-confidence verdicts into blocklist."""
        pending = self.db.get_pending_enrichment(limit=limit)
        processed = 0
        blocked = 0
        for item in pending:
            domain = str(item["domain"])
            signals = self._fetcher(domain)
            score = float(signals.get("score", 0.0))
            verdict = "BLOCKED" if score >= self.block_score else "SCORED"
            self.db.update_enrichment(
                domain,
                status=verdict,
                score=score,
                signals_json=json.dumps(signals, default=str),
            )
            if verdict == "BLOCKED":
                self.db.add_blocklist(
                    domain,
                    source="enrichment",
                    note=f"Auto-enrichment score {score:.2f}",
                )
                blocked += 1
            processed += 1
        return {"processed": processed, "blocked": blocked}

    def start(self, interval_sec: float = 30.0) -> None:
        """Start background worker thread."""
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def _loop() -> None:
            while not self._stop.wait(interval_sec):
                try:
                    self.process_pending()
                except Exception:
                    pass

        self._thread = threading.Thread(target=_loop, name="palang-enrichment", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
