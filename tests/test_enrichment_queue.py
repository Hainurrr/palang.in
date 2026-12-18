"""Tests for the out-of-band enrichment queue (Fase D)."""

from __future__ import annotations

from pathlib import Path

from src.dns_firewall.db import FirewallDB
from src.radar_sandbox.enrichment_queue import (
    EnrichmentQueue,
    score_html_signals,
)


def test_score_html_signals_detects_judol_markers() -> None:
    score, markers = score_html_signals(
        "<html><title>Slot Gacor Maxwin</title><body>Deposit via QRIS, bonus 100%</body></html>"
    )
    assert score > 0.0
    assert "slot" in markers
    assert "gacor" in markers

    benign_score, benign_markers = score_html_signals("<html><title>Berita Harian</title></html>")
    assert benign_score == 0.0
    assert benign_markers == []


def test_enrichment_queue_processes_and_stages_blocklist(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "enrich.db")
    fake_signals = {
        "stealth-gamble.xyz": {"ok": True, "score": 0.9, "markers": ["slot", "gacor"]},
        "benign-site.com": {"ok": True, "score": 0.1, "markers": []},
    }
    queue = EnrichmentQueue(db, fetcher=lambda d: fake_signals.get(d, {"ok": False, "score": 0.0}))

    assert queue.enqueue("stealth-gamble.xyz", risk_score=0.6) is True
    assert queue.enqueue("stealth-gamble.xyz", risk_score=0.6) is False  # dedupe
    assert queue.enqueue("benign-site.com", risk_score=0.55) is True

    result = queue.process_pending(limit=10)
    assert result["processed"] == 2
    assert result["blocked"] == 1

    # High-confidence verdict is staged into blocklist.
    is_bl, _ = db.is_blocklisted("stealth-gamble.xyz")
    assert is_bl is True
    is_bl_benign, _ = db.is_blocklisted("benign-site.com")
    assert is_bl_benign is False

    entries = {e["domain"]: e for e in db.get_enrichment_entries()}
    assert entries["stealth-gamble.xyz"]["status"] == "BLOCKED"
    assert entries["benign-site.com"]["status"] == "SCORED"
