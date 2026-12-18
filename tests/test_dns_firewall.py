"""Offline unit and integration tests for PALANG.IN Fase 2 DNS Firewall & Dashboard."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord

from src.dashboard.app import (
    compute_int8_highlights,
    filter_unwhitelisted_blocked,
    render_block_notice_html,
    render_wordmark_html,
)
from src.data_prep.fetch_negatives import load_settings
from src.dns_firewall.classifier_client import DomainClassifierClient
from src.dns_firewall.db import (
    DEFAULT_TRUSTED_PARENT_WHITELIST,
    SHARED_CLOUD_SUFFIXES,
    FirewallDB,
)
from src.dns_firewall.dns_server import PalangDNSResolver, PalangDNSServer, forward_dns_udp

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SETTINGS_PATH = PROJECT_ROOT / "config/settings.yaml"
BENCHMARK_JSON_PATH = PROJECT_ROOT / "data/processed/benchmark_results.json"

FASE1_FP_SEEDS = (
    "jimdofree.com",
    "winamp.com",
    "blogs-cloud-updates-1.greptime-website.pages.dev",
    "kuangzixian.pages.dev",
)


def _mock_score_fn(domain: str) -> float:
    low = domain.lower()
    if any(tok in low for tok in ("slot", "togel", "gacor", "wtobet", "judol", "brn303")):
        return 0.96
    return 0.04


def _build_mock_upstream(mapping: dict[str, str] | None = None):
    calls: list[tuple[str, str]] = []
    ip_map = mapping or {}

    def _forward(raw_query: bytes, host: str, port: int, timeout: float) -> bytes:
        req = DNSRecord.parse(raw_query)
        qname = str(req.q.qname).rstrip(".").lower()
        calls.append((host, qname))
        reply = req.reply()
        if req.q.qtype == QTYPE.A:
            ip_val = ip_map.get(qname, "93.184.216.34")
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A(ip_val), ttl=120))
        return reply.pack()

    return _forward, calls


def test_firewall_db_schema_whitelist_logs_and_benchmarks(tmp_path: Path) -> None:
    db_path = tmp_path / "palang_test.db"
    db = FirewallDB(db_path)

    with sqlite3.connect(db_path) as conn:
        mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(mode).lower() == "wal"

    cfg = load_settings(SETTINGS_PATH)
    seed_list = cfg["dns_firewall"]["default_whitelist"]
    first_ins = db.seed_whitelist(seed_list)
    second_ins = db.seed_whitelist(seed_list)
    assert first_ins == len(seed_list)
    assert second_ins == 0

    for fp_dom in FASE1_FP_SEEDS:
        ok, matched = db.is_whitelisted(fp_dom)
        assert ok, f"Seed FP missing from whitelist: {fp_dom}"
        assert matched == fp_dom

    # Shared cloud suffix guard: adding bare `pages.dev` must NOT match tenants
    db.add_whitelist("pages.dev", match_subdomains=True, source="test")
    ok_bare, _ = db.is_whitelisted("pages.dev")
    ok_tenant, _ = db.is_whitelisted("slotgacor88.pages.dev")
    assert ok_bare
    assert not ok_tenant

    sig_before = db.get_whitelist_signature()
    db.add_whitelist("example-safe.org", match_subdomains=True, source="manual", note="uji")
    sig_after = db.get_whitelist_signature()
    assert sig_after != sig_before
    assert db.is_whitelisted("docs.example-safe.org") == (True, "example-safe.org")
    assert db.remove_whitelist("example-safe.org") is True
    assert db.is_whitelisted("docs.example-safe.org") == (False, None)

    # Log queries and check stats/filters
    db.log_dns_query(
        client_ip="127.0.0.1",
        query_domain="slot88.pages.dev",
        normalized_domain="slot88.pages.dev",
        qtype="A",
        action="BLOCKED",
        reason="openvino_risk",
        risk_score=0.98,
        threshold=0.89,
        is_pages_dev=True,
        cache_hit=False,
        inference_ms=0.23,
        total_ms=0.41,
        response_ip="0.0.0.0",
    )
    db.log_dns_query(
        client_ip="127.0.0.1",
        query_domain="cryptaa.pages.dev",
        normalized_domain="cryptaa.pages.dev",
        qtype="A",
        action="ALLOWED",
        reason="cache_allowed",
        risk_score=0.03,
        threshold=0.89,
        is_pages_dev=True,
        cache_hit=True,
        inference_ms=0.0,
        total_ms=12.5,
        response_ip="172.66.44.1",
        upstream_server="1.1.1.1",
    )

    stats = db.get_summary_stats()
    assert stats["total_queries"] == 2
    assert stats["blocked_count"] == 1
    assert stats["allowed_count"] == 1
    assert stats["cache_hits"] == 1
    assert stats["pages_dev_total"] == 2
    assert stats["pages_dev_blocked"] == 1

    blocked_only = db.get_recent_logs(action="BLOCKED", pages_dev_only=True, search="slot88")
    assert len(blocked_only) == 1
    assert blocked_only[0]["normalized_domain"] == "slot88.pages.dev"
    assert len(db.get_top_blocked_domains()) == 1
    assert len(db.get_timeseries_stats()) == 1

    # Import Fase 1 benchmark JSON idempotently
    n1 = db.import_benchmark_json(BENCHMARK_JSON_PATH)
    n2 = db.import_benchmark_json(BENCHMARK_JSON_PATH)
    assert n1 > 0
    assert n2 == 0
    assert len(db.get_benchmarks()) == n1

    # Service status freshness
    db.update_service_status("RUNNING", "127.0.0.1", 5353, "openvino_int8", 0.89, "1.1.1.1", pid=1234)
    st_live = db.get_service_status(stale_after_sec=20.0)
    assert st_live["is_alive"] is True
    db.update_service_status("STOPPED", "127.0.0.1", 5353, "openvino_int8", 0.89, "1.1.1.1", pid=1234)
    st_stopped = db.get_service_status(stale_after_sec=20.0)
    assert st_stopped["is_alive"] is False


def test_classifier_client_precedence_cache_ttl_and_sync(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "cls.db")
    db.seed_whitelist(["go.id", *FASE1_FP_SEEDS])

    calls: list[str] = []

    def _counting_scorer(dom: str) -> float:
        calls.append(dom)
        return _mock_score_fn(dom)

    client = DomainClassifierClient(
        db=db,
        threshold=0.89,
        cache_max_size=2,
        cache_ttl_sec=0.15,
        score_fn=_counting_scorer,
    )

    # Local bypass never calls scorer
    res_local = client.classify("printer.local")
    assert res_local.action == "ALLOWED"
    assert res_local.reason == "local_domain"
    assert len(calls) == 0

    # Whitelist suffix match (`kemkes.go.id` -> `go.id`) never calls scorer
    res_gov = client.classify("kemkes.go.id")
    assert res_gov.action == "WHITELISTED"
    assert res_gov.whitelist_match == "go.id"
    assert len(calls) == 0

    # Blocked domain hits scorer once, then cache on repeat
    res_bad1 = client.classify("slotgacor88.pages.dev")
    res_bad2 = client.classify("slotgacor88.pages.dev")
    assert res_bad1.blocked is True and res_bad1.cache_hit is False
    assert res_bad2.blocked is True and res_bad2.cache_hit is True
    assert len(calls) == 1

    # Human-in-the-loop whitelist update in DB invalidates cache dynamically
    db.add_whitelist("slotgacor88.pages.dev", match_subdomains=False, source="dashboard_1click")
    res_unblocked = client.classify("slotgacor88.pages.dev")
    assert res_unblocked.action == "WHITELISTED"
    assert res_unblocked.blocked is False

    # LRU eviction (`max_size=2`) & TTL expiry
    client.classify("a-safe.com")
    client.classify("b-safe.com")
    client.classify("c-safe.com")  # evicts a-safe.com
    res_evicted = client.classify("a-safe.com")
    assert res_evicted.cache_hit is False

    time.sleep(0.20)
    res_expired = client.classify("a-safe.com")
    assert res_expired.cache_hit is False


def test_classifier_client_real_openvino_int8_integration(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "ov_int8.db")
    cfg = load_settings(SETTINGS_PATH)
    db.seed_whitelist(cfg["dns_firewall"]["default_whitelist"])

    client = DomainClassifierClient.from_config(config_path=SETTINGS_PATH, db=db)
    assert client.backend == "openvino_int8"
    assert client.threshold == pytest.approx(0.89)

    for fp_dom in FASE1_FP_SEEDS:
        r = client.classify(fp_dom)
        assert r.action == "WHITELISTED", f"Expected WHITELISTED for {fp_dom}, got {r}"
        assert r.blocked is False

    r_judol_1 = client.classify("wtobet99.fun")
    r_judol_2 = client.classify("thailandslotdepositdana.pages.dev")
    assert r_judol_1.blocked is True and r_judol_1.risk_score >= 0.89
    assert r_judol_2.blocked is True and r_judol_2.risk_score >= 0.89

    r_safe_1 = client.classify("amazon.com")
    r_safe_unlisted = client.classify("example.org")
    r_safe_2 = client.classify("cryptaa.pages.dev")
    assert r_safe_1.blocked is False and r_safe_1.action == "WHITELISTED"
    assert r_safe_unlisted.blocked is False and r_safe_unlisted.action == "ALLOWED"
    assert r_safe_2.blocked is False and r_safe_2.action == "ALLOWED"

    # Second lookup hits LRU cache with 0.0 ms inference
    r_cached = client.classify("wtobet99.fun")
    assert r_cached.cache_hit is True
    assert r_cached.inference_ms == 0.0
    assert r_cached.blocked is True


def test_dns_server_udp_resolution_block_allow_whitelist_and_failover(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "dns_srv.db")
    cfg = load_settings(SETTINGS_PATH)
    db.seed_whitelist(cfg["dns_firewall"]["default_whitelist"])

    client = DomainClassifierClient(db=db, threshold=0.89, score_fn=_mock_score_fn)

    fail_primary = {"flag": False}

    def _forward(raw_query: bytes, host: str, port: int, timeout: float) -> bytes:
        if fail_primary["flag"] and host == "1.1.1.1":
            raise TimeoutError("simulated primary upstream timeout")
        if host == "9.9.9.9":
            raise OSError("simulated secondary upstream down")
        req = DNSRecord.parse(raw_query)
        reply = req.reply()
        if req.q.qtype == QTYPE.A:
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
        return reply.pack()

    resolver = PalangDNSResolver(
        classifier=client,
        db=db,
        upstream_dns="1.1.1.1",
        upstream_dns_fallback="8.8.8.8",
        upstream_forwarder=_forward,
    )
    server = PalangDNSServer(resolver=resolver, host="127.0.0.1", port=0, heartbeat_interval_sec=0.5)
    server.start()
    try:
        port = server.bound_port
        assert port > 0
        assert db.get_service_status()["is_alive"] is True

        # 1. Blocked A -> 0.0.0.0
        q_bad_a = DNSRecord.question("wtobet99.fun", "A").pack()
        r_bad_a = DNSRecord.parse(forward_dns_udp(q_bad_a, "127.0.0.1", port, 2.0))
        assert r_bad_a.header.rcode == RCODE.NOERROR
        assert str(r_bad_a.rr[0].rdata) == "0.0.0.0"

        # 2. Blocked AAAA -> ::
        q_bad_aaaa = DNSRecord.question("slotgacor88.pages.dev", "AAAA").pack()
        r_bad_aaaa = DNSRecord.parse(forward_dns_udp(q_bad_aaaa, "127.0.0.1", port, 2.0))
        assert r_bad_aaaa.header.rcode == RCODE.NOERROR
        assert str(r_bad_aaaa.rr[0].rdata) == "::"

        # 3. Blocked HTTPS (type 65) -> empty NOERROR (NODATA)
        q_bad_https = DNSRecord.question("wtobet99.fun", "HTTPS").pack()
        r_bad_https = DNSRecord.parse(forward_dns_udp(q_bad_https, "127.0.0.1", port, 2.0))
        assert r_bad_https.header.rcode == RCODE.NOERROR
        assert len(r_bad_https.rr) == 0

        # 4. Safe A -> forwarded (and repeat hits cache)
        q_safe = DNSRecord.question("cryptaa.pages.dev", "A").pack()
        r_safe_1 = DNSRecord.parse(forward_dns_udp(q_safe, "127.0.0.1", port, 2.0))
        r_safe_2 = DNSRecord.parse(forward_dns_udp(q_safe, "127.0.0.1", port, 2.0))
        assert str(r_safe_1.rr[0].rdata) == "93.184.216.34"
        assert str(r_safe_2.rr[0].rdata) == "93.184.216.34"

        # 5. All 4 Fase 1 FP seeds -> WHITELISTED & forwarded
        for fp_dom in FASE1_FP_SEEDS:
            r_fp = DNSRecord.parse(
                forward_dns_udp(DNSRecord.question(fp_dom, "A").pack(), "127.0.0.1", port, 2.0)
            )
            assert str(r_fp.rr[0].rdata) == "93.184.216.34"

        # 6. Live 1-click whitelist unblocks wtobet99.fun without server restart
        db.add_whitelist("wtobet99.fun", source="dashboard_1click")
        r_unblocked = DNSRecord.parse(forward_dns_udp(q_bad_a, "127.0.0.1", port, 2.0))
        assert str(r_unblocked.rr[0].rdata) == "93.184.216.34"

        # 7. Primary upstream timeout fails over cleanly to 8.8.8.8
        fail_primary["flag"] = True
        r_failover = DNSRecord.parse(
            forward_dns_udp(DNSRecord.question("docs.python.org", "A").pack(), "127.0.0.1", port, 2.0)
        )
        assert str(r_failover.rr[0].rdata) == "93.184.216.34"

        # 8. Dual upstream failure returns SERVFAIL and logs ERROR
        resolver.upstream_dns = "9.9.9.9"
        resolver.upstream_dns_fallback = ""
        r_err = DNSRecord.parse(
            forward_dns_udp(DNSRecord.question("down-test.org", "A").pack(), "127.0.0.1", port, 2.0)
        )
        assert r_err.header.rcode == RCODE.SERVFAIL

        logs = db.get_recent_logs(limit=50)
        actions = [row["action"] for row in logs]
        assert "BLOCKED" in actions
        assert "ALLOWED" in actions
        assert "WHITELISTED" in actions
        assert "ERROR" in actions
        assert any(row["normalized_domain"] == "cryptaa.pages.dev" and row["cache_hit"] == 1 for row in logs)
        assert any(row["normalized_domain"] == "docs.python.org" and row["upstream_server"] == "8.8.8.8" for row in logs)
    finally:
        server.stop()

    assert db.get_service_status()["is_alive"] is False


def test_dashboard_branding_and_benchmark_helpers() -> None:
    wordmark_html = render_wordmark_html(is_alive=True)
    assert "P A L [" in wordmark_html
    assert 'data-accent="second-A"' in wordmark_html
    assert 'data-accent="dot-I"' in wordmark_html
    assert "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar." in wordmark_html
    assert "Palang Aktif" in wordmark_html

    notice_html = render_block_notice_html("slotgacor88.pages.dev", 0.9876, 0.89)
    assert "Akses Dipalang oleh PALANG.IN" in notice_html
    assert "slotgacor88.pages.dev" in notice_html
    assert "0.9876" in notice_html
    assert "0.89" in notice_html
    assert "0.0.0.0" in notice_html

    bm_json = json.loads(BENCHMARK_JSON_PATH.read_text(encoding="utf-8"))
    hl = compute_int8_highlights(bm_json)
    assert hl["calibrated_threshold"] == pytest.approx(0.89)
    assert hl["latency_speedup"] == pytest.approx(4.34, abs=0.05)
    assert hl["sync_throughput_speedup"] == pytest.approx(6.23, abs=0.05)
    assert hl["disk_savings_pct"] == pytest.approx(71.3, abs=0.2)


def test_jimdofree_exact_only_and_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "migrate.db"
    db = FirewallDB(db_path)
    # Simulate legacy row where jimdofree.com had match_subdomains=1
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO whitelist (domain, match_subdomains, source, note, created_at) VALUES (?, 1, 'seed', 'legacy', '2026-12-07T00:00:00Z')",
            ("jimdofree.com",),
        )
    updated = db.enforce_shared_cloud_exact_only()
    assert updated == 1
    entries = {e["domain"]: e for e in db.get_whitelist_entries()}
    assert entries["jimdofree.com"]["match_subdomains"] == 0

    client = DomainClassifierClient.from_config(config_path=SETTINGS_PATH, db=db)
    assert client.classify("jimdofree.com").action == "WHITELISTED"
    for bad_sub in ("joni-togel.jimdofree.com", "elang178.jimdofree.com"):
        res = client.classify(bad_sub)
        assert res.blocked is True and res.action == "BLOCKED"


def test_protected_gov_edu_suffix_policy_real_openvino(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "gov_edu.db")
    cfg = load_settings(SETTINGS_PATH)
    db.seed_whitelist(cfg["dns_firewall"]["default_whitelist"])
    client = DomainClassifierClient.from_config(config_path=SETTINGS_PATH, db=db)

    for legit in ("kemkes.go.id", "itb.ac.id"):
        res = client.classify(legit)
        assert res.blocked is False
        assert res.action == "ALLOWED"
        assert res.threshold == pytest.approx(0.97)

    for compromised in ("slotgacor88.dinas.go.id", "rtp-maxwin.kampus.ac.id"):
        res = client.classify(compromised)
        assert res.blocked is True
        assert res.action == "BLOCKED"
        assert res.threshold == pytest.approx(0.97)
        assert res.reason == "openvino_risk_protected_suffix"


def test_whitelist_sync_throttle(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "throttle.db")
    sig_calls = {"count": 0}
    orig_sig = db.get_whitelist_signature

    def _tracked_sig():
        sig_calls["count"] += 1
        return orig_sig()

    db.get_whitelist_signature = _tracked_sig  # type: ignore[method-assign]
    client = DomainClassifierClient(
        db=db,
        threshold=0.89,
        score_fn=_mock_score_fn,
        whitelist_sync_interval_sec=10.0,
    )
    initial_calls = sig_calls["count"]

    db.add_whitelist("slotgacor88.pages.dev", source="test")
    # Within 10s sync window, classify does NOT hit SQLite signature again
    r1 = client.classify("slotgacor88.pages.dev")
    assert sig_calls["count"] == initial_calls
    assert r1.blocked is True

    # Explicit refresh_whitelist picks up the new entry immediately
    client.refresh_whitelist()
    r2 = client.classify("slotgacor88.pages.dev")
    assert r2.action == "WHITELISTED"
    assert r2.blocked is False


def test_dns_response_cache_tx_id_and_single_upstream_hit(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "resp_cache.db")
    client = DomainClassifierClient(db=db, threshold=0.89, score_fn=_mock_score_fn)

    upstream_calls: list[int] = []

    def _forward(raw_query: bytes, host: str, port: int, timeout: float) -> bytes:
        req = DNSRecord.parse(raw_query)
        upstream_calls.append(req.header.id)
        reply = req.reply()
        reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("203.0.113.10"), ttl=120))
        return reply.pack()

    resolver = PalangDNSResolver(
        classifier=client,
        db=db,
        upstream_dns="1.1.1.1",
        upstream_dns_fallback="8.8.8.8",
        upstream_forwarder=_forward,
        enable_response_cache=True,
    )

    q1 = DNSRecord.question("safe-cache.org", "A")
    q1.header.id = 1111
    r1 = DNSRecord.parse(resolver.resolve_packet(q1.pack(), client_ip="127.0.0.1"))
    assert r1.header.id == 1111
    assert str(r1.rr[0].rdata) == "203.0.113.10"

    q2 = DNSRecord.question("safe-cache.org", "A")
    q2.header.id = 2222
    r2 = DNSRecord.parse(resolver.resolve_packet(q2.pack(), client_ip="127.0.0.1"))
    assert r2.header.id == 2222
    assert str(r2.rr[0].rdata) == "203.0.113.10"
    assert len(upstream_calls) == 1

    logs = db.get_recent_logs(limit=5)
    assert logs[0]["cache_hit"] == 1
    assert logs[0]["upstream_server"] == "1.1.1.1 (cache)"


def test_filter_unwhitelisted_blocked(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "quick_wl.db")
    db.add_whitelist("already-safe.com", source="dashboard_1click")
    blocked_rows = [
        {"normalized_domain": "already-safe.com", "risk_score": 0.91},
        {"normalized_domain": "slot88.pages.dev", "risk_score": 0.99},
        {"normalized_domain": "slot88.pages.dev", "risk_score": 0.99},
        {"normalized_domain": "togel99.fun", "risk_score": 0.97},
    ]
    filtered = filter_unwhitelisted_blocked(blocked_rows, db, limit=6)
    assert [r["normalized_domain"] for r in filtered] == ["slot88.pages.dev", "togel99.fun"]


def test_top_blocked_excludes_whitelisted_and_delete_domain_logs(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "top_blocked_cleanup.db")
    db.log_dns_query("127.0.0.1", "porto.example.dev", "porto.example.dev", "A", "BLOCKED", "MODEL_SCORE", 0.94, 0.89, False, False, 1.0, 2.0, "0.0.0.0")
    db.log_dns_query("127.0.0.1", "porto.example.dev", "porto.example.dev", "A", "BLOCKED", "MODEL_SCORE", 0.94, 0.89, False, False, 1.0, 2.0, "0.0.0.0")
    db.log_dns_query("127.0.0.1", "porto.example.dev", "porto.example.dev", "A", "WHITELISTED", "WHITELIST_MATCH", 0.0, 0.89, False, False, 0.1, 1.0, "1.2.3.4")
    db.log_dns_query("127.0.0.1", "sub.safeorg.com", "sub.safeorg.com", "A", "BLOCKED", "MODEL_SCORE", 0.92, 0.89, False, False, 1.0, 2.0, "0.0.0.0")
    db.log_dns_query("127.0.0.1", "slot99.pages.dev", "slot99.pages.dev", "A", "BLOCKED", "MODEL_SCORE", 0.99, 0.89, True, False, 1.0, 2.0, "0.0.0.0")

    db.add_whitelist("porto.example.dev", match_subdomains=True, source="dashboard_1click")
    db.add_whitelist("safeorg.com", match_subdomains=True, source="manual")

    top_filtered = db.get_top_blocked_domains(limit=10, exclude_whitelisted=True)
    assert [r["normalized_domain"] for r in top_filtered] == ["slot99.pages.dev"]

    top_raw = db.get_top_blocked_domains(limit=10, exclude_whitelisted=False)
    assert [r["normalized_domain"] for r in top_raw] == ["porto.example.dev", "slot99.pages.dev", "sub.safeorg.com"]

    removed = db.delete_dns_logs_for_domain("porto.example.dev", action="BLOCKED")
    assert removed == 2
    remaining_porto = db.get_recent_logs(limit=20, search="porto.example.dev")
    assert len(remaining_porto) == 1
    assert remaining_porto[0]["action"] == "WHITELISTED"
    assert [r["normalized_domain"] for r in db.get_top_blocked_domains(limit=10, exclude_whitelisted=False)] == ["slot99.pages.dev", "sub.safeorg.com"]


def test_trusted_parent_seed_whitelist_subdomains_and_cache_eviction(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "seed_default.db")
    assert len(DEFAULT_TRUSTED_PARENT_WHITELIST) == 32
    assert set(DEFAULT_TRUSTED_PARENT_WHITELIST).isdisjoint(SHARED_CLOUD_SUFFIXES)

    inserted_first = db.seed_whitelist()
    inserted_second = db.seed_whitelist()
    assert inserted_first == len(DEFAULT_TRUSTED_PARENT_WHITELIST)
    assert inserted_second == 0

    entries = {row["domain"]: row for row in db.get_whitelist_entries()}
    for parent in DEFAULT_TRUSTED_PARENT_WHITELIST:
        assert parent in entries
        assert entries[parent]["match_subdomains"] == 1

    # Shared cloud hosting suffixes must never become wildcard subdomain entries.
    db.seed_whitelist(["pages.dev", "netlify.app", "vercel.app"])
    entries_after = {row["domain"]: row for row in db.get_whitelist_entries()}
    for shared_dom in ("pages.dev", "netlify.app", "vercel.app"):
        assert entries_after[shared_dom]["match_subdomains"] == 0
    assert db.is_whitelisted("slotgacor88.pages.dev") == (False, None)
    assert db.is_whitelisted("evil.netlify.app") == (False, None)
    assert db.is_whitelisted("evil.vercel.app") == (False, None)

    cfg = load_settings(SETTINGS_PATH)
    cfg_wl = [str(d) for d in cfg["dns_firewall"]["default_whitelist"]]
    assert len(cfg_wl) == len(set(cfg_wl))
    assert set(DEFAULT_TRUSTED_PARENT_WHITELIST).issubset(set(cfg_wl))

    # Simulate stale high-risk cache entries on the 5 iPhone false-positive subdomains,
    # then verify seeding + refresh evicts cached entries and switches them to WHITELISTED.
    iphone_fp_subdomains = (
        "cf.47cf2c8c9-frontier.amazon.com",
        "image-06.axl.jenius.com",
        "pancake.g.aaplimg.com",
        "googleads.g.doubleclick.net",
        "ep1.adtrafficquality.google",
        "avatar.stockbit.com",
        "app.bibit.id",
        "api.ajaib.co.id",
        "cdn.pluang.com",
        "api.toto.co.id",
        "down-id.img.susercontent.com",
    )
    db2 = FirewallDB(tmp_path / "seed_evict.db")
    client = DomainClassifierClient.from_config(config_path=SETTINGS_PATH, db=db2)
    for fp_sub in iphone_fp_subdomains:
        client.classify(fp_sub)
        assert client.cache.get(fp_sub) is not None
    r_toto_before = client.classify("www.toto.co.id")
    assert client.cache.get(r_toto_before.normalized_domain) is not None

    db2.seed_whitelist(cfg_wl)
    client.refresh_whitelist()
    for fp_sub in iphone_fp_subdomains:
        assert client.cache.get(fp_sub) is None
        res = client.classify(fp_sub)
        assert res.action == "WHITELISTED"
        assert res.blocked is False
        assert res.reason == "whitelist_suffix"

    assert client.cache.get("toto.co.id") is None
    for toto_variant in ("toto.co.id", "www.toto.co.id"):
        res_toto = client.classify(toto_variant)
        assert res_toto.action == "WHITELISTED"
        assert res_toto.blocked is False

    # Real gambling domains must continue to be blocked cleanly.
    for judol_dom in ("pawangslota.com", "dewapetir88dmk.com", "botindobot22123qwer.com"):
        res_judol = client.classify(judol_dom)
        assert res_judol.blocked is True
        assert res_judol.action == "BLOCKED"
        assert res_judol.risk_score >= 0.89

    # Whitelisting icloud.com must NOT bypass DoH canary blocking for mask.icloud.com / mask-h2.icloud.com.
    forwarder, _ = _build_mock_upstream()
    resolver = PalangDNSResolver(
        classifier=client,
        db=db2,
        upstream_dns="1.1.1.1",
        upstream_dns_fallback="8.8.8.8",
        upstream_forwarder=forwarder,
        enable_doh_canary_block=True,
    )
    for canary in ("mask.icloud.com", "mask-h2.icloud.com"):
        rep = DNSRecord.parse(resolver.resolve_packet(DNSRecord.question(canary, "A").pack(), "192.168.0.101"))
        assert rep.header.rcode == RCODE.NXDOMAIN

    rep_gateway = DNSRecord.parse(
        resolver.resolve_packet(DNSRecord.question("gateway.icloud.com", "A").pack(), "192.168.0.101")
    )
    assert rep_gateway.header.rcode == RCODE.NOERROR
    assert str(rep_gateway.rr[0].rdata) == "93.184.216.34"


def test_blocklist_precedence_sync_and_shared_cloud_exact_only(tmp_path: Path) -> None:
    """Human-confirmed blocklist wins over whitelist & model score and syncs cross-process."""
    db = FirewallDB(tmp_path / "blocklist.db")
    db.add_whitelist("slotgacor88.pages.dev", match_subdomains=False, source="dashboard_1click")
    client = DomainClassifierClient(
        score_fn=lambda d: 0.05,
        db=db,
        threshold=0.89,
        whitelist_sync_interval_sec=0.0,
    )

    # Low model score + whitelisted -> ALLOWED/WHITELISTED before blocklist.
    before = client.classify("slotgacor88.pages.dev")
    assert before.blocked is False

    # Human confirms judol -> blocklist wins over whitelist and model score.
    db.add_blocklist("slotgacor88.pages.dev", source="curated_feedback", note="uji")
    after = client.classify("slotgacor88.pages.dev")
    assert after.blocked is True
    assert after.action == "BLOCKED"
    assert after.reason == "blocklist_hit"
    assert after.risk_score == 1.0

    # Cross-process: a second DB connection adds a domain; client picks it up via signature.
    db_other = FirewallDB(tmp_path / "blocklist.db")
    db_other.add_blocklist("stealth-gamble.xyz", source="manual")
    cross = client.classify("stealth-gamble.xyz")
    assert cross.blocked is True
    assert cross.reason == "blocklist_hit"

    # Shared cloud root in blocklist is exact-only: bare pages.dev does not block tenants.
    db.add_blocklist("pages.dev", source="manual")
    client.refresh_blocklist()
    assert client.classify("pages.dev").blocked is True
    assert client.classify("random-tenant.pages.dev").blocked is False

    # Removing blocklist restores whitelist precedence.
    assert db.remove_blocklist("slotgacor88.pages.dev") is True
    client.refresh_blocklist()
    restored = client.classify("slotgacor88.pages.dev")
    assert restored.blocked is False
    assert restored.action == "WHITELISTED"
