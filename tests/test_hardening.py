"""Hardening & Demo Readiness tests for PALANG.IN (Audit Maksimal)."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from streamlit.testing.v1 import AppTest

from scripts.demo_preflight import run_preflight
from src.dashboard.app import (
    STYLE_CSS_PATH,
    SVG_ICONS,
    build_brand_logo_data_uri,
    build_brand_logo_svg,
    defang_evidence_markdown,
    inspect_packet_guardrails,
    is_dashboard_auth_enabled,
    load_dashboard_css,
    render_block_notice_html,
    render_svg_icon,
    render_threshold_ruler_html,
    render_wordmark_html,
    verify_dashboard_credentials,
)
from src.data_prep.fetch_negatives import load_settings
from src.dns_firewall.classifier_client import DomainClassifierClient
from src.dns_firewall.db import FirewallDB
from src.dns_firewall.dns_server import (
    DEFAULT_DOH_CANARY_DOMAINS,
    PalangDNSResolver,
    PalangDNSServer,
    forward_dns_tcp,
    forward_dns_udp,
    validate_upstream_dns,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SETTINGS_PATH = PROJECT_ROOT / "config/settings.yaml"
BENCHMARK_JSON_PATH = PROJECT_ROOT / "data/processed/benchmark_results.json"


def _hardening_scorer(domain: str) -> float:
    low = domain.lower()
    if any(tok in low for tok in ("slot", "gacor", "togel", "wtobet", "judol")):
        return 0.97
    return 0.03


def _make_stub_forwarder(calls: list[str] | None = None):
    def _forward(raw_query: bytes, host: str, port: int, timeout: float) -> bytes:
        req = DNSRecord.parse(raw_query)
        qname = str(req.q.qname).rstrip(".")
        if calls is not None:
            calls.append(f"{host}:{qname}:{req.q.qtype}")
        reply = req.reply()
        if req.q.qtype == QTYPE.A:
            reply.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=120))
        return reply.pack()

    return _forward


def test_dns_multi_record_blocking_short_ttl_and_soa(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "multi_rec.db")
    clf = DomainClassifierClient(db=db, threshold=0.89, score_fn=_hardening_scorer)
    upstream_calls: list[str] = []
    resolver = PalangDNSResolver(
        classifier=clf,
        db=db,
        block_ttl_sec=5,
        upstream_forwarder=_make_stub_forwarder(upstream_calls),
    )

    r_a = DNSRecord.parse(
        resolver.resolve_packet(
            DNSRecord.question("slotgacor88-demo.pages.dev", "A").pack(),
            client_ip="192.168.0.101",
        )
    )
    assert r_a.header.rcode == RCODE.NOERROR
    assert str(r_a.rr[0].rdata) == "0.0.0.0"
    assert r_a.rr[0].ttl == 5

    r_aaaa = DNSRecord.parse(
        resolver.resolve_packet(
            DNSRecord.question("slotgacor88-demo.pages.dev", "AAAA").pack(),
            client_ip="192.168.0.101",
        )
    )
    assert r_aaaa.header.rcode == RCODE.NOERROR
    assert str(r_aaaa.rr[0].rdata) == "::"
    assert r_aaaa.rr[0].ttl == 5

    for qtype_name in ("HTTPS", "SVCB", "TXT"):
        r_other = DNSRecord.parse(
            resolver.resolve_packet(
                DNSRecord.question("slotgacor88-demo.pages.dev", qtype_name).pack(),
                client_ip="192.168.0.101",
            )
        )
        assert r_other.header.rcode == RCODE.NOERROR
        assert len(r_other.rr) == 0
        assert len(r_other.auth) == 1
        assert r_other.auth[0].rtype == QTYPE.SOA
        assert r_other.auth[0].ttl == 5

    assert upstream_calls == []


def test_dns_cross_process_whitelist_overrides_cached_block_immediately(tmp_path: Path) -> None:
    db_path = tmp_path / "cross_proc.db"
    db_dns = FirewallDB(db_path)
    db_dashboard = FirewallDB(db_path)

    clf = DomainClassifierClient(
        db=db_dns,
        threshold=0.89,
        whitelist_sync_interval_sec=60.0,
        score_fn=_hardening_scorer,
    )
    resolver = PalangDNSResolver(
        classifier=clf,
        db=db_dns,
        block_ttl_sec=5,
        upstream_forwarder=_make_stub_forwarder(),
    )

    q_pkt = DNSRecord.question("slot88-cross.pages.dev", "A").pack()
    r_blocked = DNSRecord.parse(resolver.resolve_packet(q_pkt, client_ip="192.168.0.55"))
    assert str(r_blocked.rr[0].rdata) == "0.0.0.0"

    # External dashboard process adds domain to SQLite while 60s throttle has not elapsed
    db_dashboard.add_whitelist("slot88-cross.pages.dev", match_subdomains=False, source="dashboard_1click")

    r_allowed = DNSRecord.parse(resolver.resolve_packet(q_pkt, client_ip="192.168.0.55"))
    assert str(r_allowed.rr[0].rdata) == "93.184.216.34"

    logs = db_dns.get_recent_logs(limit=5)
    assert logs[0]["action"] == "WHITELISTED"
    assert logs[0]["client_ip"] == "192.168.0.55"


def test_dns_doh_canary_blocking_toggle(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "canary.db")
    clf = DomainClassifierClient(db=db, threshold=0.89, score_fn=_hardening_scorer)
    upstream_calls: list[str] = []

    res_on = PalangDNSResolver(
        classifier=clf,
        db=db,
        block_ttl_sec=5,
        enable_doh_canary_block=True,
        upstream_forwarder=_make_stub_forwarder(upstream_calls),
    )
    for dom in sorted(DEFAULT_DOH_CANARY_DOMAINS):
        rep = DNSRecord.parse(res_on.resolve_packet(DNSRecord.question(dom, "A").pack(), client_ip="192.168.0.77"))
        assert rep.header.rcode == RCODE.NXDOMAIN
        assert len(rep.rr) == 0
        assert len(rep.auth) == 1
        assert rep.auth[0].ttl == 5
    assert upstream_calls == []
    assert any(row["reason"] == "doh_canary_nxdomain" for row in db.get_recent_logs(limit=10))

    res_off = PalangDNSResolver(
        classifier=clf,
        db=db,
        block_ttl_sec=5,
        enable_doh_canary_block=False,
        upstream_forwarder=_make_stub_forwarder(upstream_calls),
    )
    rep_pass = DNSRecord.parse(
        res_off.resolve_packet(DNSRecord.question("use-application-dns.net", "A").pack())
    )
    assert rep_pass.header.rcode == RCODE.NOERROR
    assert str(rep_pass.rr[0].rdata) == "93.184.216.34"


def test_dns_upstream_anti_loop_guard(tmp_path: Path) -> None:
    assert validate_upstream_dns("1.1.1.1", local_ips={"192.168.0.105"}) == "1.1.1.1"
    for bad in ("127.0.0.1", "::1", "0.0.0.0", "localhost", "192.168.0.105"):
        with pytest.raises(ValueError):
            validate_upstream_dns(bad, local_ips={"192.168.0.105"})

    db = FirewallDB(tmp_path / "loop.db")
    clf = DomainClassifierClient(db=db, threshold=0.89, score_fn=_hardening_scorer)
    with pytest.raises(ValueError):
        PalangDNSResolver(
            classifier=clf,
            db=db,
            upstream_dns="192.168.0.105",
            local_ips={"192.168.0.105"},
        )


def test_dns_tcp_fallback_and_concurrent_queries(tmp_path: Path) -> None:
    db_path = tmp_path / "tcp_wal.db"
    db = FirewallDB(db_path)
    with sqlite3.connect(db_path) as conn:
        assert str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower() == "wal"

    clf = DomainClassifierClient(db=db, threshold=0.89, score_fn=_hardening_scorer)
    resolver = PalangDNSResolver(
        classifier=clf,
        db=db,
        block_ttl_sec=5,
        upstream_forwarder=_make_stub_forwarder(),
    )
    server = PalangDNSServer(resolver=resolver, host="127.0.0.1", port=0, enable_tcp=True)
    server.start()
    try:
        assert server.bound_tcp_port == server.bound_port
        port = server.bound_port

        # Direct TCP query verification
        tcp_blk = DNSRecord.parse(
            forward_dns_tcp(DNSRecord.question("slotgacor88.pages.dev", "A").pack(), "127.0.0.1", port, 2.0)
        )
        assert str(tcp_blk.rr[0].rdata) == "0.0.0.0"
        assert tcp_blk.rr[0].ttl == 5

        tcp_ok = DNSRecord.parse(
            forward_dns_tcp(DNSRecord.question("amazon.com", "A").pack(), "127.0.0.1", port, 2.0)
        )
        assert str(tcp_ok.rr[0].rdata) == "93.184.216.34"

        def _worker(idx: int) -> str:
            dom = f"slot-conc-{idx}.pages.dev" if idx % 2 == 0 else f"safe-conc-{idx}.com"
            q = DNSRecord.question(dom, "A").pack()
            raw = (
                forward_dns_tcp(q, "127.0.0.1", port, 3.0)
                if idx % 3 == 0
                else forward_dns_udp(q, "127.0.0.1", port, 3.0)
            )
            rep = DNSRecord.parse(raw)
            return str(rep.rr[0].rdata)

        with ThreadPoolExecutor(max_workers=12) as pool:
            results = list(pool.map(_worker, range(24)))

        assert len(results) == 24
        for idx, rdata in enumerate(results):
            assert rdata == ("0.0.0.0" if idx % 2 == 0 else "93.184.216.34")
    finally:
        server.stop()

    stats = db.get_summary_stats()
    assert stats["total_queries"] >= 26
    assert stats["error_count"] == 0


def test_db_clear_dns_logs_preserves_whitelist_and_benchmarks(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "clear_logs.db")
    cfg = load_settings(SETTINGS_PATH)
    db.seed_whitelist(cfg["dns_firewall"]["default_whitelist"])
    db.import_benchmark_json(BENCHMARK_JSON_PATH)

    for idx in range(3):
        db.log_dns_query(
            client_ip="192.168.0.44",
            query_domain=f"demo{idx}.com",
            normalized_domain=f"demo{idx}.com",
            qtype="A",
            action="ALLOWED",
            reason="openvino_safe",
            risk_score=0.02,
            threshold=0.89,
            is_pages_dev=False,
            cache_hit=False,
            inference_ms=0.2,
            total_ms=0.5,
            response_ip="93.184.216.34",
            upstream_server="1.1.1.1",
        )

    assert db.get_summary_stats()["total_queries"] == 3
    deleted = db.clear_dns_logs()
    assert deleted == 3
    assert db.get_recent_logs(limit=10) == []
    assert db.get_summary_stats()["total_queries"] == 0
    assert len(db.get_whitelist_entries()) == len(cfg["dns_firewall"]["default_whitelist"])
    assert len(db.get_benchmarks()) > 0


def test_dashboard_optional_auth_helpers_and_apptest_gate(monkeypatch: pytest.MonkeyPatch) -> None:
    assert is_dashboard_auth_enabled({}) is False
    assert is_dashboard_auth_enabled({"DASHBOARD_AUTH_ENABLED": "false"}) is False
    assert is_dashboard_auth_enabled({"DASHBOARD_AUTH_ENABLED": "true"}) is True

    # Blank password must refuse login even if matching blank input
    assert verify_dashboard_credentials("admin", "", {"DASHBOARD_PASSWORD": ""}) is False
    env_ok = {"DASHBOARD_USERNAME": "operator", "DASHBOARD_PASSWORD": "palang-demo-password"}
    assert verify_dashboard_credentials("operator", "palang-demo-password", env_ok) is True
    assert verify_dashboard_credentials("operator", "wrong", env_ok) is False

    monkeypatch.setenv("DASHBOARD_AUTH_ENABLED", "true")
    monkeypatch.setenv("DASHBOARD_USERNAME", "operator")
    monkeypatch.setenv("DASHBOARD_PASSWORD", "palang-demo-password")

    at = AppTest.from_file(str(PROJECT_ROOT / "src/dashboard/app.py"), default_timeout=30)
    at.run()
    assert not at.exception
    assert len(at.tabs) == 0
    assert any("Autentikasi Admin Dashboard PALANG.IN" in s.value for s in at.subheader)

    # Wrong password keeps gate active
    at.text_input(key="palang_login_user").set_value("operator")
    at.text_input(key="palang_login_pass").set_value("wrong-pass")
    at.button[0].click()
    at.run()
    assert not at.exception
    assert len(at.tabs) == 0
    assert any("Username atau password salah" in e.value for e in at.error)

    # Valid credentials unlock all 7 dashboard tabs cleanly
    at.text_input(key="palang_login_user").set_value("operator")
    at.text_input(key="palang_login_pass").set_value("palang-demo-password")
    at.button[0].click()
    at.run()
    assert not at.exception
    assert "Live Firewall & Log" in [t.label for t in at.tabs]


def test_demo_preflight_passes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALLOW_LIVE_SANDBOX", raising=False)
    monkeypatch.delenv("CURATED_AUTO_RETRAIN", raising=False)
    res = run_preflight(project_root=PROJECT_ROOT, check_upstream=False)
    assert res["overall_ok"] is True
    assert res["counts"]["FAIL"] == 0
    by_name = {c["name"]: c["status"] for c in res["checks"]}
    for required_pass in (
        "openvino_char_cnn_int8",
        "openvino_visual_fp16",
        "fase3_fase4_artifacts",
        "domain_policy_guardrails",
        "dns_multi_record_and_doh_canary",
    ):
        assert by_name[required_pass] == "PASS"


def test_apex_institutional_suffix_uses_protected_threshold() -> None:
    """Apex institutional suffixes (go.id/sch.id) must also get the 0.97 guardrail."""
    client = DomainClassifierClient(
        score_fn=lambda d: 0.93,
        threshold=0.89,
        protected_suffixes=["go.id", "ac.id", "mil.id", "sch.id"],
        protected_suffix_threshold=0.97,
    )
    apex = client.classify("sch.id")
    assert apex.threshold == 0.97
    assert apex.blocked is False

    sub = client.classify("sekolah.sch.id")
    assert sub.threshold == 0.97
    assert sub.blocked is False

    plain = client.classify("contoh.com")
    assert plain.threshold == 0.89
    assert plain.blocked is True


def test_prune_dns_logs_removes_only_old_rows(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "prune.db")
    old_ts = "2020-01-01T00:00:00.000Z"
    for idx in range(2):
        db.log_dns_query(
            client_ip="192.168.0.10",
            query_domain=f"old{idx}.com",
            normalized_domain=f"old{idx}.com",
            qtype="A",
            action="ALLOWED",
            reason="openvino_safe",
            risk_score=0.01,
            threshold=0.89,
            is_pages_dev=False,
            cache_hit=False,
            inference_ms=0.1,
            total_ms=0.2,
            timestamp=old_ts,
        )
    db.log_dns_query(
        client_ip="192.168.0.10",
        query_domain="fresh.com",
        normalized_domain="fresh.com",
        qtype="A",
        action="ALLOWED",
        reason="openvino_safe",
        risk_score=0.01,
        threshold=0.89,
        is_pages_dev=False,
        cache_hit=False,
        inference_ms=0.1,
        total_ms=0.2,
    )

    assert db.prune_dns_logs(30.0) == 2
    remaining = db.get_recent_logs(limit=10)
    assert [r["normalized_domain"] for r in remaining] == ["fresh.com"]
    # Non-positive retention disables pruning.
    assert db.prune_dns_logs(0) == 0
    assert len(db.get_recent_logs(limit=10)) == 1


def test_brand_logo_svg_dark_rendering_and_header() -> None:
    light_svg = build_brand_logo_svg(icon_only=False)
    dark_svg = build_brand_logo_svg(icon_only=False, theme="dark")
    icon_svg = build_brand_logo_svg(icon_only=True)
    assert light_svg.startswith("<svg ")
    assert dark_svg.startswith("<svg ")
    assert icon_svg.startswith("<svg ")
    assert 'viewBox="220 470 2320 602"' in light_svg
    assert 'viewBox="220 470 632 602"' in icon_svg
    for bg_hex in ("#FEFEFE", "#F9FAFA", "#F8F9F9", "#FAFBFB"):
        assert bg_hex not in light_svg
        assert bg_hex not in dark_svg
    assert 'fill-rule="evenodd"' in light_svg
    assert "#29394D" in light_svg
    assert "#117899" in light_svg
    assert "#F8FAFC" in dark_svg
    assert "#22D3EE" in dark_svg

    full_uri = build_brand_logo_data_uri(icon_only=False)
    icon_uri = build_brand_logo_data_uri(icon_only=True)
    assert full_uri.startswith("data:image/svg+xml;base64,")
    assert icon_uri.startswith("data:image/svg+xml;base64,")

    header_html = render_wordmark_html(is_alive=True)
    assert "<h1 " in header_html
    assert "palang-logo-img" in header_html
    assert "data:image/svg+xml;base64," in header_html
    assert "Palang Aktif" in header_html


def test_threshold_ruler_rendering_dns_guardrail_and_visual() -> None:
    blk_html = render_threshold_ruler_html(
        0.935, mode="dns", domain="slot88.pages.dev", active_threshold=0.89, blocked=True
    )
    assert "0.9350" in blk_html
    assert "DIPALANG &gt;= 0.89" in blk_html

    guard_html = render_threshold_ruler_html(
        0.92,
        mode="dns",
        domain="sub.portal.go.id",
        active_threshold=0.97,
        is_protected_suffix=True,
        blocked=False,
    )
    assert "TERTAHAN GUARDRAIL INSTITUSI 0.97" in guard_html
    assert "palang-fill-guardrail" in guard_html

    near_html = render_threshold_ruler_html(
        0.78, mode="dns", domain="borderline.xyz", active_threshold=0.89, blocked=False
    )
    assert "PITA ESKALASI SANDBOX 0.70-0.89" in near_html

    wl_html = render_threshold_ruler_html(
        0.95, mode="dns", domain="bca.co.id", active_threshold=0.89, is_whitelisted=True, blocked=False
    )
    assert "LULUS WHITELIST" in wl_html

    vis_hit = render_threshold_ruler_html(
        0.9925, mode="visual", domain="a.pages.dev vs b.pages.dev", active_threshold=0.85
    )
    assert "KLON POLIMORFIK &gt;= 0.85" in vis_hit
    vis_miss = render_threshold_ruler_html(
        0.41, mode="visual", domain="a.pages.dev vs docs.pages.dev", active_threshold=0.85
    )
    assert "VISUAL BERBEDA &lt; 0.85" in vis_miss


def test_defang_evidence_markdown_and_guardrail_inspector() -> None:
    raw_md = (
        "| # | Domain | Link |\n"
        "| 1 | bad.com | [Preview](https://judol.s3.cloudra.work/ss.jpg) |\n"
        "Plain link http://example.test/path"
    )
    defanged = defang_evidence_markdown(raw_md)
    assert "https://" not in defanged.lower()
    assert "http://" not in defanged.lower()
    assert "`hxxps://judol.s3.cloudra.work/ss.jpg`" in defanged
    assert "`hxxp://example.test/path`" in defanged

    fake_draft = {
        "status": "PENDING_REVIEW",
        "approved_by": None,
        "recipient": "abuse@hosting-provider.invalid",
        "packet": {
            "total_domains": 10,
            "unique_html_sha256_count": 9,
            "evidence_bundle_sha256": "a" * 64,
            "evidence_items": [
                {"fqdn": "slot1.pages.dev", "score": 95},
                {"fqdn": "sub.kampus.ac.id", "score": 91},
            ],
        },
    }
    res = inspect_packet_guardrails(fake_draft)
    assert res["zero_pii_ok"] is True
    assert res["sha256_valid"] is True
    assert res["recipient_is_invalid"] is True
    assert res["is_approved"] is False
    assert res["institutional_clear"] is False
    assert res["institutional_domains"] == ["sub.kampus.ac.id"]


def test_external_style_css_and_uniform_svg_icons() -> None:
    assert STYLE_CSS_PATH.is_file()
    css = load_dashboard_css()
    for token in (":root", "--palang-primary", "@font-face", ".palang-section-h2", ".palang-icon", "@media (max-width: 640px)"):
        assert token in css

    assert len(SVG_ICONS) >= 12
    for name in SVG_ICONS:
        svg_html = render_svg_icon(name, size=18)
        assert "<svg " in svg_html
        assert 'viewBox="0 0 24 24"' in svg_html
        assert 'stroke="currentColor"' in svg_html
        assert 'stroke-width="1.8"' in svg_html
        assert 'aria-hidden="true"' in svg_html

    hdr = render_wordmark_html(is_alive=True)
    blk = render_block_notice_html("slot.pages.dev", 0.95, 0.89)
    assert "<svg " in hdr
    assert "<svg " in blk

