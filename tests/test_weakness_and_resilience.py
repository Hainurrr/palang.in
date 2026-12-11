"""Deterministic tests for weakness audit, curated HITL feedback, near-threshold escalation, and DNS resilience."""

from __future__ import annotations

import csv
import json
import sqlite3
import time
from pathlib import Path

import pytest
from dnslib import QTYPE, RCODE, RR, A, DNSRecord
from streamlit.testing.v1 import AppTest

from scripts.audit_weaknesses import build_weakness_audit, run_weakness_audit
import src.dns_firewall.dns_server as dns_srv_mod
from src.dns_firewall.classifier_client import DomainClassifierClient
from src.dns_firewall.db import (
    FirewallDB,
    extract_curation_domain,
    sanitize_control_chars,
)
from src.dns_firewall.dns_server import (
    DNSResponseCache,
    PalangDNSResolver,
    diagnose_port_bind_error,
    get_network_diagnostics,
)
from src.radar_sandbox.certstream_listener import CertStreamRadar

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_audit_weaknesses_categorizes_fn_near_threshold_and_institutional_guardrail(
    tmp_path: Path,
) -> None:
    # 1. Missing/empty inputs exit cleanly without crashing or writing output JSON
    missing_out = tmp_path / "should_not_exist.json"
    empty_report = run_weakness_audit(
        external_eval_json=tmp_path / "missing_ext.json",
        benchmark_json=tmp_path / "missing_bm.json",
        config_path=PROJECT_ROOT / "config/settings.yaml",
        output_json=missing_out,
        scan_local_pages_dev=False,
    )
    assert empty_report["status"] == "empty"
    assert not missing_out.exists()

    # 2. Synthetic external + local benchmark + local pages.dev positive scan
    ext_json = tmp_path / "dorkly_external_eval.json"
    ext_json.write_text(
        json.dumps(
            {
                "status": "ok",
                "dorkly_ingestion": {"source_files": ["summary.csv"]},
                "overall_metrics": {"total": 100, "detected_blocked": 40, "detection_rate_pct": 40.0},
                "strict_unseen_metrics": {"total": 90, "detected_blocked": 30, "detection_rate_pct": 33.3333},
                "latency_ms": {"mean_ms": 0.19, "p95_ms": 0.24, "throughput_domains_per_sec": 5200.0},
                "protected_suffix_metrics": {
                    "threshold": 0.97,
                    "total": 4,
                    "detected_blocked": 0,
                    "missed_allowed": 4,
                    "by_suffix": {"go.id": {"total": 1, "detected_blocked": 0}, "ac.id": {"total": 3, "detected_blocked": 0}},
                },
                "risk_score_distribution": {
                    "overall": {
                        "bins": [
                            {"range": "[0.00, 0.10)", "count": 40, "pct": 40.0},
                            {"range": "[0.70, 0.89)", "count": 10, "pct": 10.0},
                            {"range": "[0.89, 0.97)", "count": 15, "pct": 15.0},
                            {"range": "[0.97, 1.00]", "count": 25, "pct": 25.0},
                        ]
                    },
                    "strict_unseen": {
                        "bins": [
                            {"range": "[0.00, 0.10)", "count": 38, "pct": 42.2222},
                            {"range": "[0.70, 0.89)", "count": 9, "pct": 10.0},
                        ]
                    },
                },
                "false_negative_analysis": {
                    "total_false_negatives": 60,
                    "strict_unseen_false_negatives": 60,
                    "fn_pattern_breakdown": {
                        "clean_brand_or_generic_stealth": 40,
                        "near_threshold_borderline": 10,
                        "short_label_sld": 6,
                        "protected_suffix_defaced": 4,
                    },
                    "strict_unseen_fn_pattern_breakdown": {
                        "clean_brand_or_generic_stealth": 40,
                        "near_threshold_borderline": 10,
                        "short_label_sld": 6,
                        "protected_suffix_defaced": 4,
                    },
                    "sample_false_negatives": [
                        {
                            "domain": "cleanexample.com",
                            "suffix": "com",
                            "risk_score": 0.01,
                            "threshold": 0.89,
                            "pattern_category": "clean_brand_or_generic_stealth",
                            "is_strict_unseen": True,
                        },
                        {
                            "domain": "kampus.ac.id",
                            "suffix": "ac.id",
                            "risk_score": 0.02,
                            "threshold": 0.97,
                            "pattern_category": "protected_suffix_defaced",
                            "is_strict_unseen": True,
                        },
                    ],
                },
            }
        ),
        encoding="utf-8",
    )

    bm_json = tmp_path / "benchmark_results.json"
    bm_json.write_text(
        json.dumps(
            {
                "calibrated_threshold": 0.89,
                "test_rows": 1000,
                "test_pages_dev_rows": 200,
                "backends": {
                    "openvino_int8": {
                        "latency_batch1": {"mean_ms": 0.22, "p95_ms": 0.27},
                        "disk_size_kb": 325.9,
                        "metrics_at_calibrated": {
                            "overall": {"accuracy": 0.978, "f1": 0.977, "fpr": 0.0069},
                            "pages_dev": {"f1": 0.994, "recall": 0.9896, "fpr": 0.0222},
                            "tranco_only": {"fpr": 0.0069},
                        },
                    }
                },
                "pages_dev_error_analysis": {
                    "fp_count": 3,
                    "fn_count": 2,
                    "false_negatives_lowest": [
                        {"domain": "walk-the-talk.pages.dev", "risk_score": 0.003},
                        {"domain": "near-slot.pages.dev", "risk_score": 0.80},
                    ],
                },
                "tranco_error_summary": {"fp_count": 5, "top_10k_fp_count": 1},
            }
        ),
        encoding="utf-8",
    )

    pd_csv = tmp_path / "test_pages_dev.csv"
    pd_csv.write_text(
        "fqdn,label\n"
        "blocked-slot.pages.dev,1\n"
        "near-miss-slot.pages.dev,1\n"
        "stealth-clean.pages.dev,1\n"
        "legit-docs.pages.dev,0\n",
        encoding="utf-8",
    )
    score_map = {
        "blocked-slot.pages.dev": 0.96,
        "near-miss-slot.pages.dev": 0.78,
        "stealth-clean.pages.dev": 0.05,
        "legit-docs.pages.dev": 0.02,
    }
    mock_clf = DomainClassifierClient(
        score_fn=lambda d: score_map[d],
        threshold=0.89,
        cache_max_size=1,
        cache_ttl_sec=0.0,
    )

    out_audit = tmp_path / "weakness_audit.json"
    audit = run_weakness_audit(
        external_eval_json=ext_json,
        benchmark_json=bm_json,
        config_path=PROJECT_ROOT / "config/settings.yaml",
        test_pages_dev_csv=pd_csv,
        output_json=out_audit,
        classifier=mock_clf,
        scan_local_pages_dev=True,
    )
    assert audit["status"] == "ok"
    assert out_audit.is_file()

    ext_a = audit["external_dorkly_audit"]
    assert ext_a["near_threshold_band_0_70_to_0_89"]["overall_count"] == 10
    assert ext_a["near_threshold_band_0_70_to_0_89"]["potential_escalated_recall_ceiling_pct"] == 50.0
    inst_sep = ext_a["institutional_guardrail_separation"]
    assert inst_sep["threshold"] == pytest.approx(0.97)
    assert inst_sep["recommended_action"] == "KEEP_DNS_GUARDRAIL_0.97_AND_REMEDIATE_AT_CONTENT_TAKEDOWN_LAYER"
    assert [x["domain"] for x in inst_sep["safe_institutional_examples"]] == ["kampus.ac.id"]
    assert [x["domain"] for x in ext_a["safe_fn_examples"]] == ["cleanexample.com"]

    loc_a = audit["local_heldout_audit"]
    assert loc_a["pages_dev_near_threshold_count"] == 1
    assert loc_a["pages_dev_near_threshold_scan"]["below_0_70"] == 1


def test_curated_feedback_hitl_guardrails_cross_process_wal_and_no_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "hitl.db"
    db_dns = FirewallDB(db_path)
    db_dash = FirewallDB(db_path)

    # Bare shared cloud root rejected
    with pytest.raises(ValueError):
        db_dash.add_curated_feedback("pages.dev", "benign_fp")

    # Institutional domain attempted as judol_fn is locked by 0.97 guardrail
    inst_row = db_dash.add_curated_feedback(
        "portal.pemda.go.id",
        "judol_fn",
        risk_score=0.12,
        source="analyst",
        note="Subpath /slot ditemukan",
    )
    assert inst_row["feedback_label"] == "institutional_defaced_subpath"
    assert inst_row["guardrail_flag"] == "institutional_subpath_only"
    assert inst_row["review_status"] == "PENDING_REVIEW"

    # Cross-process staging and strict reviewer approval
    fp_row = db_dash.add_curated_feedback("safe-dev.pages.dev", "benign_fp", risk_score=0.91)
    fn_row = db_dash.add_curated_feedback("stealth-gamble.xyz", "judol_fn", risk_score=0.45)
    unapproved_row = db_dash.add_curated_feedback("pending-domain.top", "judol_fn", risk_score=0.61)
    assert fp_row["review_status"] == "PENDING_REVIEW"
    assert fn_row["review_status"] == "PENDING_REVIEW"
    assert unapproved_row["review_status"] == "PENDING_REVIEW"

    # Header/empty reviewer injection blocked
    with pytest.raises(ValueError):
        db_dns.review_curated_feedback("safe-dev.pages.dev", approve=True, reviewer="")
    with pytest.raises(ValueError):
        db_dns.review_curated_feedback("safe-dev.pages.dev", approve=True, reviewer="Admin\r\nBad")

    # Approve via second DB connection (WAL cross-process)
    db_dns.review_curated_feedback("safe-dev.pages.dev", approve=True, reviewer="Analis Satu")
    db_dns.review_curated_feedback("stealth-gamble.xyz", approve=True, reviewer="Analis Satu")
    db_dns.review_curated_feedback("portal.pemda.go.id", approve=True, reviewer="Analis Satu")

    # Export CSV only emits approved benign_fp & judol_fn (never institutional, never unapproved, never PII)
    out_csv = tmp_path / "curated_export.csv"
    exp = db_dash.export_curated_feedback_csv(out_csv)
    assert exp["exported_count"] == 2
    assert exp["benign_fp_count"] == 1
    assert exp["judol_fn_count"] == 1
    assert exp["skipped_institutional_count"] == 1
    assert exp["skipped_unapproved_count"] == 1

    with out_csv.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [r["fqdn"] for r in rows] == ["safe-dev.pages.dev", "stealth-gamble.xyz"]
    assert all("client_ip" not in r for r in rows)

    # clear_dns_logs preserves curated_feedback
    db_dns.log_dns_query("192.168.0.77", "a.com", "a.com", "A", "ALLOWED", "safe", 0.01, 0.89, 0, 0, 0.1, 0.2)
    assert db_dns.clear_dns_logs() == 1
    assert len(db_dash.get_curated_feedback()) == 4


def test_certstream_near_threshold_escalation_preserves_dns_threshold() -> None:
    score_map = {
        "slot88-high.com": 0.94,
        "near-border.com": 0.78,
        "stealth-watch.pages.dev": 0.60,
        "safe-portal.com": 0.12,
    }
    clf = DomainClassifierClient(
        score_fn=lambda d: score_map[d],
        threshold=0.89,
        backend="openvino_int8",
    )
    radar = CertStreamRadar(
        classifier=clf,
        seen_max_size=100,
        sandbox_queue_pages_dev_min_score=0.50,
        sandbox_queue_near_threshold_min_score=0.70,
        source_mode="replay",
    )
    events = radar.process_message(
        {
            "message_type": "certificate_update",
            "data": {
                "cert_index": 777,
                "leaf_cert": {
                    "subject": {"CN": "slot88-high.com"},
                    "all_domains": [
                        "slot88-high.com",
                        "near-border.com",
                        "stealth-watch.pages.dev",
                        "safe-portal.com",
                    ],
                },
            },
        }
    )
    by_dom = {e.domain: e for e in events}
    assert by_dom["slot88-high.com"].action == "BLOCKED"
    assert by_dom["slot88-high.com"].queue_reason == "risk_ge_threshold"

    # Near-threshold stays ALLOWED at DNS layer (< 0.89) yet escalates to sandbox radar
    assert by_dom["near-border.com"].action == "ALLOWED"
    assert by_dom["near-border.com"].blocked is False
    assert by_dom["near-border.com"].queue_for_sandbox is True
    assert by_dom["near-border.com"].queue_reason == "near_threshold_escalation"

    assert by_dom["stealth-watch.pages.dev"].queue_reason == "pages_dev_stealth_watch"
    assert by_dom["safe-portal.com"].queue_for_sandbox is False


def test_dns_network_resilience_serve_stale_lan_diagnostics_and_port_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db = FirewallDB(tmp_path / "resilience.db")
    clf = DomainClassifierClient(
        db=db,
        threshold=0.89,
        score_fn=lambda d: 0.96 if "slot" in d else 0.02,
    )
    upstream_down = {"flag": False}

    def _forward(raw_q: bytes, host: str, port: int, timeout: float) -> bytes:
        if upstream_down["flag"]:
            raise TimeoutError("simulated network outage")
        req = DNSRecord.parse(raw_q)
        rep = req.reply()
        rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=1))
        return rep.pack()

    resolver = PalangDNSResolver(
        classifier=clf,
        db=db,
        upstream_dns="1.1.1.1",
        upstream_dns_fallback="8.8.8.8",
        upstream_forwarder=_forward,
        enable_response_cache=True,
        enable_stale_on_upstream_error=True,
        stale_max_age_sec=60.0,
        stale_reply_ttl_sec=15,
    )
    # Override response_cache min_ttl_sec so expiration happens instantaneously in test
    resolver.response_cache = DNSResponseCache(
        max_size=128,
        max_ttl_sec=60.0,
        min_ttl_sec=0.05,
        stale_max_age_sec=60.0,
    )

    # 1. Populate safe domain in DNS cache with short TTL
    q_safe1 = DNSRecord.question("safe-failover.com", "A")
    q_safe1.header.id = 1001
    r1 = DNSRecord.parse(resolver.resolve_packet(q_safe1.pack(), client_ip="192.168.0.50"))
    assert str(r1.rr[0].rdata) == "93.184.216.34"

    # Wait until TTL expires, then sever upstream -> serve-stale must recover gracefully
    time.sleep(1.1)
    upstream_down["flag"] = True

    q_safe2 = DNSRecord.question("safe-failover.com", "A")
    q_safe2.header.id = 2026
    r_stale = DNSRecord.parse(resolver.resolve_packet(q_safe2.pack(), client_ip="192.168.0.50"))
    assert r_stale.header.id == 2026
    assert r_stale.header.rcode == RCODE.NOERROR
    assert str(r_stale.rr[0].rdata) == "93.184.216.34"
    assert r_stale.rr[0].ttl <= 15

    health = resolver.get_upstream_health()
    assert health["stale_serves_count"] == 1
    assert health["consecutive_upstream_errors"] == 1

    # 2. Uncached domain returns SERVFAIL when upstream down
    r_uncached = DNSRecord.parse(
        resolver.resolve_packet(DNSRecord.question("never-cached.org", "A").pack())
    )
    assert r_uncached.header.rcode == RCODE.SERVFAIL

    # 3. Blocked gambling domain NEVER gets served stale even when upstream is down
    r_blk = DNSRecord.parse(
        resolver.resolve_packet(DNSRecord.question("slotgacor88.pages.dev", "A").pack())
    )
    assert str(r_blk.rr[0].rdata) == "0.0.0.0"

    # 4. LAN diagnostics detect IP change & multi-adapter warnings
    monkeypatch.setattr(dns_srv_mod, "detect_primary_lan_ip", lambda: "192.168.18.42")
    monkeypatch.setattr(
        dns_srv_mod,
        "detect_local_ipv4_addresses",
        lambda: {"192.168.18.42", "172.20.10.1"},
    )
    diag = get_network_diagnostics(previous_lan_ip="192.168.0.105")
    assert diag["ip_changed"] is True
    assert diag["interface_count"] == 2
    assert any("berubah" in w for w in diag["warnings"])

    # 5. Clear actionable port bind diagnostics
    msg_perm = diagnose_port_bind_error("0.0.0.0", 53, PermissionError("denied"))
    msg_busy = diagnose_port_bind_error("0.0.0.0", 53, OSError("Address already in use"))
    assert "--port 5353" in msg_perm
    assert "netstat" in msg_busy and "--port 5353" in msg_busy


def test_dashboard_apptest_stability_with_curated_feedback_and_weakness_audit() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "src/dashboard/app.py"), default_timeout=30)
    at.run()
    assert not at.exception, f"Dashboard AppTest failed: {at.exception}"

    op_tabs = [t.label for t in at.tabs]
    assert "Live Firewall & Log" in op_tabs
    assert "Whitelist (Human-in-the-Loop)" in op_tabs
    assert "Panduan Router DNS" in op_tabs
    # Ensure Demo Quick Tester & Reset Log are safely isolated out of Operasional Harian
    op_expanders = [e.label for e in at.get("expander")]
    assert "Demo Quick Tester & Reset Log" not in op_expanders

    at.radio(key="palang_work_mode").set_value("Intelijen & Investigasi").run()
    assert not at.exception, f"Intel mode failed: {at.exception}"

    intel_tabs = [t.label for t in at.tabs]
    assert "Benchmark, Kurasi & Demo" in intel_tabs
    expander_labels = [e.label for e in at.get("expander")]
    assert "Kurasi Feedback Offline (Human-in-the-Loop)" in expander_labels
    assert "Audit Kelemahan & Data Drift Eksternal (weakness_audit.json)" in expander_labels
    assert "Demo Quick Tester & Reset Log" in expander_labels


def test_quick_judol_submission_url_normalization_guardrails_and_zero_pii(tmp_path: Path) -> None:
    db_path = tmp_path / "quick_judol_unit.db"
    db = FirewallDB(db_path)

    # 1. Domain/URL extraction & control-character/CRLF sanitization
    assert sanitize_control_chars("  tautan\r\n\t slot\x00  valid ") == "tautan slot valid"
    assert (
        extract_curation_domain("  HTTPS://WWW.Contoh-Situs.Com:8443/promo?ref=1#top\r\n")
        == "contoh-situs.com"
    )
    assert extract_curation_domain("hxxps://slot-mirror.xyz/daftar") == "slot-mirror.xyz"

    for invalid_inp in (
        "",
        "   ",
        "\r\n\t",
        "localhost",
        "192.168.1.1",
        "http://127.0.0.1/slot",
        "javascript:alert(1)",
        "mailto:abuse@example.com",
        "bad.com\r\nX-Inject: 1",
    ):
        with pytest.raises(ValueError):
            extract_curation_domain(invalid_inp)

    # 2. Shared cloud root URLs/domains strictly rejected
    for cloud_root in ("https://pages.dev/promo", "jimdofree.com", "https://vercel.app/test"):
        with pytest.raises(ValueError):
            db.submit_verified_judol_candidate(cloud_root)

    # 3. Regular verified URL -> normalized hostname, judol_fn, PENDING_REVIEW, clean note
    staged_reg = db.submit_verified_judol_candidate(
        "  HTTPS://WWW.Contoh-Situs.Com:8443/promo?ref=slot\r\n",
        risk_score=0.41,
        note="Dari laporan\r\npengguna\x00 valid",
    )
    assert staged_reg["domain"] == "contoh-situs.com"
    assert staged_reg["feedback_label"] == "judol_fn"
    assert staged_reg["review_status"] == "PENDING_REVIEW"
    assert staged_reg["guardrail_flag"] == ""
    assert "\r" not in staged_reg["note"] and "\n" not in staged_reg["note"]

    # 4. Official institutional suffixes (.ac.id / .go.id) lock automatically to institutional_defaced_subpath
    staged_ac = db.submit_verified_judol_candidate(
        "https://jurnal.kampus.ac.id/slot-gacor",
        risk_score=0.18,
        note="Subpath terdefaced",
    )
    staged_go = db.submit_verified_judol_candidate(
        "http://portal.pemda.go.id/promo",
        risk_score=0.15,
    )
    assert staged_ac["domain"] == "jurnal.kampus.ac.id"
    assert staged_ac["feedback_label"] == "institutional_defaced_subpath"
    assert staged_ac["guardrail_flag"] == "institutional_subpath_only"
    assert staged_ac["review_status"] == "PENDING_REVIEW"
    assert staged_go["feedback_label"] == "institutional_defaced_subpath"
    assert staged_go["guardrail_flag"] == "institutional_subpath_only"

    # 5. Schema and export verify zero PII (`client_ip` absent) and strict HITL approval gate
    with sqlite3.connect(db_path) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(curated_feedback);").fetchall()]
    assert "client_ip" not in cols

    db.review_curated_feedback("contoh-situs.com", approve=True, reviewer="Tim Analis")
    db.review_curated_feedback("jurnal.kampus.ac.id", approve=True, reviewer="Tim Analis")
    out_csv = tmp_path / "quick_export.csv"
    exp = db.export_curated_feedback_csv(out_csv)
    assert exp["exported_count"] == 1
    assert exp["judol_fn_count"] == 1
    assert exp["skipped_institutional_count"] == 1
    assert exp["skipped_unapproved_count"] == 1

    with out_csv.open("r", encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert [r["fqdn"] for r in rows] == ["contoh-situs.com"]
    assert all("client_ip" not in r for r in rows)


def test_dashboard_apptest_quick_judol_curation_submission(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "quick_curation_apptest.db"
    monkeypatch.setenv("SQLITE_DB_PATH", str(db_path))

    at = AppTest.from_file(str(PROJECT_ROOT / "src/dashboard/app.py"), default_timeout=30)
    at.run()
    assert not at.exception, f"Initial AppTest failed: {at.exception}"

    op_expanders = [e.label for e in at.get("expander")]
    assert "Catat Domain Judol Terverifikasi (Antrean Kurasi HITL)" in op_expanders

    # 1. Submit full URL via quick form -> PENDING_REVIEW + judol_fn
    at.text_input(key="qj_input").set_value("https://contoh-situs.com/promo?x=1")
    at.text_input(key="qj_note").set_value("Terverifikasi tautan slot")
    at.button(key="qj_submit_btn").click()
    at.run()
    assert not at.exception, f"Quick form submit failed: {at.exception}"

    db = FirewallDB(db_path)
    entries = {row["domain"]: row for row in db.get_curated_feedback()}
    assert "contoh-situs.com" in entries
    assert entries["contoh-situs.com"]["feedback_label"] == "judol_fn"
    assert entries["contoh-situs.com"]["review_status"] == "PENDING_REVIEW"

    # 2. Submit institutional .ac.id URL -> locked to institutional_defaced_subpath
    at.text_input(key="qj_input").set_value("https://portal.kampus.ac.id/promo")
    at.text_input(key="qj_note").set_value("Laporan subpath")
    at.button(key="qj_submit_btn").click()
    at.run()
    assert not at.exception

    entries = {row["domain"]: row for row in db.get_curated_feedback()}
    assert "portal.kampus.ac.id" in entries
    assert entries["portal.kampus.ac.id"]["feedback_label"] == "institutional_defaced_subpath"
    assert entries["portal.kampus.ac.id"]["guardrail_flag"] == "institutional_subpath_only"
    assert entries["portal.kampus.ac.id"]["review_status"] == "PENDING_REVIEW"

    # 3. Shared cloud root rejection surfaces user error and inserts nothing
    at.text_input(key="qj_input").set_value("https://pages.dev/promo")
    at.button(key="qj_submit_btn").click()
    at.run()
    assert not at.exception
    assert any("pages.dev" in err.value for err in at.error)
    assert "pages.dev" not in {row["domain"] for row in db.get_curated_feedback()}

    # 4. Probe non-blocked domain + 1-click "Ajukan Judol Terverifikasi"
    at.text_input(key="probe_domain_input").set_value("brand-netral-lolos.com")
    probe_btn = next(b for b in at.button if b.label == "Periksa")
    probe_btn.click()
    at.run()
    assert not at.exception
    at.button(key="probe_quick_judol_btn").click()
    at.run()
    assert not at.exception
    entries = {row["domain"]: row for row in db.get_curated_feedback()}
    assert "brand-netral-lolos.com" in entries
    assert entries["brand-netral-lolos.com"]["feedback_label"] == "judol_fn"
    assert entries["brand-netral-lolos.com"]["review_status"] == "PENDING_REVIEW"
