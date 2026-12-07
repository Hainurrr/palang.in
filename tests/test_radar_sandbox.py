"""Tests for Fase 4 CertStream Radar & isolated Playwright Sandbox."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from src.dns_firewall.classifier_client import DomainClassifierClient
from src.radar_sandbox.certstream_listener import (
    CertStreamRadar,
    check_certstream_transports,
    clean_cert_domain,
    extract_domains_from_message,
    run_replay,
)
from src.radar_sandbox.playwright_sandbox import (
    PlaywrightSandbox,
    compute_favicon_mmh3,
    extract_page_signals,
    generate_mock_sandbox_reports,
    murmurhash3_x86_32,
    validate_sandbox_url,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _make_stub_classifier() -> DomainClassifierClient:
    def _score(dom: str) -> float:
        d = dom.lower()
        if any(k in d for k in ("gacor", "slot", "togel", "maxwin")):
            return 0.96
        if "watch" in d and d.endswith(".pages.dev"):
            return 0.62
        return 0.05

    return DomainClassifierClient(
        model_xml_path=None,
        threshold=0.89,
        backend="stub_test",
        score_fn=_score,
        static_whitelist=["winamp.com", "kuangzixian.pages.dev"],
    )


def test_certstream_message_parsing_and_wildcard_dedup() -> None:
    transports = check_certstream_transports()
    assert transports["preferred_transport"] in {
        "certstream",
        "websocket-client",
        "offline_replay",
    }
    assert clean_cert_domain("*.Sub.Slot88.PAGES.dev.") == "sub.slot88.pages.dev"
    assert clean_cert_domain("192.168.1.1") == ""
    assert clean_cert_domain("bad host/path") == ""

    radar = CertStreamRadar(_make_stub_classifier(), seen_max_size=100, source_mode="replay")

    # Heartbeat & malformed payloads should return cleanly without events
    assert radar.process_message({"message_type": "heartbeat"}) == []
    assert radar.process_message({"message_type": "unknown"}) == []
    assert radar.heartbeats_skipped == 1

    msg1 = {
        "message_type": "certificate_update",
        "data": {
            "cert_index": 501,
            "data": {},
            "leaf_cert": {
                "subject": {"CN": "*.gacor99.pages.dev"},
                "issuer": {"O": "Google Trust Services"},
                "all_domains": [
                    "*.gacor99.pages.dev",
                    "gacor99.pages.dev",
                    "watch-brand.pages.dev",
                    "kuangzixian.pages.dev",
                    "winamp.com",
                ],
            },
        },
    }
    ev1 = radar.process_message(msg1)
    by_dom = {e.domain: e for e in ev1}
    assert len(ev1) == 4
    assert by_dom["gacor99.pages.dev"].is_wildcard is True
    assert by_dom["gacor99.pages.dev"].action == "BLOCKED"
    assert by_dom["gacor99.pages.dev"].queue_for_sandbox is True
    assert by_dom["watch-brand.pages.dev"].action == "ALLOWED"
    assert by_dom["watch-brand.pages.dev"].queue_for_sandbox is True
    assert by_dom["watch-brand.pages.dev"].queue_reason == "pages_dev_stealth_watch"
    assert by_dom["kuangzixian.pages.dev"].action == "WHITELISTED"
    assert by_dom["winamp.com"].whitelisted is True

    # Duplicate domains in subsequent certificate must be deduplicated
    msg2 = {
        "message_type": "certificate_update",
        "data": {
            "cert_index": 502,
            "leaf_cert": {
                "subject": {"CN": "gacor99.pages.dev"},
                "all_domains": ["gacor99.pages.dev", "docs-clean.pages.dev"],
            },
        },
    }
    doms2, _ = extract_domains_from_message(msg2)
    assert doms2 == ["gacor99.pages.dev", "docs-clean.pages.dev"]
    ev2 = radar.process_message(msg2)
    assert [e.domain for e in ev2] == ["docs-clean.pages.dev"]
    assert radar.duplicates_skipped >= 1


def test_certstream_replay_scoring_with_openvino_int8(tmp_path: Path) -> None:
    out_file = tmp_path / "certstream_test.json"
    summary = run_replay(
        config_path=PROJECT_ROOT / "config/settings.yaml",
        limit=20,
        seed=7,
        output_path=out_file,
    )
    assert out_file.exists()
    assert summary["mode"] == "replay"
    assert summary["backend"] == "openvino_int8"
    st = summary["stats"]
    assert st["domains_unique_scored"] >= 18
    assert st["pages_dev_total"] >= 4
    assert st["blocked_count"] >= 4
    assert st["queued_for_sandbox_count"] >= st["blocked_count"]
    assert st["mean_inference_ms"] > 0


def test_favicon_mmh3_known_vectors() -> None:
    assert murmurhash3_x86_32(b"", 0) == 0
    assert murmurhash3_x86_32(b"hello", 0) == 613153351
    assert murmurhash3_x86_32(b"Hello, world!", 0) == -1070186941
    assert murmurhash3_x86_32(b"The quick brown fox jumps over the lazy dog", 0) == 776992547
    assert compute_favicon_mmh3(b"") is None
    assert compute_favicon_mmh3(b"<svg/>") == 1068695756


def test_extract_page_signals_and_stealth_detection() -> None:
    stealth_html = """
    <html><head>
      <title>Artikel Sehat - Bonus New Member</title>
      <link rel="amphtml" href="https://amp.mirror88.example/amp/go">
      <meta name="google-site-verification" content="your-verification-code">
      <meta name="google-site-verification" content="validVerificationToken123456">
      <script>
        window.__lc = { license: 15937692 };
        // UA-39467830-1 GTM-K9TGL44
        window.location.href = 'https://redirect-bandar.example/masuk';
      </script>
    </head><body>
      <h1>Slot Gacor Maxwin RTP Live</h1>
      <a href="https://cta-daftar.example/daftar">Daftar Sekarang</a>
      <a href="https://ln.run/promo">Shortener poisoned</a>
      <a href="https://www.gambleaware.org/">GambleAware poisoned</a>
    </body></html>
    """
    sig_stealth = extract_page_signals(
        url="https://walk-the-talk.pages.dev/",
        html_text=stealth_html,
        redirect_chain=[
            {"from_url": "https://walk-the-talk.pages.dev/", "to_url": "https://amp.mirror88.example/amp/go", "status": 302}
        ],
        final_url="https://amp.mirror88.example/amp/go",
        status_code=200,
        favicon_bytes=b"<svg/>",
        lexical_risk_score=0.05,
        lexical_threshold=0.89,
        known_chokepoint_ids={"ua-39467830-1", "lc_15937692"},
    )
    assert len(sig_stealth["html_sha256"]) == 64
    assert sig_stealth["favicon_mmh3"] == 1068695756
    assert "UA-39467830-1" in sig_stealth["tracker_ids"]
    assert "GTM-K9TGL44" in sig_stealth["tracker_ids"]
    assert sig_stealth["livechat_ids"] == ["lc_15937692"]
    assert sig_stealth["google_site_verification"] == ["validVerificationToken123456"]
    assert "cta-daftar.example" in sig_stealth["cta_hosts"]
    assert "ln.run" not in sig_stealth["cta_hosts"]
    assert "www.gambleaware.org" not in sig_stealth["cta_hosts"]
    assert sig_stealth["chokepoint_matches"] == ["lc_15937692", "ua-39467830-1"]
    assert sig_stealth["is_suspicious_content"] is True
    assert sig_stealth["is_stealth_domain"] is True

    clean_html = "<html><head><title>Astro Docs</title></head><body><p>Static documentation site.</p><a href='/intro'>Guide</a></body></html>"
    sig_clean = extract_page_signals(
        url="https://astro-docs.pages.dev/",
        html_text=clean_html,
        lexical_risk_score=0.04,
        lexical_threshold=0.89,
    )
    assert sig_clean["is_suspicious_content"] is False
    assert sig_clean["is_stealth_domain"] is False


def test_sandbox_url_ssrf_and_scheme_guard() -> None:
    assert validate_sandbox_url("https://example.pages.dev/path") == "https://example.pages.dev/path"
    for bad_url in (
        "",
        "javascript:alert(1)",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "http://user:pass@example.com/",
        "http://localhost/admin",
        "http://127.0.0.1:8501/",
        "http://192.168.1.1/",
        "http://10.0.0.5/",
        "http://169.254.169.254/latest/meta-data/",
        "http://internal-service.local/",
    ):
        with pytest.raises(ValueError):
            validate_sandbox_url(bad_url, allow_local_fixture=False)


def test_mock_sandbox_isolated_output_and_live_disabled(tmp_path: Path) -> None:
    sb_disabled = PlaywrightSandbox(
        output_dir=tmp_path / "strict",
        timeout_ms=15000,
        max_redirects=10,
        allow_live=False,
        offline_fallback=False,
    )
    blocked_res = sb_disabled.capture_url("https://example.pages.dev/")
    assert blocked_res["status"] == "LIVE_DISABLED"

    out_dir = tmp_path / "mock_sb"
    out_json = out_dir / "reports.json"
    summary = generate_mock_sandbox_reports(
        config_path=PROJECT_ROOT / "config/settings.yaml",
        output_dir=out_dir,
        output_json=out_json,
        classifier=_make_stub_classifier(),
    )
    assert out_json.exists()
    st = summary["stats"]
    assert st["total_analyzed"] == 8
    assert st["unique_html_sha256"] == 8
    assert st["stealth_detected"] >= 1
    assert st["max_redirect_hops_observed"] <= 10
    for rep in summary["reports"]:
        shot = Path(rep["screenshot_path"])
        assert shot.exists()
        assert shot.resolve().is_relative_to(out_dir.resolve())


def test_real_fase4_radar_and_sandbox_artifacts() -> None:
    cs_path = PROJECT_ROOT / "data/processed/radar_sandbox/certstream_events.json"
    sb_path = PROJECT_ROOT / "data/processed/radar_sandbox/sandbox_reports.json"
    assert cs_path.exists()
    assert sb_path.exists()

    cs = json.loads(cs_path.read_text(encoding="utf-8"))
    sb = json.loads(sb_path.read_text(encoding="utf-8"))
    assert cs["stats"]["domains_unique_scored"] >= 50
    assert cs["stats"]["blocked_count"] > 0
    assert sb["stats"]["total_analyzed"] == 8
    assert sb["stats"]["unique_html_sha256"] == 8
    assert sb["stats"]["stealth_detected"] >= 1
    for rep in sb["reports"]:
        assert (PROJECT_ROOT / rep["screenshot_path"]).exists()
