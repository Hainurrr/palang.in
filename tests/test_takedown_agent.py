"""Unit, HITL guardrail, and Streamlit AppTest suite for PALANG.IN Fase 3."""

from __future__ import annotations

import base64
import json
from email import message_from_bytes
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from src.takedown_agent.draft_emailer import (
    HumanApprovalRequiredError,
    TakedownDraftAgent,
    render_draft_email,
)
from src.takedown_agent.evidence_builder import (
    EvidenceBuilder,
    compute_evidence_bundle_sha256,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def _make_synthetic_frames() -> tuple[pd.DataFrame, pd.DataFrame]:
    domains_df = pd.DataFrame(
        [
            {
                "fqdn": "slot1.pages.dev",
                "score": 100,
                "html_sha256": "aa" * 32,
                "screenshot_url": "https://cdn.example/1.jpg",
                "verified_at": "2026-12-05T10:00:00Z",
                "source": "ssl_certstream",
                "syndicate_code": "SYN-TEST1",
                "engine_type": "IDNPlay",
            },
            {
                "fqdn": "slot2.pages.dev",
                "score": 95,
                "html_sha256": "bb" * 32,
                "screenshot_url": "https://cdn.example/2.jpg",
                "verified_at": "2026-12-05T11:00:00Z",
                "source": "ssl_certstream",
                "syndicate_code": "SYN-TEST1",
                "engine_type": "Pay4D",
            },
            {
                "fqdn": "togel3.com",
                "score": 90,
                "html_sha256": "cc" * 32,
                "screenshot_url": "https://cdn.example/3.jpg",
                "verified_at": "2026-12-05T12:00:00Z",
                "source": "verifier_cta_hop",
                "syndicate_code": "SYN-TEST2",
                "engine_type": "",
            },
        ]
    )
    indicators_df = pd.DataFrame(
        [
            {"fqdn": "slot1.pages.dev", "indicator_type": "tracker_id", "indicator_value": "gtm-test1"},
            {"fqdn": "slot2.pages.dev", "indicator_type": "tracker_id", "indicator_value": "gtm-test1"},
            {"fqdn": "togel3.com", "indicator_type": "tracker_id", "indicator_value": "gtm-test1"},
            {"fqdn": "slot1.pages.dev", "indicator_type": "livechat_id", "indicator_value": "lc_999"},
            {"fqdn": "togel3.com", "indicator_type": "ip", "indicator_value": "209.74.68.3"},
            {"fqdn": "togel3.com", "indicator_type": "asn", "indicator_value": "as22612"},
            {"fqdn": "slot1.pages.dev", "indicator_type": "cta_target_host", "indicator_value": "ln.run"},
            {"fqdn": "slot2.pages.dev", "indicator_type": "cta_target_host", "indicator_value": "www.gambleaware.org"},
            {"fqdn": "slot1.pages.dev", "indicator_type": "google_site_verification", "indicator_value": "#"},
        ]
    )
    return domains_df, indicators_df


def test_evidence_builder_builds_packet_and_blocks_poisoned() -> None:
    domains_df, indicators_df = _make_synthetic_frames()
    builder = EvidenceBuilder(domains_df, indicators_df)

    pkt = builder.build_for_indicator("tracker_id", "gtm-test1", max_domains=2)
    assert pkt.total_domains == 3
    assert pkt.pages_dev_count == 2
    assert pkt.pages_dev_share_pct == pytest.approx(66.67, abs=0.1)
    assert pkt.unique_html_sha256_count == 3
    assert pkt.polymorphism_ratio_pct == 100.0
    assert pkt.all_domains_truncated is True
    assert len(pkt.evidence_items) == 2
    assert "abuse@cloudflare.com" in pkt.recommended_recipient_email
    assert "209.74.68.3" in pkt.related_non_cf_ips

    expected_sha = compute_evidence_bundle_sha256(
        [("slot1.pages.dev", "aa" * 32), ("slot2.pages.dev", "bb" * 32), ("togel3.com", "cc" * 32)]
    )
    assert pkt.evidence_bundle_sha256 == expected_sha

    md = pkt.to_markdown()
    assert pkt.evidence_bundle_sha256 in md
    assert "https://cdn.example/1.jpg" in md

    # Guardrail: poisoned pivots must be rejected
    for itype, bad_val in (
        ("cta_target_host", "ln.run"),
        ("cta_target_host", "www.gambleaware.org"),
        ("google_site_verification", "#"),
        ("google_site_verification", "your-verification-code"),
    ):
        with pytest.raises(ValueError):
            builder.build_for_indicator(itype, bad_val)


def test_takedown_agent_strict_hitl_and_channels(tmp_path: Path) -> None:
    domains_df, indicators_df = _make_synthetic_frames()
    builder = EvidenceBuilder(domains_df, indicators_df)
    pkt = builder.build_for_indicator("tracker_id", "gtm-test1", max_domains=10)

    agent = TakedownDraftAgent(
        drafts_dir=tmp_path / "drafts",
        require_human_approval=True,
        offline_fallback=True,
        env={},
    )
    draft = agent.create_draft(pkt)
    did = draft["draft_id"]
    assert draft["status"] == "PENDING_REVIEW"

    # Cannot send or finalize export while PENDING_REVIEW
    with pytest.raises(HumanApprovalRequiredError):
        agent.send_draft(did, channel="offline", confirm_human_approval=True)
    with pytest.raises(HumanApprovalRequiredError):
        agent.send_draft(did, channel="smtp", confirm_human_approval=True)

    # Header injection protection
    with pytest.raises(ValueError):
        agent.approve_draft(did, reviewer_name="Alice\r\nBcc: attacker@evil.test")
    with pytest.raises(ValueError):
        agent.create_draft(pkt, recipient="victim@a.com\nBcc: evil@b.com")

    # Approve properly, but confirm_human_approval=False still blocked
    approved = agent.approve_draft(did, reviewer_name="Tim Analis PALANG.IN", review_note="Terverifikasi valid")
    assert approved["status"] == "APPROVED"
    assert approved["approved_by"] == "Tim Analis PALANG.IN"

    with pytest.raises(HumanApprovalRequiredError):
        agent.send_draft(did, channel="webhook", confirm_human_approval=False)

    # Offline export succeeds after approval + confirmation
    exported = agent.send_draft(did, channel="offline", confirm_human_approval=True)
    assert exported["status"] == "EXPORTED_OFFLINE"
    exp_files = exported["dispatch_result"]["files"]
    assert Path(exp_files["eml_path"]).exists()
    assert Path(exp_files["md_path"]).exists()
    assert Path(exp_files["json_path"]).exists()

    # Rejection also blocks sending
    draft2 = agent.create_draft(pkt)
    agent.reject_draft(draft2["draft_id"], reviewer_name="Reviewer B", reason="Duplikat")
    with pytest.raises(HumanApprovalRequiredError):
        agent.send_draft(draft2["draft_id"], channel="offline", confirm_human_approval=True)

    # Mocked SMTP channel
    smtp_calls: list[tuple] = []

    class _FakeSMTP:
        def __init__(self, host, port, timeout=10) -> None:
            smtp_calls.append(("init", host, port))

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def starttls(self):
            smtp_calls.append(("starttls",))

        def login(self, user, pw):
            smtp_calls.append(("login", user))

        def sendmail(self, frm, to_list, msg_bytes):
            smtp_calls.append(("sendmail", frm, list(to_list), len(msg_bytes)))

    agent_smtp = TakedownDraftAgent(
        drafts_dir=tmp_path / "drafts_smtp",
        env={
            "SMTP_HOST": "smtp.example.local",
            "SMTP_PORT": "587",
            "SMTP_USER": "soc@palang.in",
            "SMTP_PASSWORD": "secret",
            "TAKEDOWN_FROM_EMAIL": "soc@palang.in",
        },
    )
    d_smtp = agent_smtp.create_draft(pkt, recipient="abuse@cloudflare.com")
    agent_smtp.approve_draft(d_smtp["draft_id"], reviewer_name="Admin")
    res_smtp = agent_smtp.send_draft(
        d_smtp["draft_id"],
        channel="smtp",
        confirm_human_approval=True,
        smtp_factory=_FakeSMTP,
    )
    assert res_smtp["status"] == "SENT_SMTP"
    assert ("starttls",) in smtp_calls
    assert any(c[0] == "sendmail" for c in smtp_calls)

    # Missing SMTP host falls back cleanly to EXPORTED_OFFLINE when offline_fallback=True
    agent_fb = TakedownDraftAgent(drafts_dir=tmp_path / "drafts_fb", offline_fallback=True, env={})
    d_fb = agent_fb.create_draft(pkt)
    agent_fb.approve_draft(d_fb["draft_id"], reviewer_name="Admin")
    res_fb = agent_fb.send_draft(d_fb["draft_id"], channel="smtp", confirm_human_approval=True)
    assert res_fb["status"] == "EXPORTED_OFFLINE"
    assert res_fb["dispatch_result"]["fallback_from"] == "smtp"

    # Mocked Gmail Draft & Webhook channels
    http_calls: list[dict] = []

    class _FakeResp:
        def __init__(self, status_code=200, body=None) -> None:
            self.status_code = status_code
            self._body = body or {"id": "gmail_draft_001"}

        def json(self):
            return self._body

    def _fake_post(url, headers=None, json=None, timeout=10):
        http_calls.append({"url": url, "headers": headers, "json": json})
        return _FakeResp()

    agent_api = TakedownDraftAgent(
        drafts_dir=tmp_path / "drafts_api",
        env={
            "GMAIL_ACCESS_TOKEN": "ya29.fake-token",
            "GMAIL_USER_ID": "me",
            "TAKEDOWN_WEBHOOK_URL": "https://hooks.example.local/takedown",
        },
    )
    d_gmail = agent_api.create_draft(pkt)
    agent_api.approve_draft(d_gmail["draft_id"], reviewer_name="Admin")
    res_gmail = agent_api.send_draft(
        d_gmail["draft_id"], channel="gmail_draft", confirm_human_approval=True, http_post=_fake_post
    )
    assert res_gmail["status"] == "GMAIL_DRAFT_CREATED"
    raw_b64 = http_calls[0]["json"]["message"]["raw"]
    parsed_eml = message_from_bytes(base64.urlsafe_b64decode(raw_b64))
    assert parsed_eml["X-Palang-In-Bundle-SHA256"] == pkt.evidence_bundle_sha256

    d_wh = agent_api.create_draft(pkt)
    agent_api.approve_draft(d_wh["draft_id"], reviewer_name="Admin")
    res_wh = agent_api.send_draft(
        d_wh["draft_id"], channel="webhook", confirm_human_approval=True, http_post=_fake_post
    )
    assert res_wh["status"] == "SENT_WEBHOOK"
    assert http_calls[1]["json"]["evidence_bundle_sha256"] == pkt.evidence_bundle_sha256

    # Audit log captures blocked attempt too
    audit = agent.get_audit_log()
    assert any(a["action"] == "SEND_BLOCKED_UNAPPROVED" for a in audit)


def test_real_generated_sample_drafts_integrity() -> None:
    drafts_dir = PROJECT_ROOT / "data/processed/takedown_drafts"
    agent = TakedownDraftAgent(drafts_dir=drafts_dir)
    drafts = agent.list_drafts()
    assert len(drafts) >= 3
    for d in drafts:
        assert d["status"] == "PENDING_REVIEW"
        pkt = d["packet"]
        assert pkt["total_domains"] >= 5
        assert len(pkt["evidence_items"]) >= 5
        assert len(pkt["evidence_bundle_sha256"]) == 64


def test_streamlit_dashboard_headless_apptest() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "src/dashboard/app.py"), default_timeout=30)
    at.run()
    assert not at.exception, f"Streamlit AppTest failed with exceptions: {at.exception}"

    op_tabs = [t.label for t in at.tabs]
    for expected in (
        "Live Firewall & Log",
        "Whitelist (Human-in-the-Loop)",
        "Panduan Router DNS",
    ):
        assert expected in op_tabs, f"Missing expected operational tab: {expected}"

    at.radio(key="palang_work_mode").set_value("Intelijen & Investigasi").run()
    assert not at.exception, f"Intel mode AppTest failed: {at.exception}"

    intel_tabs = [t.label for t in at.tabs]
    for expected in (
        "Radar, Sandbox & Visual AI",
        "Syndicate Chokepoints",
        "Takedown Drafts",
        "Benchmark, Kurasi & Demo",
    ):
        assert expected in intel_tabs, f"Missing expected intel tab: {expected}"

    all_text = "\n".join(
        [
            *(m.value for m in at.markdown),
            *(s.value for s in at.subheader),
            *(i.value for i in at.info),
            *(c.value for c in at.caption),
        ]
    )
    assert "Pemetaan Titik Cekik Bandar" in all_text
    assert "Draf Bukti Siap Tinjau Manusia" in all_text
    assert "Kontrol Human-in-the-Loop Ketat Aktif" in all_text
    assert "Prasyarat HITL:" in all_text or "Total Draf" in all_text
