"""Integration tests for takedown dispatch channels using a real local HTTP server (Fase E)."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from src.takedown_agent.draft_emailer import TakedownDraftAgent
from tests.test_takedown_agent import _make_synthetic_frames
from src.takedown_agent.evidence_builder import EvidenceBuilder


def _start_capture_server():
    captured: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8") if length else ""
            captured.append({"path": self.path, "body": body})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, captured


def test_webhook_channel_posts_real_payload_to_local_server(tmp_path: Path) -> None:
    domains_df, indicators_df = _make_synthetic_frames()
    builder = EvidenceBuilder(domains_df, indicators_df)
    pkt = builder.build_for_indicator("tracker_id", "gtm-test1", max_domains=10)

    server, port, captured = _start_capture_server()
    try:
        agent = TakedownDraftAgent(
            drafts_dir=tmp_path / "drafts_wh",
            env={"TAKEDOWN_WEBHOOK_URL": f"http://127.0.0.1:{port}/takedown"},
        )
        draft = agent.create_draft(pkt)
        agent.approve_draft(draft["draft_id"], reviewer_name="Admin")

        res = agent.send_draft(draft["draft_id"], channel="webhook", confirm_human_approval=True)
        assert res["status"] == "SENT_WEBHOOK"
        assert len(captured) == 1
        payload = json.loads(captured[0]["body"])
        assert payload["evidence_bundle_sha256"] == pkt.evidence_bundle_sha256
        assert payload["status"] == "APPROVED"
    finally:
        server.shutdown()
        server.server_close()


def test_webhook_channel_still_blocked_without_approval(tmp_path: Path) -> None:
    domains_df, indicators_df = _make_synthetic_frames()
    builder = EvidenceBuilder(domains_df, indicators_df)
    pkt = builder.build_for_indicator("tracker_id", "gtm-test1", max_domains=10)

    server, port, captured = _start_capture_server()
    try:
        agent = TakedownDraftAgent(
            drafts_dir=tmp_path / "drafts_wh2",
            env={"TAKEDOWN_WEBHOOK_URL": f"http://127.0.0.1:{port}/takedown"},
        )
        draft = agent.create_draft(pkt)
        # Not approved yet -> must raise and never hit the server.
        try:
            agent.send_draft(draft["draft_id"], channel="webhook", confirm_human_approval=True)
            raise AssertionError("expected HumanApprovalRequiredError")
        except Exception as exc:  # noqa: BLE001
            assert "approval" in str(exc).lower() or "APPROVED" in str(exc)
        assert captured == []
    finally:
        server.shutdown()
        server.server_close()
