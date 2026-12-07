"""Human-in-the-loop (HITL) Autonomous Takedown Draft & Dispatch Agent."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Callable, Mapping

import requests

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings
from src.takedown_agent.evidence_builder import EvidenceBuilder, EvidencePacket

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


VALID_STATUSES: frozenset[str] = frozenset(
    {
        "PENDING_REVIEW",
        "APPROVED",
        "REJECTED",
        "EXPORTED_OFFLINE",
        "SENT_SMTP",
        "GMAIL_DRAFT_CREATED",
        "SENT_WEBHOOK",
    }
)


class HumanApprovalRequiredError(PermissionError):
    """Raised when an external dispatch or export lacks explicit human approval."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validate_single_line_header(value: str, field_name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ValueError(f"Field `{field_name}` tidak boleh kosong.")
    if "\r" in text or "\n" in text:
        raise ValueError(f"Field `{field_name}` mengandung karakter newline yang tidak diizinkan.")
    return text


def _packet_to_dict(packet: EvidencePacket | dict) -> dict:
    return packet.to_dict() if isinstance(packet, EvidencePacket) else dict(packet)


def render_draft_email(
    packet: EvidencePacket | dict,
    recipient: str,
    sender: str = "palang-in-abuse@localhost",
    approved_by: str | None = None,
    approved_at: str | None = None,
) -> dict:
    """Render plain-text, Markdown, and RFC 5322 EML message from an EvidencePacket."""
    p = _packet_to_dict(packet)
    clean_to = _validate_single_line_header(recipient, "recipient")
    clean_from = _validate_single_line_header(sender or "palang-in-abuse@localhost", "sender")

    subject = (
        f"[PALANG.IN Abuse Report] {p['target_type']}:{p['target_value']} "
        f"({p['total_domains']} domains | {p['pages_dev_count']} pages.dev)"
    )
    subject = _validate_single_line_header(subject, "subject")

    status_line = (
        f"APPROVED oleh {approved_by} pada {approved_at}"
        if approved_by
        else "PENDING_REVIEW (Menunggu persetujuan manusia — belum disetujui)"
    )

    domain_lines = []
    for idx, item in enumerate(p.get("evidence_items", []), start=1):
        sha_disp = item.get("html_sha256", "")[:16] or "-"
        ss_disp = item.get("screenshot_url", "") or "-"
        domain_lines.append(
            f"{idx:02d}. {item['fqdn']} | score={item['score']:.0f} | "
            f"sha256={sha_disp}... | screenshot={ss_disp}"
        )

    body_text = "\n".join(
        [
            "Yth. Tim Trust & Safety / Abuse Response,",
            "",
            "Berikut adalah laporan terstruktur infrastruktur perjudian online (judol) "
            "yang dihasilkan oleh PALANG.IN Threat Intelligence & Graph-Denoising Engine.",
            "",
            f"Status Tinjauan Manusia : {status_line}",
            f"ID Paket Bukti          : {p['packet_id']}",
            f"Target Chokepoint       : {p['target_type']}:{p['target_value']}",
            f"Total Domain Terhubung  : {p['total_domains']} ({p['pages_dev_count']} *.pages.dev / {p['pages_dev_share_pct']}%)",
            f"Polimorfisme HTML       : {p['unique_html_sha256_count']} hash unik ({p['polymorphism_ratio_pct']}%)",
            f"Rata-rata Skor Risiko   : {p['avg_risk_score']}/100",
            f"Integritas Bundle SHA256: {p['evidence_bundle_sha256']}",
            "",
            "Ringkasan Dampak:",
            p["impact_summary"],
            "",
            "Indikator Terkait:",
            f"- Tracker ID         : {', '.join(p.get('related_tracker_ids', [])) or '-'}",
            f"- LiveChat ID        : {', '.join(p.get('related_livechat_ids', [])) or '-'}",
            f"- IP Non-Cloudflare  : {', '.join(p.get('related_non_cf_ips', [])) or '-'}",
            f"- ASN Terobservasi   : {', '.join(p.get('related_asns', [])) or '-'}",
            "",
            f"Daftar Sampel Bukti Domain ({len(domain_lines)} domain):",
            *domain_lines,
            "",
            "Catatan: Laporan ini disusun lokal oleh PALANG.IN dan hanya dikirim setelah "
            "persetujuan eksplisit operator manusia (Human-in-the-Loop).",
            "",
            "Hormat kami,",
            "PALANG.IN — Autonomous Takedown Agent (Human-in-the-Loop)",
        ]
    )

    body_markdown = "\n".join(
        [
            f"### Draf Laporan Abuse PALANG.IN (`{p['packet_id']}`)",
            f"- **Kepada:** `{clean_to}` ({p.get('recommended_recipient_role', '-')})",
            f"- **Subjek:** `{subject}`",
            f"- **Status:** `{status_line}`",
            f"- **Chokepoint:** `{p['target_type']}:{p['target_value']}`",
            f"- **Cakupan:** `{p['total_domains']}` domain (`{p['pages_dev_count']}` `*.pages.dev`)",
            f"- **SHA-256 Integritas:** `{p['evidence_bundle_sha256']}`",
            "",
            p["impact_summary"],
            "",
            "| # | Domain | Skor | `html_sha256` (prefix) | `screenshot_url` |",
            "| ---: | :--- | ---: | :--- | :--- |",
            *[
                f"| {idx} | `{it['fqdn']}` | {it['score']:.0f} | "
                f"`{(it.get('html_sha256') or '-')[:16]}...` | {it.get('screenshot_url') or '-'} |"
                for idx, it in enumerate(p.get("evidence_items", []), start=1)
            ],
        ]
    )

    msg = EmailMessage()
    msg["From"] = clean_from
    msg["To"] = clean_to
    msg["Subject"] = subject
    msg["X-Palang-In-Packet-ID"] = str(p["packet_id"])
    msg["X-Palang-In-Status"] = "APPROVED" if approved_by else "PENDING_REVIEW"
    msg["X-Palang-In-Bundle-SHA256"] = str(p["evidence_bundle_sha256"])
    if approved_by:
        msg["X-Palang-In-Approved-By"] = _validate_single_line_header(
            approved_by, "approved_by"
        )
    msg.set_content(body_text, charset="utf-8")

    return {
        "subject": subject,
        "body_text": body_text,
        "body_markdown": body_markdown,
        "eml_bytes": msg.as_bytes(),
    }


class TakedownDraftAgent:
    """Manage reviewable takedown drafts with mandatory human approval gating."""

    def __init__(
        self,
        drafts_dir: str | Path = "data/processed/takedown_drafts",
        require_human_approval: bool = True,
        offline_fallback: bool = True,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.drafts_dir = Path(drafts_dir)
        self.exports_dir = self.drafts_dir / "exports"
        self.previews_dir = self.drafts_dir / "previews"
        self.audit_log_path = self.drafts_dir / "audit_log.json"
        self.require_human_approval = bool(require_human_approval)
        self.offline_fallback = bool(offline_fallback)
        self.env = env if env is not None else os.environ

        self.drafts_dir.mkdir(parents=True, exist_ok=True)
        self.exports_dir.mkdir(parents=True, exist_ok=True)
        self.previews_dir.mkdir(parents=True, exist_ok=True)
        if not self.audit_log_path.exists():
            self.audit_log_path.write_text("[]", encoding="utf-8")

    @classmethod
    def from_config(cls, config_path: Path = DEFAULT_CONFIG_PATH) -> "TakedownDraftAgent":
        if load_dotenv is not None:
            load_dotenv()
        cfg = load_settings(config_path)
        paths = cfg.get("paths", {})
        td_cfg = cfg.get("takedown_agent", {})

        req_env = os.environ.get("TAKEDOWN_REQUIRE_HUMAN_APPROVAL")
        fb_env = os.environ.get("TAKEDOWN_OFFLINE_FALLBACK")
        require_hitl = (
            str(req_env).strip().lower() == "true"
            if req_env is not None and str(req_env).strip()
            else bool(td_cfg.get("require_human_approval", True))
        )
        fallback = (
            str(fb_env).strip().lower() == "true"
            if fb_env is not None and str(fb_env).strip()
            else bool(td_cfg.get("offline_fallback", True))
        )
        return cls(
            drafts_dir=paths.get("takedown_drafts_dir", "data/processed/takedown_drafts"),
            require_human_approval=require_hitl,
            offline_fallback=fallback,
        )

    def _draft_path(self, draft_id: str) -> Path:
        return self.drafts_dir / f"{draft_id}.json"

    def _save_draft(self, draft: dict) -> dict:
        self._draft_path(draft["draft_id"]).write_text(
            json.dumps(draft, indent=2), encoding="utf-8"
        )
        return draft

    def _append_audit(
        self,
        action: str,
        draft_id: str,
        actor: str = "system",
        channel: str = "",
        detail: str = "",
    ) -> None:
        try:
            records = json.loads(self.audit_log_path.read_text(encoding="utf-8"))
            if not isinstance(records, list):
                records = []
        except Exception:
            records = []

        records.append(
            {
                "timestamp": _utc_now_iso(),
                "action": action,
                "draft_id": draft_id,
                "actor": actor,
                "channel": channel,
                "detail": detail,
            }
        )
        self.audit_log_path.write_text(json.dumps(records, indent=2), encoding="utf-8")

    def get_audit_log(self, limit: int = 100) -> list[dict]:
        """Return newest audit log entries up to `limit`."""
        try:
            records = json.loads(self.audit_log_path.read_text(encoding="utf-8"))
        except Exception:
            return []
        if not isinstance(records, list):
            return []
        return list(reversed(records[-max(1, int(limit)) :]))

    def create_draft(
        self,
        packet: EvidencePacket | dict,
        recipient: str | None = None,
        note: str = "",
    ) -> dict:
        """Create a new takedown draft in `PENDING_REVIEW` status."""
        p = _packet_to_dict(packet)
        env_to = str(self.env.get("TAKEDOWN_DEFAULT_TO", "") or "").strip()
        clean_recipient = _validate_single_line_header(
            recipient or env_to or p.get("recommended_recipient_email", "abuse-review@palang.in.local"),
            "recipient",
        )
        sender = str(
            self.env.get("TAKEDOWN_FROM_EMAIL", "") or "palang-in-abuse@localhost"
        ).strip()

        now_ts = _utc_now_iso()
        slug_raw = f"{p['packet_id']}|{clean_recipient}|{now_ts}"
        short_hash = hashlib.sha256(slug_raw.encode("utf-8")).hexdigest()[:8].upper()
        draft_id = f"TD-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{short_hash}"

        rendered = render_draft_email(p, recipient=clean_recipient, sender=sender)
        draft = {
            "draft_id": draft_id,
            "created_at": now_ts,
            "updated_at": now_ts,
            "status": "PENDING_REVIEW",
            "recipient": clean_recipient,
            "sender": sender,
            "subject": rendered["subject"],
            "body_text": rendered["body_text"],
            "body_markdown": rendered["body_markdown"],
            "approved_by": None,
            "approved_at": None,
            "rejected_by": None,
            "rejected_at": None,
            "review_note": note,
            "dispatch_channel": None,
            "dispatched_at": None,
            "dispatch_result": None,
            "packet": p,
        }
        self._save_draft(draft)
        self._append_audit(
            action="CREATED",
            draft_id=draft_id,
            actor="takedown_agent",
            detail=f"target={p['target_type']}:{p['target_value']} recipient={clean_recipient}",
        )
        return draft

    def list_drafts(self, status: str | None = None) -> list[dict]:
        """List saved drafts sorted newest first."""
        drafts: list[dict] = []
        for p in self.drafts_dir.glob("TD-*.json"):
            try:
                item = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                continue
            if status and status != "ALL" and item.get("status") != status:
                continue
            drafts.append(item)
        drafts.sort(key=lambda d: (d.get("created_at", ""), d.get("draft_id", "")), reverse=True)
        return drafts

    def get_draft(self, draft_id: str) -> dict:
        """Load one takedown draft by ID."""
        path = self._draft_path(draft_id)
        if not path.exists():
            raise FileNotFoundError(f"Draf takedown tidak ditemukan: {draft_id}")
        return json.loads(path.read_text(encoding="utf-8"))

    def approve_draft(
        self,
        draft_id: str,
        reviewer_name: str,
        review_note: str = "",
        recipient_override: str | None = None,
    ) -> dict:
        """Approve a pending draft after explicit human review."""
        clean_reviewer = _validate_single_line_header(reviewer_name, "reviewer_name")
        draft = self.get_draft(draft_id)
        if recipient_override and recipient_override.strip():
            draft["recipient"] = _validate_single_line_header(
                recipient_override, "recipient"
            )

        now_ts = _utc_now_iso()
        rendered = render_draft_email(
            draft["packet"],
            recipient=draft["recipient"],
            sender=draft.get("sender", "palang-in-abuse@localhost"),
            approved_by=clean_reviewer,
            approved_at=now_ts,
        )
        draft["status"] = "APPROVED"
        draft["approved_by"] = clean_reviewer
        draft["approved_at"] = now_ts
        draft["rejected_by"] = None
        draft["rejected_at"] = None
        draft["review_note"] = str(review_note or "").strip()
        draft["updated_at"] = now_ts
        draft["subject"] = rendered["subject"]
        draft["body_text"] = rendered["body_text"]
        draft["body_markdown"] = rendered["body_markdown"]

        self._save_draft(draft)
        self._append_audit(
            action="APPROVED",
            draft_id=draft_id,
            actor=clean_reviewer,
            detail=draft["review_note"] or "Persetujuan eksplisit reviewer",
        )
        return draft

    def reject_draft(
        self,
        draft_id: str,
        reviewer_name: str,
        reason: str = "",
    ) -> dict:
        """Reject a draft so it cannot be dispatched externally."""
        clean_reviewer = _validate_single_line_header(reviewer_name, "reviewer_name")
        draft = self.get_draft(draft_id)
        now_ts = _utc_now_iso()

        draft["status"] = "REJECTED"
        draft["rejected_by"] = clean_reviewer
        draft["rejected_at"] = now_ts
        draft["approved_by"] = None
        draft["approved_at"] = None
        draft["review_note"] = str(reason or "Ditolak saat tinjauan manusia").strip()
        draft["updated_at"] = now_ts

        self._save_draft(draft)
        self._append_audit(
            action="REJECTED",
            draft_id=draft_id,
            actor=clean_reviewer,
            detail=draft["review_note"],
        )
        return draft

    def _require_approval(self, draft: dict, confirm_human_approval: bool, channel: str) -> None:
        if not self.require_human_approval:
            return
        if (
            draft.get("status") != "APPROVED"
            or not str(draft.get("approved_by") or "").strip()
            or not bool(confirm_human_approval)
        ):
            self._append_audit(
                action="SEND_BLOCKED_UNAPPROVED",
                draft_id=draft["draft_id"],
                actor="hitl_guard",
                channel=channel,
                detail=(
                    f"status={draft.get('status')} "
                    f"confirm_human_approval={confirm_human_approval}"
                ),
            )
            raise HumanApprovalRequiredError(
                f"Pengiriman melalui `{channel}` ditolak: draf `{draft['draft_id']}` "
                "wajib berstatus APPROVED oleh reviewer manusia dan memiliki konfirmasi eksplisit."
            )

    def _write_export_bundle(self, draft: dict, target_dir: Path, prefix: str = "") -> dict[str, str]:
        rendered = render_draft_email(
            draft["packet"],
            recipient=draft["recipient"],
            sender=draft.get("sender", "palang-in-abuse@localhost"),
            approved_by=draft.get("approved_by"),
            approved_at=draft.get("approved_at"),
        )
        base = f"{draft['draft_id']}{prefix}"
        eml_path = target_dir / f"{base}.eml"
        md_path = target_dir / f"{base}.md"
        json_path = target_dir / f"{base}.json"

        eml_path.write_bytes(rendered["eml_bytes"])
        md_path.write_text(rendered["body_markdown"], encoding="utf-8")
        json_path.write_text(json.dumps(draft, indent=2), encoding="utf-8")

        return {
            "eml_path": str(eml_path),
            "md_path": str(md_path),
            "json_path": str(json_path),
        }

    def export_draft_offline(
        self,
        draft_id: str,
        confirm_human_approval: bool = False,
        include_preview: bool = False,
    ) -> dict:
        """Export local preview files or finalized approved offline artifacts."""
        draft = self.get_draft(draft_id)
        if include_preview and draft.get("status") == "PENDING_REVIEW":
            files = self._write_export_bundle(draft, self.previews_dir, prefix="_PREVIEW")
            return {"mode": "preview", "status": draft["status"], "files": files}

        self._require_approval(draft, confirm_human_approval=confirm_human_approval, channel="offline")
        files = self._write_export_bundle(draft, self.exports_dir)
        now_ts = _utc_now_iso()
        draft["status"] = "EXPORTED_OFFLINE"
        draft["dispatch_channel"] = "offline"
        draft["dispatched_at"] = now_ts
        draft["updated_at"] = now_ts
        draft["dispatch_result"] = {"files": files}
        self._save_draft(draft)
        self._append_audit(
            action="EXPORTED_OFFLINE",
            draft_id=draft_id,
            actor=str(draft.get("approved_by") or "reviewer"),
            channel="offline",
            detail=files["eml_path"],
        )
        return draft

    def send_draft(
        self,
        draft_id: str,
        channel: str = "offline",
        confirm_human_approval: bool = False,
        offline_fallback: bool | None = None,
        smtp_factory: Callable[..., Any] | None = None,
        http_post: Callable[..., Any] | None = None,
    ) -> dict:
        """Dispatch an APPROVED draft over offline/smtp/gmail_draft/webhook channels."""
        clean_channel = str(channel or "offline").strip().lower()
        draft = self.get_draft(draft_id)
        self._require_approval(
            draft, confirm_human_approval=confirm_human_approval, channel=clean_channel
        )

        use_fallback = self.offline_fallback if offline_fallback is None else bool(offline_fallback)
        if clean_channel == "offline":
            return self.export_draft_offline(
                draft_id, confirm_human_approval=confirm_human_approval, include_preview=False
            )

        rendered = render_draft_email(
            draft["packet"],
            recipient=draft["recipient"],
            sender=draft.get("sender", "palang-in-abuse@localhost"),
            approved_by=draft.get("approved_by"),
            approved_at=draft.get("approved_at"),
        )
        post_fn = http_post or requests.post

        try:
            if clean_channel == "smtp":
                smtp_host = str(self.env.get("SMTP_HOST", "") or "").strip()
                if not smtp_host:
                    raise RuntimeError("SMTP_HOST belum dikonfigurasi di .env")
                smtp_port = int(self.env.get("SMTP_PORT", "587") or 587)
                smtp_user = str(self.env.get("SMTP_USER", "") or "").strip()
                smtp_pass = str(self.env.get("SMTP_PASSWORD", "") or "").strip()
                sender_addr = str(
                    self.env.get("TAKEDOWN_FROM_EMAIL", "")
                    or smtp_user
                    or draft.get("sender", "palang-in-abuse@localhost")
                ).strip()

                cls_smtp = smtp_factory or (
                    smtplib.SMTP_SSL if smtp_port == 465 else smtplib.SMTP
                )
                with cls_smtp(smtp_host, smtp_port, timeout=10) as client:
                    if smtp_port != 465 and hasattr(client, "starttls"):
                        client.starttls()
                    if smtp_user and smtp_pass:
                        client.login(smtp_user, smtp_pass)
                    client.sendmail(sender_addr, [draft["recipient"]], rendered["eml_bytes"])

                new_status = "SENT_SMTP"
                dispatch_meta = {"smtp_host": smtp_host, "smtp_port": smtp_port}

            elif clean_channel == "gmail_draft":
                token = str(self.env.get("GMAIL_ACCESS_TOKEN", "") or "").strip()
                if not token:
                    raise RuntimeError("GMAIL_ACCESS_TOKEN belum dikonfigurasi di .env")
                user_id = str(self.env.get("GMAIL_USER_ID", "me") or "me").strip()
                raw_b64 = base64.urlsafe_b64encode(rendered["eml_bytes"]).decode("ascii")
                url = f"https://gmail.googleapis.com/gmail/v1/users/{user_id}/drafts"
                resp = post_fn(
                    url,
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                    },
                    json={"message": {"raw": raw_b64}},
                    timeout=10,
                )
                if getattr(resp, "status_code", 500) >= 400:
                    raise RuntimeError(f"Gmail API HTTP {resp.status_code}")
                resp_json = resp.json() if hasattr(resp, "json") else {}
                new_status = "GMAIL_DRAFT_CREATED"
                dispatch_meta = {"gmail_draft_id": resp_json.get("id", "created")}

            elif clean_channel == "webhook":
                webhook_url = str(self.env.get("TAKEDOWN_WEBHOOK_URL", "") or "").strip()
                if not webhook_url:
                    raise RuntimeError("TAKEDOWN_WEBHOOK_URL belum dikonfigurasi di .env")
                timeout_sec = float(self.env.get("TAKEDOWN_WEBHOOK_TIMEOUT_SEC", "10") or 10)
                payload = {
                    "draft_id": draft["draft_id"],
                    "packet_id": draft["packet"]["packet_id"],
                    "status": "APPROVED",
                    "approved_by": draft["approved_by"],
                    "approved_at": draft["approved_at"],
                    "recipient": draft["recipient"],
                    "subject": rendered["subject"],
                    "target_type": draft["packet"]["target_type"],
                    "target_value": draft["packet"]["target_value"],
                    "total_domains": draft["packet"]["total_domains"],
                    "pages_dev_count": draft["packet"]["pages_dev_count"],
                    "evidence_bundle_sha256": draft["packet"]["evidence_bundle_sha256"],
                    "sample_domains": [
                        it["fqdn"] for it in draft["packet"].get("evidence_items", [])[:20]
                    ],
                }
                resp = post_fn(webhook_url, json=payload, timeout=timeout_sec)
                if getattr(resp, "status_code", 500) >= 400:
                    raise RuntimeError(f"Webhook HTTP {resp.status_code}")
                new_status = "SENT_WEBHOOK"
                dispatch_meta = {"webhook_status_code": getattr(resp, "status_code", 200)}

            else:
                raise ValueError(f"Kanal pengiriman tidak dikenal: {clean_channel}")

        except Exception as exc:
            if not use_fallback or clean_channel not in ("smtp", "gmail_draft", "webhook"):
                raise
            files = self._write_export_bundle(draft, self.exports_dir)
            now_ts = _utc_now_iso()
            draft["status"] = "EXPORTED_OFFLINE"
            draft["dispatch_channel"] = "offline"
            draft["dispatched_at"] = now_ts
            draft["updated_at"] = now_ts
            draft["dispatch_result"] = {
                "fallback_from": clean_channel,
                "fallback_reason": str(exc),
                "files": files,
            }
            self._save_draft(draft)
            self._append_audit(
                action="EXPORTED_OFFLINE",
                draft_id=draft_id,
                actor=str(draft.get("approved_by") or "reviewer"),
                channel="offline",
                detail=f"fallback_from={clean_channel} reason={exc}",
            )
            return draft

        now_ts = _utc_now_iso()
        draft["status"] = new_status
        draft["dispatch_channel"] = clean_channel
        draft["dispatched_at"] = now_ts
        draft["updated_at"] = now_ts
        draft["dispatch_result"] = dispatch_meta
        self._save_draft(draft)
        self._append_audit(
            action=new_status,
            draft_id=draft_id,
            actor=str(draft.get("approved_by") or "reviewer"),
            channel=clean_channel,
            detail=json.dumps(dispatch_meta),
        )
        return draft


def generate_sample_drafts(config_path: Path = DEFAULT_CONFIG_PATH) -> list[dict]:
    """Idempotently generate 3 PENDING_REVIEW drafts for top chokepoints."""
    cfg = load_settings(config_path)
    paths = cfg.get("paths", {})
    td_cfg = cfg.get("takedown_agent", {})
    max_domains = int(td_cfg.get("max_evidence_domains", 50))

    cp_path = Path(paths.get("chokepoints_json", "data/processed/chokepoints_summary.json"))
    if not cp_path.exists():
        raise FileNotFoundError(
            f"Jalankan `python -m src.graph_intel.chokepoint_mapper` terlebih dahulu ({cp_path})."
        )
    cp_summary = json.loads(cp_path.read_text(encoding="utf-8"))
    cats = cp_summary.get("categories", {})

    agent = TakedownDraftAgent.from_config(config_path)
    existing_targets = {
        (d["packet"]["target_type"], d["packet"]["target_value"])
        for d in agent.list_drafts()
        if "packet" in d
    }

    targets: list[dict] = []
    for cat_key in ("tracker_id", "non_cloudflare_ip", "pages_dev_cluster"):
        rows = cats.get(cat_key, [])
        if rows:
            targets.append(rows[0])

    builder: EvidenceBuilder | None = None
    created: list[dict] = []
    for row in targets:
        t_type = str(row.get("category", ""))
        if t_type == "pages_dev_cluster":
            cid = str(row.get("cluster_id") or row.get("chokepoint_value", ""))
            pt = str(row.get("primary_pivot_type", ""))
            pv = str(row.get("primary_pivot_value", ""))
            t_val = f"{cid} ({pt}:{pv})" if pt and pv else cid
        else:
            t_val = str(row.get("primary_pivot_value") or row.get("chokepoint_value", ""))

        if (t_type, t_val) in existing_targets:
            continue
        if builder is None:
            builder = EvidenceBuilder.from_config(config_path)
        pkt = builder.build_for_chokepoint(row, max_domains=max_domains)
        draft = agent.create_draft(
            pkt,
            note="Draf sampel otomatis Fase 3 (menunggu tinjauan manusia).",
        )
        created.append(draft)

    return created


def main() -> None:
    parser = argparse.ArgumentParser(
        description="PALANG.IN Human-in-the-Loop Takedown Draft Agent."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument(
        "--generate-samples",
        action="store_true",
        help="Buat 3 draf PENDING_REVIEW dari Top Chokepoints.",
    )
    args = parser.parse_args()

    if args.generate_samples:
        created = generate_sample_drafts(args.config)
        agent = TakedownDraftAgent.from_config(args.config)
        all_drafts = agent.list_drafts()
        print(
            json.dumps(
                {
                    "newly_created": len(created),
                    "total_drafts": len(all_drafts),
                    "drafts": [
                        {
                            "draft_id": d["draft_id"],
                            "status": d["status"],
                            "target": f"{d['packet']['target_type']}:{d['packet']['target_value']}",
                            "total_domains": d["packet"]["total_domains"],
                            "pages_dev_count": d["packet"]["pages_dev_count"],
                            "recipient": d["recipient"],
                        }
                        for d in all_drafts
                    ],
                },
                indent=2,
            )
        )
    else:
        agent = TakedownDraftAgent.from_config(args.config)
        print(f"Total draf tersimpan: {len(agent.list_drafts())}")


if __name__ == "__main__":
    main()
