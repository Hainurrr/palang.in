"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _render_takedown_tab(cfg: dict) -> None:
    _render_section_heading("Draf Bukti Siap Tinjau Manusia", "file-shield")
    st.caption(
        tr(
            "Kontrol Human-in-the-Loop Ketat Aktif - persetujuan reviewer wajib sebelum kirim atau ekspor.",
            "Strict Human-in-the-Loop Active - explicit reviewer approval is required before dispatch or export.",
        )
    )

    agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
    all_drafts = agent.list_drafts()

    n_total = len(all_drafts)
    n_pending = sum(1 for d in all_drafts if d.get("status") == "PENDING_REVIEW")
    n_approved = sum(1 for d in all_drafts if d.get("status") == "APPROVED")
    n_dispatched = sum(
        1
        for d in all_drafts
        if d.get("status") in ("EXPORTED_OFFLINE", "SENT_SMTP", "GMAIL_DRAFT_CREATED", "SENT_WEBHOOK")
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric(
        tr("Total Draf", "Total Drafts"),
        f"{n_total}",
        border=True,
        height="stretch",
        help=tr(
            "Jumlah seluruh draf laporan penindakan (abuse/takedown) yang tersusun dari klaster sindikat.",
            "Total abuse/takedown report drafts generated from syndicate clusters.",
        ),
    )
    m2.metric(
        tr("Menunggu Review", "Pending Review"),
        f"{n_pending}",
        border=True,
        height="stretch",
        help=tr(
            "Draf yang masih menunggu pemeriksaan dan persetujuan manusia (Human-in-the-Loop) sebelum bisa dikirim.",
            "Drafts awaiting mandatory Human-in-the-Loop approval before dispatch.",
        ),
    )
    m3.metric(
        tr("Disetujui (Siap Kirim)", "Approved (Ready)"),
        f"{n_approved}",
        border=True,
        height="stretch",
        help=tr(
            "Draf yang sudah disetujui reviewer dan tombol kirim/ekspor finalnya terbuka.",
            "Drafts approved by a human reviewer with dispatch/export unlocked.",
        ),
    )
    m4.metric(
        tr("Terkirim / Ekspor Offline", "Dispatched / Exported"),
        f"{n_dispatched}",
        border=True,
        height="stretch",
        help=tr(
            "Draf yang sudah dikirim lewat kanal laporan atau diekspor menjadi berkas EML/JSON lokal.",
            "Drafts already sent via configured channels or exported locally as EML/JSON.",
        ),
    )

    paths = cfg.get("paths", {})
    cp_path = PROJECT_ROOT / paths.get("chokepoints_json", "data/processed/chokepoints_summary.json")
    with st.expander(translate_ui("Buat Draf Baru dari Top Chokepoints")):
        if cp_path.is_file():
            cp_data = _read_json_cached(*_file_cache_key(cp_path)) or {}
            top_rows = cp_data.get("top_overall", [])[:25]
            if top_rows:
                with st.form("td_create_form", clear_on_submit=False):
                    opts = {
                        f"[{r['category']}] {r['chokepoint_value']} ({r['domain_count']} dom, impact {r['impact_score']})": r
                        for r in top_rows
                    }
                    pick = st.selectbox(tr("Target Chokepoint", "Target Chokepoint"), list(opts.keys()), key="td_new_pick")
                    custom_to = st.text_input(
                        tr("Override Email Penerima (opsional)", "Override Recipient Email (optional)"),
                        placeholder=tr("Kosongkan untuk rekomendasi otomatis", "Leave blank for automatic recommendation"),
                        key="td_new_to",
                        help=tr(
                            "Pastikan alamat abuse penerima valid sebelum disetujui.",
                            "Verify the abuse recipient email is valid before approval.",
                        ),
                    )
                    create_sub = st.form_submit_button(
                        tr(
                            "Rangkai Bukti & Simpan Draf (PENDING_REVIEW)",
                            "Build Evidence & Save Draft (PENDING_REVIEW)",
                        ),
                        type="primary",
                    )
                if create_sub:
                    with st.spinner(tr("Menyusun paket bukti SHA-256...", "Building SHA-256 evidence packet...")):
                        builder = EvidenceBuilder.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                        max_doms = int(cfg.get("takedown_agent", {}).get("max_evidence_domains", 50))
                        pkt = builder.build_for_chokepoint(opts[pick], max_domains=max_doms)
                        created = agent.create_draft(
                            pkt,
                            recipient=custom_to.strip() or None,
                            note="Created manually from Takedown Drafts tab.",
                        )
                    st.session_state["palang_last_created_draft_id"] = created["draft_id"]
                    _push_flash(
                        "success",
                        tr(
                            f"Draf `{created['draft_id']}` dibuat (`PENDING_REVIEW`).",
                            f"Draft `{created['draft_id']}` created (`PENDING_REVIEW`).",
                        ),
                    )
                    st.rerun()
        else:
            st.caption(
                tr(
                    "Jalankan `chokepoint_mapper` terlebih dahulu untuk memilih target otomatis.",
                    "Run `chokepoint_mapper` first to enable automatic target selection.",
                )
            )

    if not all_drafts:
        st.info(
            tr(
                "Belum ada draf takedown. Buat dari tab Syndicate Chokepoints atau form di atas.",
                "No takedown drafts yet. Create one from Syndicate Chokepoints or the form above.",
            )
        )
        return

    f1, f2 = st.columns([1.15, 3.25], vertical_alignment="bottom")
    status_filter = f1.selectbox(
        tr("Filter Status Draf", "Filter Draft Status"),
        [
            "ALL",
            "PENDING_REVIEW",
            "APPROVED",
            "REJECTED",
            "EXPORTED_OFFLINE",
            "SENT_SMTP",
            "GMAIL_DRAFT_CREATED",
            "SENT_WEBHOOK",
        ],
        key="td_status_filter",
    )
    filtered_drafts = (
        all_drafts
        if status_filter == "ALL"
        else [d for d in all_drafts if d.get("status") == status_filter]
    )
    if not filtered_drafts:
        st.info(tr(f"Tidak ada draf berstatus `{status_filter}`.", f"No drafts with status `{status_filter}`."))
        return

    draft_labels = {
        f"{d['draft_id']} | {d['status']} | {d['packet']['target_type']}:{d['packet']['target_value']} ({d['packet']['total_domains']} dom)": d[
            "draft_id"
        ]
        for d in filtered_drafts
    }
    label_keys = list(draft_labels.keys())
    default_idx = 0
    pref_did = st.session_state.get("palang_last_created_draft_id")
    if pref_did:
        for i_k, lbl_k in enumerate(label_keys):
            if draft_labels[lbl_k] == pref_did:
                default_idx = i_k
                break

    selected_lbl = f2.selectbox(
        tr("Pilih Draf untuk Tinjauan", "Select Draft for Review"),
        label_keys,
        index=default_idx,
        key="td_select",
    )
    draft = agent.get_draft(draft_labels[selected_lbl])
    pkt = draft["packet"]
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    guard = inspect_packet_guardrails(draft, prot_sufs)

    # TOP DECISION & GUARDRAIL SUMMARY CARD (flat strips inside single container, above collapsible evidence)
    with st.container(border=True):
        st.markdown(
            f'<div class="palang-card-title">{render_svg_icon("lock-guard", size=17)}'
            f"<span>{tr('Ringkasan Guardrail &amp; Kelayakan Bukti (Human-in-the-Loop)', 'Guardrail Summary &amp; Evidence Readiness (Human-in-the-Loop)')}</span></div>",
            unsafe_allow_html=True,
        )
        pii_txt = tr("Lulus (0 PII)", "Passed (0 PII)") if guard["zero_pii_ok"] else tr("Periksa field IP", "Check IP fields")
        inst_txt = (
            tr("Bersih (0 institusi)", "Clear (0 institutional)")
            if guard["institutional_clear"]
            else tr(
                f"Perhatian: {len(guard['institutional_domains'])} domain .go.id/.ac.id",
                f"Notice: {len(guard['institutional_domains'])} .go.id/.ac.id domains",
            )
        )
        hash_txt = (
            tr(
                f"SHA-256 Valid | {guard['unique_hash_count']}/{guard['total_domains']} unik",
                f"Valid SHA-256 | {guard['unique_hash_count']}/{guard['total_domains']} unique",
            )
            if guard["sha256_valid"]
            else tr("Hash tidak lengkap", "Incomplete hashes")
        )
        rec_txt = f"{draft['status']} | {guard['recipient']}"
        ok_ic = render_svg_icon("shield-check", size=14)
        warn_ic = render_svg_icon("alert-triangle", size=14)

        st.markdown(
            '<div class="palang-guard-strip">'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">{tr("Privasi Zero PII", "Zero-PII Privacy")}</div>'
            f'<div class="palang-guard-val palang-guard-ok">{ok_ic}<span>{html.escape(pii_txt)}</span></div></div>'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">{tr("Guardrail Institusi (0.97)", "Institutional Guardrail (0.97)")}</div>'
            f'<div class="palang-guard-val {"palang-guard-ok" if guard["institutional_clear"] else "palang-guard-warn"}">'
            f'{ok_ic if guard["institutional_clear"] else warn_ic}<span>{html.escape(inst_txt)}</span></div></div>'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">{tr("Integritas Hash", "Hash Integrity")}</div>'
            f'<div class="palang-guard-val palang-guard-ok">{ok_ic}<span>{html.escape(hash_txt)}</span></div></div>'
            f'<div class="palang-guard-item"><div class="palang-guard-lbl">{tr("Status & Penerima", "Status & Recipient")}</div>'
            f'<div class="palang-guard-val {"palang-guard-warn" if guard["recipient_is_invalid"] else ""}">'
            f'{(warn_ic if guard["recipient_is_invalid"] else "")}<span>{html.escape(rec_txt)}</span></div></div>'
            "</div>"
            '<div class="palang-inline-metrics">'
            f'<div><div class="palang-im-lbl">{tr("Total Domain Bukti", "Total Evidence Domains")}</div><div class="palang-im-val">{pkt["total_domains"]}</div></div>'
            f'<div><div class="palang-im-lbl">{tr("Domain *.pages.dev", "*.pages.dev Domains")}</div><div class="palang-im-val">{pkt["pages_dev_count"]} ({pkt["pages_dev_share_pct"]}%)</div></div>'
            f'<div><div class="palang-im-lbl">{tr("HTML SHA-256 Unik", "Unique HTML SHA-256")}</div><div class="palang-im-val">{pkt["unique_html_sha256_count"]} ({pkt["polymorphism_ratio_pct"]}%)</div></div>'
            f'<div><div class="palang-im-lbl">{tr("Rata-rata Risk Score (0-1)", "Average Risk Score (0-1)")}</div><div class="palang-im-val">{float(pkt["avg_risk_score"]) / 100.0:.4f}</div>'
            f'<div class="palang-im-sub">{tr("Setara", "Equivalent")} {pkt["avg_risk_score"]}/100 ({tr("skala paket", "packet scale")})</div></div>'
            "</div>",
            unsafe_allow_html=True,
        )

        if guard["recipient_is_invalid"]:
            st.warning(
                tr(
                    f"Penerima saat ini adalah alamat placeholder `{guard['recipient']}` (`.invalid`). "
                    "Ganti ke email abuse/takedown terverifikasi sebelum mengirim keluar.",
                    f"Current recipient is a placeholder address `{guard['recipient']}` (`.invalid`). "
                    "Replace with a verified abuse/takedown email before external dispatch.",
                ),
                title=tr("Alamat penerima placeholder", "Placeholder recipient address"),
            )

        st.markdown(translate_ui("### Keputusan Reviewer Manusia"))
        r_col1, r_col2, r_col3 = st.columns([1.4, 2.1, 2.0], vertical_alignment="bottom")
        reviewer_name = r_col1.text_input(
            tr("Nama Reviewer", "Reviewer Name"),
            placeholder=tr("contoh: Tim Analis PALANG.IN", "e.g. PALANG.IN Analyst Team"),
            key="td_reviewer",
            help=tr(
                "Wajib diisi agar setiap persetujuan atau penolakan tercatat di audit log.",
                "Required so every approval or rejection is logged in the audit trail.",
            ),
        )
        review_note = r_col2.text_input(
            tr("Catatan Review", "Review Note"),
            placeholder=tr("Bukti hash & screenshot terverifikasi", "Hashes & screenshots verified"),
            key="td_note",
        )
        override_to = r_col3.text_input(
            tr("Email Penerima", "Recipient Email"),
            value=draft["recipient"],
            key=f"td_to_{draft['draft_id']}",
        )

        b_app, b_rej, _ = st.columns([1.4, 1.1, 2.5])
        if b_app.button(tr("Setujui Draf (Approve)", "Approve Draft"), type="primary", width="stretch", key="td_approve_btn"):
            if not reviewer_name.strip():
                st.warning(tr("Nama reviewer wajib diisi sebelum menyetujui draf.", "Reviewer name is required before approving."))
            else:
                try:
                    agent.approve_draft(
                        draft["draft_id"],
                        reviewer_name=reviewer_name.strip(),
                        review_note=review_note.strip(),
                        recipient_override=override_to.strip() or None,
                    )
                    _push_flash(
                        "success",
                        tr(
                            f"Draf `{draft['draft_id']}` telah DISETUJUI oleh {reviewer_name.strip()}.",
                            f"Draft `{draft['draft_id']}` APPROVED by {reviewer_name.strip()}.",
                        ),
                    )
                    st.rerun()
                except ValueError as exc:
                    st.error(tr(f"Gagal menyetujui draf: {exc}", f"Failed to approve draft: {exc}"))

        if b_rej.button(tr("Tolak Draf (Reject)", "Reject Draft"), width="stretch", key="td_reject_btn"):
            if not reviewer_name.strip():
                st.warning(tr("Nama reviewer wajib diisi sebelum menolak draf.", "Reviewer name is required before rejecting."))
            else:
                try:
                    agent.reject_draft(
                        draft["draft_id"],
                        reviewer_name=reviewer_name.strip(),
                        reason=review_note.strip() or "Rejected by reviewer",
                    )
                    _push_flash("warning", tr(f"Draf `{draft['draft_id']}` ditolak (REJECTED).", f"Draft `{draft['draft_id']}` rejected (REJECTED)."))
                    st.rerun()
                except ValueError as exc:
                    st.error(tr(f"Gagal menolak draf: {exc}", f"Failed to reject draft: {exc}"))

        is_approved = guard["is_approved"]
        if not is_approved:
            st.caption(
                tr(
                    "Prasyarat HITL: Setujui draf di atas (`APPROVED`) terlebih dahulu untuk membuka kanal pengiriman dan unduhan final.",
                    "HITL Prerequisite: Approve the draft above (`APPROVED`) first to unlock dispatch channels and final downloads.",
                )
            )
        else:
            st.markdown(translate_ui("### Pengiriman Terkontrol & Ekspor Final"))
            d1, d2, d3 = st.columns([1.95, 2.35, 1.2], vertical_alignment="bottom")
            channel = (
                d1.segmented_control(
                    tr("Kanal Pengiriman", "Dispatch Channel"),
                    ["offline", "smtp", "gmail_draft", "webhook"],
                    default="offline",
                    selection_mode="single",
                    required=True,
                    key="td_channel",
                )
                or "offline"
            )
            confirm_hitl = d2.checkbox(
                tr(
                    "Saya mengonfirmasi telah meninjau bukti dan menyetujui pengiriman/ekspor ini.",
                    "I confirm I have reviewed the evidence and approve this dispatch/export.",
                ),
                value=False,
                key="td_confirm_hitl",
            )
            if d3.button(
                tr("Eksekusi Kanal", "Execute Channel"),
                width="stretch",
                key="td_send_btn",
            ):
                if not confirm_hitl:
                    st.warning(
                        tr(
                            "Centang kotak konfirmasi peninjauan bukti sebelum menekan Eksekusi Kanal.",
                            "Check the evidence review confirmation box before executing.",
                        )
                    )
                else:
                    try:
                        res = agent.send_draft(
                            draft["draft_id"],
                            channel=channel,
                            confirm_human_approval=confirm_hitl,
                        )
                        _push_flash(
                            "success",
                            tr(
                                f"Eksekusi selesai! Status terbaru: `{res['status']}`.",
                                f"Execution completed! Latest status: `{res['status']}`.",
                            ),
                        )
                        st.rerun()
                    except HumanApprovalRequiredError as exc:
                        st.error(str(exc), title=tr("Persetujuan manusia diperlukan", "Human approval required"))
                    except Exception as exc:
                        st.error(tr(f"Gagal eksekusi: {exc}", f"Execution failed: {exc}"), title=tr("Eksekusi kanal gagal", "Channel execution failed"))

            dl1, dl2, dl3 = st.columns(3)
            rendered_dl = render_draft_email(
                pkt,
                recipient=draft["recipient"],
                sender=draft.get("sender", "palang-in-abuse@localhost"),
                approved_by=draft.get("approved_by"),
                approved_at=draft.get("approved_at"),
            )
            dl1.download_button(
                tr("Unduh Final .eml", "Download Final .eml"),
                data=rendered_dl["eml_bytes"],
                file_name=f"{draft['draft_id']}.eml",
                mime="message/rfc822",
                width="stretch",
            )
            dl2.download_button(
                tr("Unduh Laporan .md", "Download Report .md"),
                data=draft["body_markdown"],
                file_name=f"{draft['draft_id']}.md",
                mime="text/markdown",
                width="stretch",
            )
            dl3.download_button(
                tr("Unduh Paket .json", "Download Packet .json"),
                data=json.dumps(draft, indent=2),
                file_name=f"{draft['draft_id']}.json",
                mime="application/json",
                width="stretch",
            )

    # COLLAPSIBLE DEFANGED EVIDENCE PANEL (below primary decision card)
    td_ev_exp = st.expander(
        tr(
            "Rincian Bukti Ter-defang (Aman Diklik - Tautan Dinonaktifkan)",
            "Defanged Evidence Details (Safe to Click - Links Disabled)",
        ),
        expanded=False,
        on_change="rerun",
    )
    if td_ev_exp.open:
        with td_ev_exp:
            st.caption(
                tr(
                    f"SHA-256 Paket: `{pkt['evidence_bundle_sha256']}` | Seluruh URL eksternal di-defang menjadi `hxxps://`.",
                    f"Packet SHA-256: `{pkt['evidence_bundle_sha256']}` | All external URLs are defanged to `hxxps://`.",
                )
            )
            _ev_mode_labels = {
                "Ringkasan Laporan (Ter-defang)": tr("Ringkasan Laporan (Ter-defang)", "Report Summary (Defanged)"),
                "Tabel Bukti Domain": tr("Tabel Bukti Domain", "Domain Evidence Table"),
                "Raw RFC 5322 (.eml)": "Raw RFC 5322 (.eml)",
                "JSON Paket": tr("JSON Paket", "Packet JSON"),
            }
            ev_mode = (
                st.segmented_control(
                    tr("Format Rincian Bukti", "Evidence View Format"),
                    [
                        "Ringkasan Laporan (Ter-defang)",
                        "Tabel Bukti Domain",
                        "Raw RFC 5322 (.eml)",
                        "JSON Paket",
                    ],
                    default="Ringkasan Laporan (Ter-defang)",
                    selection_mode="single",
                    required=True,
                    key="td_ev_view",
                    format_func=lambda m, _m=_ev_mode_labels: _m.get(m, m),
                )
                or "Ringkasan Laporan (Ter-defang)"
            )
            if ev_mode == "Ringkasan Laporan (Ter-defang)":
                defanged_md = defang_evidence_markdown(draft["body_markdown"])
                with st.container(height=360):
                    st.markdown(defanged_md)
            elif ev_mode == "Tabel Bukti Domain":
                ev_items = pkt.get("evidence_items", [])
                if ev_items:
                    ev_df = pd.DataFrame(ev_items).copy()
                    if "screenshot_url" in ev_df.columns:
                        ev_df["screenshot_url"] = ev_df["screenshot_url"].map(_defang_url)
                    st.dataframe(
                        ev_df,
                        width="stretch",
                        hide_index=True,
                        alt=f"Defanged evidence table with {len(ev_df)} domains in packet {draft['draft_id']}",
                    )
            elif ev_mode == "Raw RFC 5322 (.eml)":
                rendered = render_draft_email(
                    pkt,
                    recipient=draft["recipient"],
                    sender=draft.get("sender", "palang-in-abuse@localhost"),
                    approved_by=draft.get("approved_by"),
                    approved_at=draft.get("approved_at"),
                )
                st.code(_defang_url(rendered["eml_bytes"].decode("utf-8", errors="replace")), language="text")
            else:
                st.json(pkt)

    td_audit_exp = st.expander(
        tr("Audit Log Takedown Agent (Human-in-the-Loop)", "Takedown Agent Audit Log (Human-in-the-Loop)"),
        expanded=False,
        on_change="rerun",
    )
    if td_audit_exp.open:
        with td_audit_exp:
            audit = agent.get_audit_log(limit=50)
            if audit:
                st.dataframe(
                    pd.DataFrame(audit),
                    width="stretch",
                    hide_index=True,
                    alt="Jejak audit aksi persetujuan, penolakan, dan pengiriman draf takedown",
                )
