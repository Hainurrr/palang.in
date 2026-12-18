"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _render_probe_result_card(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    res,
    *,
    key_prefix: str = "probe",
) -> None:
    """Render block/allow card paired cleanly with calibrated Decision Threshold Ruler."""
    brand_cfg = cfg.get("brand", {})
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    is_prot = _is_protected_domain(res.normalized_domain, prot_sufs)

    if res.blocked:
        block_sub = (
            "Request to a high-risk domain was stopped at the local network edge before the page could load."
            if get_lang() == "EN"
            else brand_cfg.get(
                "block_subtitle",
                "Permintaan ke domain berisiko tinggi telah dihentikan di ujung jaringan lokal sebelum halaman dimuat.",
            )
        )
        st.markdown(
            render_block_notice_html(
                domain=res.normalized_domain,
                risk_score=res.risk_score,
                threshold=res.threshold,
                subtitle=block_sub,
            ),
            unsafe_allow_html=True,
        )
    elif is_prot and not res.whitelisted and res.risk_score >= float(dns_cfg.get("risk_threshold", 0.89)):
        st.markdown(
            '<div class="palang-guardrail-notice">'
            f'<div class="palang-guardrail-title">{render_svg_icon("lock-guard", size=16)}'
            f"<span>{tr('TERTAHAN GUARDRAIL INSTITUSI', 'HELD BY INSTITUTIONAL GUARDRAIL')}</span></div>"
            f'<span class="mono-domain">{html.escape(res.normalized_domain)}</span> '
            + tr(
                f'berada di skor <code>{res.risk_score:.4f}</code> namun dijaga di bawah ambang ketat '
                f'<code>{res.threshold:.2f}</code> agar domain resmi tidak terblokir massal.',
                f'scored <code>{res.risk_score:.4f}</code> but is held under the strict threshold '
                f'<code>{res.threshold:.2f}</code> to prevent mass-blocking official domains.',
            )
            + "</div>",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="palang-safe-notice">'
            f'<div class="palang-safe-title">{render_svg_icon("shield-check", size=16)}'
            f"<span>{html.escape(res.action)}</span></div>"
            f'<span class="mono-domain">{html.escape(res.normalized_domain)}</span> '
            f'| {tr("skor", "score")} <code>{res.risk_score:.4f}</code> / {tr("ambang", "threshold")} <code>{res.threshold:.2f}</code> '
            f'| <code>{res.inference_ms:.2f} ms</code>'
            "</div>",
            unsafe_allow_html=True,
        )

    st.markdown(
        render_threshold_ruler_html(
            res.risk_score,
            mode="dns",
            domain=res.normalized_domain,
            active_threshold=res.threshold,
            is_protected_suffix=is_prot,
            is_whitelisted=bool(res.whitelisted),
            blocked=bool(res.blocked),
        ),
        unsafe_allow_html=True,
    )

    act_c1, act_c2, _ = st.columns([1.55, 1.55, 1.9])
    if res.blocked:
        if act_c1.button(
            tr("Whitelist 1-klik Domain", "1-Click Whitelist Domain"),
            key=f"{key_prefix}_wl_btn",
            type="primary",
            width="stretch",
            help=tr(
                f"Masukkan `{res.normalized_domain}` ke whitelist aktif secara langsung.",
                f"Add `{res.normalized_domain}` directly to the active whitelist.",
            ),
        ):
            _whitelist_domain_action(
                db,
                classifier,
                res.normalized_domain,
                note="Pemulihan false positive 1-klik",
            )
            st.session_state["last_probe_result"] = classifier.classify(res.normalized_domain)
            _push_flash(
                "success",
                tr(
                    f"`{res.normalized_domain}` dimasukkan ke whitelist aktif.",
                    f"`{res.normalized_domain}` added to active whitelist.",
                ),
            )
            st.rerun()
        default_lbl = "institutional_defaced_subpath" if is_prot else "benign_fp"
        default_note = tr(
            f"Kandidat ulasan dari Uji Domain (skor {res.risk_score:.4f})",
            f"Review candidate from Domain Probe (score {res.risk_score:.4f})",
        )
    else:
        if act_c1.button(
            tr("Ajukan Judol Terverifikasi", "Submit Verified Gambling Domain"),
            key=f"{key_prefix}_quick_judol_btn",
            type="primary",
            width="stretch",
            help=tr(
                "Catat domain ini langsung ke antrean kurasi HITL (`PENDING_REVIEW`) tanpa melatih ulang model otomatis.",
                "Stage this domain into the HITL curation queue (`PENDING_REVIEW`) without automatic model retraining.",
            ),
        ):
            try:
                staged = _submit_verified_judol_action(
                    db,
                    classifier,
                    res.normalized_domain,
                    risk_score=res.risk_score,
                    source="dashboard_probe_1click",
                    note=f"Pengajuan cepat dari Uji Domain (skor {res.risk_score:.4f})",
                    protected_suffixes=prot_sufs,
                )
                lvl, msg = _format_curation_submission_flash(staged)
                _push_flash(lvl, msg)
                st.rerun()
            except ValueError as exc:
                st.error(tr(f"Gagal mengajukan domain: {exc}", f"Submission failed: {exc}"))
        default_lbl = "institutional_defaced_subpath" if is_prot else "judol_fn"
        default_note = tr(
            f"Periksa indikasi lolos dari Uji Domain (skor {res.risk_score:.4f})",
            f"Inspect missed gambling candidate from Domain Probe (score {res.risk_score:.4f})",
        )

    if act_c2.button(
        tr("Catat ke Kurasi Offline", "Send to Offline Curation"),
        key=f"{key_prefix}_curate_bridge",
        width="stretch",
        help=tr(
            "Membawa domain ini ke mode Intelijen & Investigasi -> Benchmark, Kurasi & Demo (form terisi otomatis, belum disimpan sampai Anda konfirmasi).",
            "Pre-fills this domain under Intelligence & Investigation -> Benchmark, Curation & Demo (nothing saved until confirmed).",
        ),
    ):
        _request_navigation(
            MODE_INTEL,
            curate_domain=res.normalized_domain,
            curate_label=default_lbl,
            curate_note=default_note,
            flash_msg=tr(
                f"Domain `{res.normalized_domain}` sudah diisi pada tab Benchmark, Kurasi & Demo "
                "-> panel Kurasi Feedback Offline. Buka tab tersebut untuk meninjau & menyimpan.",
                f"Domain `{res.normalized_domain}` pre-filled under Benchmark, Curation & Demo "
                "-> Offline Feedback Curation. Open that tab to review & save.",
            ),
        )


def _render_live_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    stats: dict,
) -> None:
    # 1. KPI Strip (4 symmetric cards - even 2x2 grid on mobile without orphan 5th card)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric(
        tr("Total dicek", "Total Checked"),
        f"{stats['total_queries']:,}",
        delta=tr(f"{stats['whitelist_count']:,} situs tepercaya", f"{stats['whitelist_count']:,} trusted sites"),
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Jumlah seluruh permintaan alamat situs (query DNS) yang masuk ke PALANG.IN, beserta jumlah situs tepercaya di whitelist.",
            "Total DNS domain queries processed by PALANG.IN, alongside the number of trusted whitelist entries.",
        ),
    )
    c2.metric(
        tr("Situs dipalang", "Sites Blocked"),
        f"{stats['blocked_count']:,}",
        delta=tr(f"{stats['block_rate'] * 100:.1f}% diblokir", f"{stats['block_rate'] * 100:.1f}% blocked"),
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Jumlah permintaan yang diblokir karena dinilai berisiko judi online atau masuk daftar blokir.",
            "Total queries blocked due to high gambling risk score or confirmed blocklist.",
        ),
    )
    c3.metric(
        tr("Cache hit", "Cache Hit"),
        f"{stats['cache_hit_rate'] * 100:.1f}%",
        delta=f"{stats['avg_inference_ms']:.2f} ms AI",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Persentase permintaan yang langsung dijawab dari memori cepat (cache) tanpa hitung ulang AI, serta rata-rata latensi inferensi (ms).",
            "Share of queries served directly from fast memory cache without re-running AI, plus average inference latency (ms).",
        ),
    )
    c4.metric(
        tr("Subdomain gratis", "Free Subdomains"),
        f"{stats['pages_dev_total']:,}",
        delta=tr(f"{stats['pages_dev_blocked']:,} pages.dev diblokir", f"{stats['pages_dev_blocked']:,} pages.dev blocked"),
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Jumlah permintaan ke layanan hosting gratis seperti *.pages.dev yang sering disalahgunakan untuk situs judi online sekali pakai.",
            "Queries to free cloud hosting such as *.pages.dev frequently abused for disposable gambling sites.",
        ),
    )

    # 2. Quick Domain Probe (collapsed by default for daily clarity; opens automatically when probed)
    with st.expander(
        tr("Cek & Uji Domain Manual", "Manual Domain Check"),
        expanded=(st.session_state.get("last_probe_result") is not None),
    ):
        with st.form("manual_probe_form", clear_on_submit=False):
            f1, f2, f3 = st.columns([3.6, 1.05, 0.95], vertical_alignment="bottom")
            probe_domain = f1.text_input(
                tr("Uji domain cepat", "Quick domain check"),
                key="probe_domain_input",
                placeholder=tr("contoh: slotgacor88-demo.pages.dev", "e.g. slotgacor88-demo.pages.dev"),
                help=tr(
                    "Memeriksa skor risiko domain secara lokal memakai AI OpenVINO INT8 tanpa membuka situs target.",
                    "Scores a domain locally using OpenVINO INT8 AI without visiting the target website.",
                ),
            )
            log_probe = f2.checkbox(
                tr("Simpan ke log", "Save to log"),
                value=True,
                help=tr(
                    "Catat hasil uji domain ini ke tabel log DNS lokal.",
                    "Record this domain probe into the local DNS log table.",
                ),
            )
            submitted = f3.form_submit_button(tr("Periksa", "Check"), type="primary", width="stretch")

        if submitted:
            if not probe_domain.strip():
                st.warning(
                    tr(
                        "Masukkan nama domain terlebih dahulu (mis. `amazon.com` atau `slotgacor88-demo.pages.dev`).",
                        "Please enter a domain name first (e.g. `amazon.com` or `slotgacor88-demo.pages.dev`).",
                    )
                )
            else:
                res = classifier.classify(probe_domain.strip())
                st.session_state["last_probe_result"] = res
                if log_probe:
                    resp_ip = "0.0.0.0" if res.blocked else "127.0.0.1 (probe)"
                    db.log_dns_query(
                        client_ip="dashboard-probe",
                        query_domain=probe_domain.strip(),
                        normalized_domain=res.normalized_domain or probe_domain.strip().lower(),
                        qtype="A",
                        action=res.action,
                        reason=res.reason,
                        risk_score=res.risk_score,
                        threshold=res.threshold,
                        is_pages_dev=res.is_pages_dev,
                        cache_hit=res.cache_hit,
                        inference_ms=res.inference_ms,
                        total_ms=res.inference_ms,
                        response_ip=resp_ip,
                        upstream_server="local-probe",
                        backend=res.backend,
                    )

        last_res = st.session_state.get("last_probe_result")
        if last_res is not None:
            _render_probe_result_card(cfg, db, classifier, last_res, key_prefix="probe")

    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    with st.expander(translate_ui("Catat Domain Judol Terverifikasi (Antrean Kurasi HITL)"), expanded=False):
        st.caption(
            tr(
                "Masukkan domain atau URL penuh (mis. `https://contoh-situs.com/promo`). Entri masuk berstatus "
                "`PENDING_REVIEW` (tanpa auto-retrain, tanpa menyimpan IP klien), dan domain institusi "
                "(`.go.id`/`.ac.id`/`.sch.id`/`.mil.id`) otomatis dikunci sebagai `institutional_defaced_subpath`.",
                "Enter a domain or full URL (e.g. `https://example-site.com/promo`). Entries are staged as "
                "`PENDING_REVIEW` (no auto-retrain, zero client IP stored), and institutional suffixes "
                "(`.go.id`/`.ac.id`/`.sch.id`/`.mil.id`) are locked as `institutional_defaced_subpath`.",
            )
        )
        with st.form("quick_judol_curation_form", clear_on_submit=False):
            q1, q2, q3 = st.columns([2.5, 2.0, 1.45], vertical_alignment="bottom")
            qj_in = q1.text_input(
                tr("Domain atau URL Judol Terverifikasi", "Verified Gambling Domain or URL"),
                placeholder=tr("contoh: https://contoh-situs.com/promo", "e.g. https://example-site.com/promo"),
                key="qj_input",
                help=tr(
                    "Skema http/https, port, path, dan query akan dibersihkan menjadi nama domain valid.",
                    "HTTP/HTTPS scheme, port, path, and query string are normalized into a clean hostname.",
                ),
            )
            qj_note = q2.text_input(
                tr("Catatan Bukti Ringkas (opsional)", "Brief Evidence Note (optional)"),
                placeholder=tr("Mis. tautan promosi slot terverifikasi", "e.g. verified slot promotion link"),
                key="qj_note",
            )
            qj_sub = q3.form_submit_button(
                tr("Ajukan ke Antrean Kurasi", "Submit to Curation Queue"),
                type="primary",
                key="qj_submit_btn",
                width="stretch",
            )
        if qj_sub:
            if not qj_in.strip():
                st.warning(
                    tr(
                        "Masukkan domain atau URL terlebih dahulu sebelum mengajukan ke kurasi.",
                        "Please enter a domain or URL before submitting to curation.",
                    )
                )
            else:
                try:
                    staged = _submit_verified_judol_action(
                        db,
                        classifier,
                        qj_in,
                        source="dashboard_quick_submit",
                        note=qj_note,
                        protected_suffixes=prot_sufs,
                    )
                    lvl, msg = _format_curation_submission_flash(staged)
                    _push_flash(lvl, msg)
                    st.session_state["palang_clear_keys"] = ["qj_input", "qj_note"]
                    st.rerun()
                except ValueError as exc:
                    st.error(
                        tr(
                            f"Pengajuan ditolak oleh validasi guardrail: {exc}",
                            f"Submission rejected by guardrail validation: {exc}",
                        ),
                        title=tr("Validasi guardrail kurasi", "Curation guardrail validation"),
                    )

    st.divider()

    # 3. Isolated 1-Click False-Positive Recovery + Clean Live DNS Log Table
    _render_section_heading(tr("Log DNS & Whitelist 1-Klik", "DNS Logs & 1-Click Whitelist"), "activity")
    action_filter = (
        st.segmented_control(
            tr("Filter keputusan", "Decision filter"),
            ["ALL", "BLOCKED", "ALLOWED", "WHITELISTED", "ERROR"],
            default="ALL",
            selection_mode="single",
            required=True,
            key="live_action_filter_seg",
            help=tr("Saring transaksi DNS berdasarkan keputusan firewall.", "Filter DNS transactions by firewall decision."),
        )
        or "ALL"
    )
    fc_search, fc_pages, fc_tech, fc_limit = st.columns([2.4, 1.05, 1.05, 0.85], vertical_alignment="bottom")
    search_filter = fc_search.text_input(
        tr("Cari domain", "Search domain"),
        type="search",
        placeholder="pages.dev, slot, amazon...",
        help=tr("Cari potongan nama domain di log transaksi.", "Search domain substring in transaction logs."),
    )
    pages_only = fc_pages.toggle(
        tr("Hanya *.pages.dev", "*.pages.dev only"),
        value=False,
        help=tr("Fokus hanya pada subdomain Cloudflare Pages.", "Filter to Cloudflare Pages subdomains only."),
    )
    show_tech_cols = fc_tech.toggle(
        tr("Detail teknis", "Technical details"),
        value=False,
        key="live_show_tech_cols",
        help=tr(
            "Tampilkan kolom IP klien, tipe record, sumber cek, latensi, dan balasan DNS.",
            "Show client IP, record type, check source, latency, and DNS response columns.",
        ),
    )
    row_limit = fc_limit.selectbox(tr("Baris", "Rows"), [50, 100, 200, 500], index=0)

    logs = db.get_recent_logs(
        limit=int(row_limit),
        action=action_filter,
        pages_dev_only=pages_only,
        search=search_filter,
    )

    blocked_logs = db.get_recent_logs(limit=60, action="BLOCKED", pages_dev_only=pages_only)
    unique_blocked = filter_unwhitelisted_blocked(blocked_logs, db, limit=5)

    if unique_blocked:
        # Bordered card prevents floating dataframe toolbar from overlapping row buttons.
        with st.container(border=True):
            st.markdown(
                f'<div class="palang-card-title">{render_svg_icon("shield-alert", size=17)}'
                f"<span>{tr('Pemulihan Cepat Domain Terblokir (Whitelist 1-Klik)', 'Quick Blocked Domain Recovery (1-Click Whitelist)')}</span></div>",
                unsafe_allow_html=True,
            )
            st.caption(
                tr(
                    "Klik hanya jika domain berikut terkonfirmasi aman (false\u00a0positive).",
                    "Click only if the domain below is confirmed safe (false\u00a0positive).",
                )
            )
            for idx, b_row in enumerate(unique_blocked):
                b_dom = b_row["normalized_domain"]
                col_d, col_s, col_b = st.columns([2.9, 2.0, 2.1], vertical_alignment="center")
                pd_badge = ' <span class="palang-source-badge palang-src-seed">pages.dev</span>' if b_row["is_pages_dev"] else ""
                col_d.markdown(
                    f"<span class='mono-domain'>{html.escape(b_dom)}</span>{pd_badge}",
                    unsafe_allow_html=True,
                )
                ts_wib = _format_wib_ts(b_row.get("timestamp"))
                col_s.caption(f"{tr('skor', 'score')} `{b_row['risk_score']:.4f}` | {b_row['qtype']} | {ts_wib}")
                if col_b.button(
                    f"{tr('Pulihkan', 'Allow')} {b_dom}",
                    key=f"quick_wl_{idx}_{b_dom}",
                    width="stretch",
                ):
                    _whitelist_domain_action(
                        db,
                        classifier,
                        b_dom,
                        note="Pemulihan false positive 1-klik",
                    )
                    _push_flash(
                        "success",
                        tr(f"`{b_dom}` masuk whitelist aktif.", f"`{b_dom}` added to active whitelist."),
                    )
                    st.rerun()

    if logs:
        logs_df = pd.DataFrame(logs)
        if "timestamp" in logs_df.columns:
            logs_df["timestamp"] = logs_df["timestamp"].map(_format_wib_ts)
        if "cache_hit" in logs_df.columns:
            logs_df["cache_hit"] = logs_df["cache_hit"].map(lambda v: "Cache" if int(v or 0) == 1 else "AI CPU")
        if show_tech_cols:
            display_cols = [
                "timestamp",
                "client_ip",
                "normalized_domain",
                "qtype",
                "action",
                "risk_score",
                "cache_hit",
                "inference_ms",
                "response_ip",
                "reason",
            ]
        else:
            display_cols = [
                "timestamp",
                "normalized_domain",
                "action",
                "risk_score",
            ]
        logs_df = logs_df[[c for c in display_cols if c in logs_df.columns]]
        st.dataframe(
            logs_df,
            width="stretch",
            hide_index=True,
            alt=f"Tabel log transaksi DNS terkini sebanyak {len(logs_df)} baris beserta skor risiko 0.00-1.00 dan latensi",
            column_config={
                "timestamp": st.column_config.TextColumn(tr("Waktu (WIB)", "Time (WIB)"), width="medium"),
                "client_ip": st.column_config.TextColumn(tr("IP Klien", "Client IP"), width="small"),
                "normalized_domain": st.column_config.TextColumn("Domain", width="large"),
                "qtype": st.column_config.TextColumn(tr("Tipe", "Type"), width="small"),
                "action": st.column_config.TextColumn(tr("Keputusan", "Decision"), width="small"),
                "risk_score": st.column_config.NumberColumn(tr("Skor Risiko (0-1)", "Risk Score (0-1)"), format="%.4f"),
                "cache_hit": st.column_config.TextColumn(tr("Sumber Cek", "Check Source"), width="small"),
                "inference_ms": st.column_config.NumberColumn(tr("Latensi (ms)", "Latency (ms)"), format="%.3f"),
                "response_ip": st.column_config.TextColumn(tr("Balasan DNS", "DNS Response"), width="medium"),
                "reason": st.column_config.TextColumn(tr("Alasan keputusan", "Decision Reason"), width="medium"),
            },
        )

        allowed_candidates: list[str] = []
        seen_allowed: set[str] = set()
        for row in logs:
            if row.get("action") != "ALLOWED":
                continue
            cand = normalize_domain(str(row.get("normalized_domain") or ""))
            if not cand or cand in seen_allowed or cand in SHARED_CLOUD_SUFFIXES or not is_valid_hostname(cand):
                continue
            seen_allowed.add(cand)
            allowed_candidates.append(cand)
            if len(allowed_candidates) >= 25:
                break

        if allowed_candidates:
            with st.expander(translate_ui("Laporkan Domain Lolos ke Antrean Kurasi HITL"), expanded=False):
                ac1, ac2 = st.columns([3.0, 1.8], vertical_alignment="bottom")
                pick_allowed = ac1.selectbox(
                    tr("Ajukan Domain Lolos dari Log ke Antrean Kurasi HITL", "Submit Allowed Domain from Logs to HITL Curation"),
                    allowed_candidates,
                    key="log_allowed_curate_select",
                    help=tr(
                        "Memasukkan domain berstatus ALLOWED ke antrean `PENDING_REVIEW` tanpa menyalin IP klien.",
                        "Adds an ALLOWED domain to `PENDING_REVIEW` queue without storing client IP.",
                    ),
                )
                if ac2.button(
                    tr("Ajukan ke Kurasi (Pending Review)", "Submit to Curation (Pending Review)"),
                    key="log_quick_judol_btn",
                    width="stretch",
                ):
                    try:
                        match_row = next(
                            (r for r in logs if normalize_domain(str(r.get("normalized_domain") or "")) == pick_allowed),
                            {},
                        )
                        staged = _submit_verified_judol_action(
                            db,
                            classifier,
                            pick_allowed,
                            risk_score=float(match_row.get("risk_score", 0.0)),
                            source="dashboard_log_1click",
                            note="Diajukan 1-klik dari daftar log ALLOWED (tanpa PII)",
                            protected_suffixes=prot_sufs,
                        )
                        lvl, msg = _format_curation_submission_flash(staged)
                        _push_flash(lvl, msg)
                        st.rerun()
                    except ValueError as exc:
                        st.error(tr(f"Pengajuan gagal: {exc}", f"Submission failed: {exc}"))
    else:
        st.caption(
            tr(
                "Belum ada transaksi DNS tercatat - jalankan uji domain di atas atau hubungkan klien Wi-Fi.",
                "No DNS transactions recorded yet - run a domain probe above or connect a Wi-Fi client.",
            )
        )

    # 4. Compact Daylight Telemetry
    lbl_blocked = tr("Diblokir", "Blocked")
    lbl_allowed = tr("Diizinkan", "Allowed")
    lbl_wl = "Whitelist"
    lbl_err = tr("Galat", "Error")
    lbl_safe = tr("Aman", "Safe")
    lbl_action = tr("Aksi", "Action")
    lbl_count = tr("Jumlah", "Count")
    lbl_queries = tr("Query", "Queries")

    col_left, col_right = st.columns(2)
    with col_left:
        action_df = pd.DataFrame(
            [
                {lbl_action: lbl_blocked, lbl_count: stats["blocked_count"]},
                {lbl_action: lbl_allowed, lbl_count: stats["allowed_count"]},
                {lbl_action: lbl_wl, lbl_count: stats["whitelisted_count"]},
                {lbl_action: lbl_err, lbl_count: stats["error_count"]},
            ]
        )
        fig_act = px.bar(
            action_df,
            x=lbl_action,
            y=lbl_count,
            color=lbl_action,
            color_discrete_map={
                lbl_blocked: "#B91C1C",
                lbl_allowed: "#0F766E",
                lbl_wl: "#0E6B8A",
                lbl_err: "#B45309",
            },
        )
        _style_plotly_fig(
            fig_act,
            title=tr("Distribusi Keputusan DNS", "DNS Decision Distribution"),
            height=265,
            xaxis_title="",
            yaxis_title=lbl_queries,
        )
        st.plotly_chart(
            fig_act,
            width="stretch",
            key="live_decisions_chart",
            alt=f"DNS decision distribution: {stats['blocked_count']} blocked, {stats['allowed_count']} allowed, {stats['whitelisted_count']} whitelisted",
        )

    with col_right:
        ts_rows = db.get_timeseries_stats(limit=40)
        if ts_rows:
            ts_df = pd.DataFrame(ts_rows).rename(
                columns={
                    "blocked": lbl_blocked,
                    "allowed": lbl_allowed,
                    "whitelisted": lbl_wl,
                }
            )
            fig_ts = px.bar(
                ts_df,
                x="minute_bucket",
                y=[lbl_blocked, lbl_allowed, lbl_wl],
                color_discrete_map={
                    lbl_blocked: "#B91C1C",
                    lbl_allowed: "#0F766E",
                    lbl_wl: "#0E6B8A",
                },
                labels={"value": lbl_queries, "variable": "Status", "minute_bucket": tr("Waktu", "Time")},
            )
            fig_ts.update_layout(barmode="stack", legend_title_text="Status")
            _style_plotly_fig(
                fig_ts,
                title=tr("Aktivitas per Menit", "Activity per Minute"),
                height=265,
                showlegend=True,
                xaxis_title="",
                yaxis_title=lbl_queries,
            )
            st.plotly_chart(
                fig_ts,
                width="stretch",
                key="live_timeseries_chart",
                alt=f"DNS query activity per minute across {len(ts_df)} intervals by status",
            )
        else:
            pd_df = pd.DataFrame(
                [
                    {"Status": lbl_blocked, lbl_count: stats["pages_dev_blocked"]},
                    {"Status": lbl_safe, lbl_count: stats["pages_dev_allowed"]},
                    {"Status": lbl_wl, lbl_count: stats["pages_dev_whitelisted"]},
                ]
            )
            fig_pd = px.bar(
                pd_df,
                x="Status",
                y=lbl_count,
                color="Status",
                color_discrete_sequence=["#B91C1C", "#0F766E", "#0E6B8A"],
            )
            _style_plotly_fig(
                fig_pd,
                title=tr("Lalu-Lintas *.pages.dev", "*.pages.dev Traffic"),
                height=265,
                xaxis_title="",
                yaxis_title=lbl_queries,
            )
            st.plotly_chart(
                fig_pd,
                width="stretch",
                key="live_pagesdev_chart",
                alt=f"pages.dev traffic summary: {stats['pages_dev_blocked']} blocked, {stats['pages_dev_allowed']} safe",
            )

    top_blocked = db.get_top_blocked_domains(limit=10, exclude_whitelisted=True)
    if top_blocked:
        top_exp = st.expander(translate_ui("Top 10 Domain Terblokir"), expanded=False, on_change="rerun")
        if top_exp.open:
            with top_exp:
                st.caption(
                    tr(
                        "Domain yang sudah masuk whitelist otomatis disembunyikan dari grafik ini.",
                        "Domains already on the whitelist are automatically excluded from this chart.",
                    )
                )
                top_df = pd.DataFrame(top_blocked).sort_values("hit_count", ascending=True)
                lbl_blocks = tr("Jumlah Blokir", "Block Count")
                fig_top = px.bar(
                    top_df,
                    x="hit_count",
                    y="normalized_domain",
                    orientation="h",
                    color="max_risk_score",
                    color_continuous_scale=["#D97706", "#B91C1C"],
                    labels={
                        "hit_count": lbl_blocks,
                        "normalized_domain": "Domain",
                        "max_risk_score": tr("Skor Maks", "Max Score"),
                    },
                )
                _style_plotly_fig(
                    fig_top,
                    height=max(220, 28 * len(top_df) + 50),
                    xaxis_title=lbl_blocks,
                    yaxis_title="",
                    margin=dict(l=12, r=12, t=20, b=16),
                )
                st.plotly_chart(
                    fig_top,
                    width="stretch",
                    key="live_top_blocked_chart",
                    alt=f"Top {len(top_df)} most blocked non-whitelisted domains",
                )
                tb_doms = [str(row["normalized_domain"]) for row in top_blocked if row.get("normalized_domain")]
                if tb_doms:
                    td1, td2 = st.columns([2.8, 1.3], vertical_alignment="bottom")
                    del_dom = td1.selectbox(
                        tr("Hapus domain dari riwayat blokir Top 10", "Remove domain from Top 10 blocked history"),
                        tb_doms,
                        key="top_blocked_del_select",
                    )
                    with td2:
                        with st.popover(tr("Hapus Riwayat Blokir", "Clear Block History"), width="stretch"):
                            st.warning(
                                tr(
                                    f"Hapus seluruh riwayat blokir untuk `{del_dom}`? Aturan whitelist dan log domain lain tetap utuh.",
                                    f"Delete all blocked logs for `{del_dom}`? Whitelist rules and other domain logs remain intact.",
                                ),
                                title=tr("Konfirmasi hapus riwayat blokir", "Confirm clear block history"),
                            )
                            if st.button(
                                tr("Konfirmasi Hapus Log", "Confirm Delete Logs"),
                                key="top_blocked_del_confirm_btn",
                                type="primary",
                                width="stretch",
                            ):
                                removed = db.delete_dns_logs_for_domain(del_dom, action="BLOCKED")
                                _push_flash(
                                    "success",
                                    tr(
                                        f"{removed} log blokir untuk `{del_dom}` dihapus.",
                                        f"{removed} block logs for `{del_dom}` deleted.",
                                    ),
                                )
                                st.rerun()
