"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _render_benchmark_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
    stats: dict,
) -> None:
    _render_section_heading("Benchmark Intel OpenVINO IR vs PyTorch CPU (Fase 1)", "gauge")
    paths = cfg.get("paths", {})
    bm_json_path = PROJECT_ROOT / paths.get("benchmark_json", "data/processed/benchmark_results.json")
    bm_csv_path = PROJECT_ROOT / paths.get("benchmark_csv", "data/processed/benchmark_results.csv")

    bm_json, bm_csv = load_benchmark_bundle(bm_json_path, bm_csv_path)
    if bm_json is not None:
        hl = compute_int8_highlights(bm_json)

        k1, k2, k3, k4 = st.columns(4)
        k1.metric(
            tr("Latensi CPU INT8", "INT8 CPU Latency"),
            f"{hl['latency_mean_ms']:.4f} ms",
            delta=f"{hl['latency_speedup']:.2f}x vs PyTorch",
            border=True,
            height="stretch",
            help=tr(
                "Rata-rata waktu CPU untuk menilai 1 domain menggunakan model OpenVINO INT8 yang sudah dikuantisasi.",
                "Average CPU time to score 1 domain using the quantized OpenVINO INT8 model.",
            ),
        )
        k2.metric(
            "Sync Throughput",
            f"{hl['sync_throughput_dom_s']:,.0f} dom/s",
            delta=f"{hl['sync_throughput_speedup']:.2f}x | Async {hl['async_throughput_dom_s']:,.0f}",
            border=True,
            height="stretch",
            help=tr(
                "Kapasitas domain yang dapat diproses per detik pada CPU (mode berurutan/sync dan paralel/async).",
                "Domain processing capacity per second on CPU (sequential sync and parallel async modes).",
            ),
        )
        k3.metric(
            tr("Ukuran Model (INT8)", "Model Size (INT8)"),
            f"{hl['int8_disk_kb']:.1f} KB",
            delta=f"-{hl['disk_savings_pct']:.1f}% vs PyTorch",
            delta_color="inverse",
            border=True,
            height="stretch",
            help=tr(
                "Ukuran file model di disk setelah kompresi INT8; jauh lebih kecil dari model PyTorch awal.",
                "Model footprint on disk after INT8 quantization; significantly smaller than PyTorch FP32.",
            ),
        )
        k4.metric(
            f"F1 pages.dev (@ {hl['calibrated_threshold']:.2f})",
            f"{hl['pages_dev_f1']:.4f}",
            delta=f"FPR {hl['pages_dev_fpr'] * 100:.2f}% | Tranco {hl['tranco_fpr'] * 100:.2f}%",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Skor keseimbangan ketepatan deteksi (F1) pada subdomain pages.dev serta tingkat salah blokir (FPR) pada situs aman.",
                "Detection balance (F1) on pages.dev subdomains alongside false positive rate (FPR) on benign sites.",
            ),
        )

        backends = bm_json.get("backends", {})
        perf_rows = []
        for b_name, b_data in backends.items():
            lat = b_data.get("latency_batch1", {})
            tp = b_data.get("throughput", {})
            ov_cal = b_data.get("metrics_at_calibrated", {}).get("overall", {})
            pd_cal = b_data.get("metrics_at_calibrated", {}).get("pages_dev", {})
            perf_rows.append(
                {
                    "Backend": b_name,
                    "Mean Latency (ms)": float(lat.get("mean_ms", 0.0)),
                    "P95 Latency (ms)": float(lat.get("p95_ms", 0.0)),
                    "QPS (b=1)": float(lat.get("qps", 0.0)),
                    "Sync Throughput (dom/s)": float(tp.get("domains_per_sec", 0.0)),
                    "Async Throughput (dom/s)": float(tp.get("async_domains_per_sec") or 0.0),
                    "Disk Size (KB)": float(b_data.get("disk_size_kb", 0.0)),
                    "Overall F1": float(ov_cal.get("f1", 0.0)),
                    "pages.dev F1": float(pd_cal.get("f1", 0.0)),
                    "pages.dev FPR": float(pd_cal.get("fpr", 0.0)),
                }
            )
        perf_df = pd.DataFrame(perf_rows)

        g1, g2 = st.columns(2)
        with g1:
            fig_lat = go.Figure()
            fig_lat.add_bar(
                name="Mean Latency (ms)",
                x=perf_df["Backend"],
                y=perf_df["Mean Latency (ms)"],
                marker_color="#0E6B8A",
            )
            fig_lat.add_bar(
                name="P95 Latency (ms)",
                x=perf_df["Backend"],
                y=perf_df["P95 Latency (ms)"],
                marker_color="#D97706",
            )
            _style_plotly_fig(fig_lat, title="Latensi Single-Query CPU (b=1, ms)", height=290, showlegend=True, yaxis_title="ms")
            fig_lat.update_layout(barmode="group")
            st.plotly_chart(
                fig_lat,
                width="stretch",
                key="bm_latency_chart",
                alt="Perbandingan latensi rata-rata dan P95 CPU antar backend PyTorch dan OpenVINO",
            )

        with g2:
            fig_tp = go.Figure()
            fig_tp.add_bar(
                name="Sync Throughput (dom/s)",
                x=perf_df["Backend"],
                y=perf_df["Sync Throughput (dom/s)"],
                marker_color="#0F766E",
            )
            fig_tp.add_bar(
                name="Async Throughput (dom/s)",
                x=perf_df["Backend"],
                y=perf_df["Async Throughput (dom/s)"],
                marker_color="#0E4D64",
            )
            _style_plotly_fig(fig_tp, title="Throughput Batch CPU (b=256, dom/s)", height=290, showlegend=True, yaxis_title="dom/s")
            fig_tp.update_layout(barmode="group")
            st.plotly_chart(
                fig_tp,
                width="stretch",
                key="bm_throughput_chart",
                alt="Perbandingan throughput sync dan async batch CPU antara PyTorch dan OpenVINO INT8",
            )

        bm_tbl_exp = st.expander(
            tr(
                "Ukuran Model & Tabel Evaluasi Lengkap (`benchmark_results.csv`)",
                "Model Size & Full Evaluation Table (`benchmark_results.csv`)",
            ),
            expanded=False,
            on_change="rerun",
        )
        if bm_tbl_exp.open:
            with bm_tbl_exp:
                fig_disk = px.bar(
                    perf_df,
                    x="Backend",
                    y="Disk Size (KB)",
                    color="Backend",
                    text="Disk Size (KB)",
                    color_discrete_sequence=["#64748B", "#0E6B8A", "#D97706", "#0F766E"],
                )
                _style_plotly_fig(fig_disk, title="Ukuran Artefak Model pada Disk (KB)", height=250, yaxis_title="KB")
                st.plotly_chart(
                    fig_disk,
                    width="stretch",
                    key="bm_disk_size_chart",
                    alt="Model artifact disk size comparison in KB across backends",
                )

                if bm_csv is not None and not bm_csv.empty:
                    f1_col, f2_col = st.columns(2)
                    thr_modes = sorted(bm_csv["threshold_mode"].unique().tolist())
                    sel_thr = f1_col.selectbox(tr("Mode Threshold", "Threshold Mode"), thr_modes, index=0)
                    subsets = ["ALL"] + sorted(bm_csv["subset"].unique().tolist())
                    sel_sub = f2_col.selectbox(tr("Subset Evaluasi", "Evaluation Subset"), subsets, index=0)

                    filtered = bm_csv[bm_csv["threshold_mode"] == sel_thr]
                    if sel_sub != "ALL":
                        filtered = filtered[filtered["subset"] == sel_sub]
                    st.dataframe(
                        filtered,
                        width="stretch",
                        hide_index=True,
                        alt=f"Phase 1 benchmark evaluation table for threshold mode {sel_thr}",
                    )

        bm_err_exp = st.expander(
            tr(
                "Held-Out Sanity Probe & Error Analysis pages.dev / Tranco",
                "Held-Out Sanity Probe & pages.dev / Tranco Error Analysis",
            ),
            expanded=False,
            on_change="rerun",
        )
        if bm_err_exp.open:
            with bm_err_exp:
                probe_items = bm_json.get("sanity_probe", {}).get("items", [])
                if probe_items:
                    st.markdown("**Held-Out Test Split Sanity Probe (`openvino_int8`)**")
                    st.dataframe(
                        pd.DataFrame(probe_items),
                        width="stretch",
                        hide_index=True,
                        alt="openvino_int8 sanity probe results on held-out test samples",
                    )
                pd_err = bm_json.get("pages_dev_error_analysis", {})
                if pd_err:
                    st.markdown(
                        f"**Error Analysis `pages.dev`** - FP: `{pd_err.get('fp_count')}/{pd_err.get('total_neg')}`, "
                        f"FN: `{pd_err.get('fn_count')}/{pd_err.get('total_pos')}`"
                    )
                    if pd_err.get("false_positives"):
                        st.dataframe(
                            pd.DataFrame(pd_err["false_positives"]),
                            width="stretch",
                            hide_index=True,
                            alt="False positives on pages.dev subset",
                        )
                tr_err = bm_json.get("tranco_error_summary", {})
                if tr_err:
                    st.markdown(
                        f"**Error Analysis Tranco** - Total FP: `{tr_err.get('fp_count')}/{tr_err.get('total_tranco_test')}`, "
                        f"Top 10k FP: `{tr_err.get('top_10k_fp_count')}` "
                        + tr(
                            "(catatan: `jimdofree.com` & `winamp.com` sudah masuk seed whitelist exact-only)",
                            "(note: `jimdofree.com` & `winamp.com` are already included in the exact-only seed whitelist)",
                        )
                    )
                    if tr_err.get("top_10k_fps"):
                        st.markdown("*Top 10k False Positives*")
                        st.dataframe(
                            pd.DataFrame(tr_err["top_10k_fps"]),
                            width="stretch",
                            hide_index=True,
                            alt="False positives from Tranco Top 10k",
                        )
                    if tr_err.get("lowest_rank_fps"):
                        st.markdown(tr("*Sampel FP Rank Terendah di Tranco*", "*Lowest-Rank Tranco FP Samples*"))
                        st.dataframe(
                            pd.DataFrame(tr_err["lowest_rank_fps"]),
                            width="stretch",
                            hide_index=True,
                            alt="Popular-rank Tranco domains that triggered false positives",
                        )
    else:
        st.warning(
            tr(
                f"File benchmark belum ditemukan di `{bm_json_path}`.",
                f"Benchmark file not found at `{bm_json_path}`.",
            )
        )

    # Section 2: Weakness & Drift Audit
    audit_path = _resolve_project_file(
        paths.get("weakness_audit_json", "data/processed/weakness_audit.json")
    )
    audit_data = load_weakness_audit(audit_path)
    with st.expander(translate_ui("Audit Kelemahan & Data Drift Eksternal (weakness_audit.json)"), expanded=False):
        if audit_data and audit_data.get("status") in ("ok", "partial"):
            ext_a = audit_data.get("external_dorkly_audit") or {}
            loc_a = audit_data.get("local_heldout_audit") or {}
            st.caption(
                tr(
                    "Konteks Lapisan Pertahanan: Recall model leksikal Dorkly (`35.33%`) mencerminkan dominasi domain "
                    "stealth tanpa kata kunci judi (`77.67%` dari FN) - segmen ini ditangani oleh Radar "
                    "Sandbox, Visual Embedding, dan Graph Chokepoint Takedown, bukan menaikkan blokir agresif di DNS.",
                    "Defense-in-Depth Context: Dorkly lexical recall (`35.33%`) reflects clean-brand stealth domains "
                    "without gambling keywords (`77.67%` of FNs) - handled by Radar Sandbox, Visual Embedding, "
                    "and Graph Chokepoint Takedown rather than overly aggressive DNS blocking.",
                )
            )
            a1, a2, a3, a4 = st.columns(4)
            if ext_a:
                near_b = ext_a.get("near_threshold_band_0_70_to_0_89", {})
                inst_b = ext_a.get("institutional_guardrail_separation", {})
                a1.metric(
                    "External recall (Dorkly)",
                    f"{ext_a.get('overall_recall_pct', 0):.2f}%",
                    delta=tr("Tanpa latih ulang", "Zero retraining"),
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                    help=tr(
                        "Persentase domain judol dari dataset eksternal Dorkly yang langsung terdeteksi oleh model tanpa pelatihan ulang.",
                        "Share of external Dorkly gambling domains detected directly without retraining.",
                    ),
                )
                a2.metric(
                    "Strict unseen recall",
                    f"{ext_a.get('strict_unseen_recall_pct', 0):.2f}%",
                    delta=tr("Domain baru", "New domains"),
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                    help=tr(
                        "Persentase deteksi khusus pada domain yang 100% baru dan belum pernah muncul di data latih.",
                        "Detection rate strictly on 100% unseen domains never present in training data.",
                    ),
                )
                a3.metric(
                    "Near-threshold [0.70, 0.89)",
                    f"{near_b.get('overall_count', 0):,}",
                    delta=tr(
                        f"Plafon Eskalasi {near_b.get('potential_escalated_recall_ceiling_pct', 0):.2f}%",
                        f"Escalation Ceiling {near_b.get('potential_escalated_recall_ceiling_pct', 0):.2f}%",
                    ),
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                    help=tr(
                        "Jumlah domain dengan skor meragukan (0.70 sampai di bawah 0.89) yang diteruskan ke Sandbox untuk pemeriksaan lanjutan.",
                        "Borderline domains scoring [0.70, 0.89) escalated to Sandbox for deeper inspection.",
                    ),
                )
                a4.metric(
                    tr(
                        f"Guardrail institusi ({inst_b.get('threshold', 0.97):.2f})",
                        f"Institutional guardrail ({inst_b.get('threshold', 0.97):.2f})",
                    ),
                    f"{inst_b.get('total_domains', 0)} {tr('domain', 'domains')}",
                    delta=f"DNS blocked: {inst_b.get('dns_blocked_count', 0)}",
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                    help=tr(
                        "Domain pemerintah/pendidikan (.go.id, .ac.id, .sch.id, .mil.id) yang dijaga ambang ketat 0.97 agar tidak terblokir massal.",
                        "Government/academic domains (.go.id, .ac.id, .sch.id, .mil.id) shielded by the strict 0.97 threshold.",
                    ),
                )
                st.markdown(
                    render_threshold_ruler_html(
                        0.78,
                        mode="dns",
                        domain=tr(
                            "ilustrasi pita near-threshold [0.70, 0.89)",
                            "near-threshold band illustration [0.70, 0.89)",
                        ),
                        active_threshold=0.89,
                    ),
                    unsafe_allow_html=True,
                )
            elif loc_a:
                a1.metric(
                    "Local pages.dev F1",
                    f"{loc_a.get('pages_dev', {}).get('f1', 0):.4f}",
                    delta=tr("Ambang 0.89", "Threshold 0.89"),
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )
                a2.metric(
                    "Local pages.dev near [0.70,0.89)",
                    f"{loc_a.get('pages_dev_near_threshold_count') or 0}",
                    delta=tr("Pita eskalasi", "Escalation band"),
                    delta_color="off",
                    delta_arrow="off",
                    border=True,
                    height="stretch",
                )

            mat = audit_data.get("recommended_mitigation_matrix") or []
            if mat:
                st.markdown(
                    tr(
                        "**Matriks Mitigasi Lapisan Lanjutan & Responsible AI**",
                        "**Defense-in-Depth & Responsible AI Mitigation Matrix**",
                    )
                )
                st.dataframe(
                    pd.DataFrame(mat),
                    width="stretch",
                    hide_index=True,
                    alt="Defense-in-depth mitigation matrix per risk category",
                )
        else:
            st.caption(
                tr(
                    "Jalankan `python scripts/audit_weaknesses.py` untuk membuat ringkasan audit.",
                    "Run `python scripts/audit_weaknesses.py` to generate the audit summary.",
                )
            )
        if st.button(tr("Jalankan Ulang Audit Kelemahan", "Re-run Weakness Audit"), key="bm_audit_rerun_btn"):
            from scripts.audit_weaknesses import run_weakness_audit

            with st.spinner(tr("Menjalankan audit kelemahan & drift...", "Running weakness & drift audit...")):
                run_weakness_audit(project_root=PROJECT_ROOT, classifier=classifier, scan_local_pages_dev=False)
            _read_json_cached.clear()
            _push_flash("success", tr("Audit kelemahan diperbarui.", "Weakness audit updated."))
            st.rerun()

    # Section 3: Offline Curated Feedback HITL (moved cleanly into Intelligence & Investigation mode)
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"])
    prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))
    expand_curate = bool(st.session_state.pop("palang_curate_prefill", False))

    with st.expander(translate_ui("Kurasi Feedback Offline (Human-in-the-Loop)"), expanded=expand_curate):
        cur_cfg = cfg.get("curated_feedback", {})
        export_rel = cfg.get("paths", {}).get(
            "curated_feedback_export_csv",
            cur_cfg.get("export_csv", "data/processed/curated_feedback_export.csv"),
        )
        export_path = _resolve_project_file(export_rel)
        st.caption(
            tr(
                f"Mode luring terkendali (`auto_retrain={bool(cur_cfg.get('auto_retrain', False))}`) | "
                f"Zero PII (tanpa client_ip) | Domain institusi (`*.go.id`/`*.ac.id` @ `>= {prot_thr:.2f}`) "
                "dijaga agar tidak dilabeli judol penuh.",
                f"Controlled offline mode (`auto_retrain={bool(cur_cfg.get('auto_retrain', False))}`) | "
                f"Zero PII (no client_ip) | Institutional domains (`*.go.id`/`*.ac.id` @ `>= {prot_thr:.2f}`) "
                "are protected from global gambling labels.",
            )
        )
        with st.form("curated_feedback_stage_form", clear_on_submit=False):
            cf1, cf2, cf3 = st.columns([2.3, 1.8, 2.1], vertical_alignment="bottom")
            cf_dom = cf1.text_input(
                tr("Domain Kandidat Kurasi", "Candidate Domain for Curation"),
                placeholder=tr(
                    "contoh: https://contoh-situs.com/promo atau domain-fn.com",
                    "e.g. https://example-site.com/promo or missed-domain.com",
                ),
                key="cf_dom_in",
                help=tr(
                    "Menerima domain maupun URL penuh; otomatis terisi bila memakai jembatan aksi dari log/Radar/Sandbox.",
                    "Accepts domains or full URLs; auto-filled when bridged from logs/Radar/Sandbox.",
                ),
            )
            _cf_lbl_map = {k: _curation_label(k) for k in CURATION_LABEL_NAMES}
            cf_lbl = cf2.selectbox(
                tr("Kategori Feedback", "Feedback Category"),
                list(CURATION_LABEL_NAMES.keys()),
                format_func=lambda k, _m=_cf_lbl_map: _m.get(k, k),
                key="cf_lbl_in",
                help=tr(
                    "Domain .go.id/.ac.id/.sch.id/.mil.id otomatis terkunci ke subpath institusi.",
                    "Institutional .go.id/.ac.id/.sch.id/.mil.id domains are automatically locked to institutional subpath.",
                ),
            )
            cf_note = cf3.text_input(
                tr("Catatan Analis", "Analyst Note"),
                placeholder=tr("Bukti ringkas / konteks", "Brief evidence / context"),
                key="cf_note_in",
            )
            cf_submit = st.form_submit_button(
                tr("Catat ke Antrean Review", "Add to Review Queue"),
                type="primary",
            )

        if cf_submit:
            if not cf_dom.strip():
                st.warning(tr("Isi domain kandidat kurasi terlebih dahulu.", "Please enter a candidate domain first."))
            else:
                try:
                    staged = db.add_curated_feedback(
                        domain=cf_dom.strip(),
                        feedback_label=cf_lbl,
                        source="dashboard_manual_curation",
                        note=cf_note.strip(),
                        protected_suffixes=prot_sufs,
                    )
                    _push_flash(
                        "success",
                        tr(
                            f"`{staged['domain']}` dicatat dengan status `{staged['review_status']}` "
                            f"(label: `{CURATION_LABEL_NAMES.get(staged['feedback_label'], staged['feedback_label'])}`).",
                            f"`{staged['domain']}` recorded as `{staged['review_status']}` "
                            f"(label: `{staged['feedback_label']}`).",
                        ),
                    )
                    st.session_state["palang_clear_keys"] = ["cf_dom_in", "cf_note_in"]
                    st.rerun()
                except ValueError as exc:
                    st.error(tr(f"Gagal mencatat kurasi: {exc}", f"Failed to record curation entry: {exc}"))

        fb_rows = db.get_curated_feedback()
        if fb_rows:
            fb_df = pd.DataFrame(fb_rows)
            if "feedback_label" in fb_df.columns:
                fb_df["feedback_label_display"] = fb_df["feedback_label"].map(lambda v: _curation_label(str(v)))
            if "created_at" in fb_df.columns:
                fb_df["created_at"] = fb_df["created_at"].map(_format_wib_ts)
            show_fb_cols = [
                c
                for c in (
                    "id",
                    "domain",
                    "feedback_label_display",
                    "review_status",
                    "guardrail_flag",
                    "reviewer",
                    "source",
                    "note",
                    "created_at",
                )
                if c in fb_df.columns
            ]
            st.dataframe(
                fb_df[show_fb_cols],
                width="stretch",
                hide_index=True,
                alt=f"{len(fb_df)} offline HITL curated feedback entries",
                column_config={
                    "id": st.column_config.NumberColumn("ID", width="small"),
                    "domain": st.column_config.TextColumn("Domain", width="medium"),
                    "feedback_label_display": st.column_config.TextColumn(tr("Kategori", "Category"), width="medium"),
                    "review_status": st.column_config.TextColumn(tr("Status Review", "Review Status"), width="small"),
                    "guardrail_flag": st.column_config.TextColumn("Guardrail", width="small"),
                    "reviewer": st.column_config.TextColumn("Reviewer", width="small"),
                    "source": st.column_config.TextColumn(tr("Sumber", "Source"), width="small"),
                    "note": st.column_config.TextColumn(tr("Catatan", "Note"), width="medium"),
                    "created_at": st.column_config.TextColumn(tr("Waktu (WIB)", "Time (WIB)"), width="medium"),
                },
            )

            pick_ids = [int(r["id"]) for r in fb_rows]
            pick_labels = {
                int(r["id"]): f"#{r['id']} | {r['domain']} | {_curation_label(r['feedback_label'])} ({r['review_status']})"
                for r in fb_rows
            }
            if st.session_state.get("cf_pick_select") not in pick_ids:
                st.session_state["cf_pick_select"] = pick_ids[0]
            rv1, rv2, rv3, rv4 = st.columns([2.5, 1.6, 0.95, 0.95], vertical_alignment="bottom")
            sel_fb_id = rv1.selectbox(
                tr("Pilih Entri Kurasi", "Select Curation Entry"),
                pick_ids,
                format_func=lambda fid: pick_labels.get(fid, str(fid)),
                key="cf_pick_select",
            )
            cf_rev = rv2.text_input(
                tr("Nama Reviewer", "Reviewer Name"),
                placeholder=tr("contoh: Tim Analis", "e.g. Analyst Team"),
                key="cf_reviewer_in",
            )
            if rv3.button(tr("Setujui", "Approve"), type="primary", width="stretch", key="cf_app_btn"):
                if not cf_rev.strip():
                    st.warning(tr("Isi Nama Reviewer sebelum menyetujui entri kurasi.", "Enter Reviewer Name before approving."))
                else:
                    try:
                        reviewed = db.review_curated_feedback(sel_fb_id, approve=True, reviewer=cf_rev)
                        if reviewed.get("feedback_label") == "judol_fn":
                            db.add_blocklist(
                                reviewed["domain"],
                                source="curated_feedback",
                                note=f"Approved by {cf_rev.strip()}",
                            )
                            classifier.invalidate_cache(reviewed["domain"])
                            classifier.refresh_blocklist()
                            _push_flash(
                                "success",
                                tr(
                                    f"Entri kurasi disetujui (APPROVED_FOR_CURATION) dan `{reviewed['domain']}` "
                                    "langsung diblokir di DNS.",
                                    f"Entry approved (APPROVED_FOR_CURATION) and `{reviewed['domain']}` "
                                    "is now blocked at DNS.",
                                ),
                            )
                        else:
                            _push_flash(
                                "success",
                                tr(
                                    "Entri kurasi disetujui (APPROVED_FOR_CURATION).",
                                    "Curation entry approved (APPROVED_FOR_CURATION).",
                                ),
                            )
                        st.rerun()
                    except ValueError as exc:
                        st.error(tr(f"Gagal menyetujui kurasi: {exc}", f"Approval failed: {exc}"))
            if rv4.button(tr("Tolak", "Reject"), width="stretch", key="cf_rej_btn"):
                if not cf_rev.strip():
                    st.warning(tr("Isi Nama Reviewer sebelum menolak entri kurasi.", "Enter Reviewer Name before rejecting."))
                else:
                    try:
                        db.review_curated_feedback(sel_fb_id, approve=False, reviewer=cf_rev)
                        _push_flash("warning", tr("Entri kurasi ditolak (REJECTED).", "Curation entry rejected (REJECTED)."))
                        st.rerun()
                    except ValueError as exc:
                        st.error(tr(f"Gagal menolak kurasi: {exc}", f"Rejection failed: {exc}"))

            cf_act1, cf_act2 = st.columns(2)
            if cf_act1.button(
                tr("Ekspor CSV Kurasi Terverifikasi (Offline)", "Export Verified Curation CSV (Offline)"),
                key="cf_export_btn",
                width="stretch",
            ):
                exp_res = db.export_curated_feedback_csv(export_path)
                st.info(
                    tr(
                        f"Ekspor selesai ke `{export_rel}`: {exp_res['exported_count']} disetujui "
                        f"(judol_fn={exp_res['judol_fn_count']}, benign_fp={exp_res['benign_fp_count']}, "
                        f"institusi dilewati={exp_res['skipped_institutional_count']}, "
                        f"belum disetujui={exp_res['skipped_unapproved_count']}).",
                        f"Exported to `{export_rel}`: {exp_res['exported_count']} approved "
                        f"(judol_fn={exp_res['judol_fn_count']}, benign_fp={exp_res['benign_fp_count']}, "
                        f"institutional skipped={exp_res['skipped_institutional_count']}, "
                        f"unapproved skipped={exp_res['skipped_unapproved_count']}).",
                    )
                )
            if cf_act2.button(
                tr("Simulasi Retrain Terkurasi (Dry-Run)", "Simulate Curated Retrain (Dry-Run)"),
                key="cf_retrain_dry_btn",
                width="stretch",
                help=tr(
                    "Menguji kesiapan data APPROVED_FOR_CURATION sebelum pelatihan ulang offline (tidak mengubah bobot model aktif).",
                    "Checks readiness of APPROVED_FOR_CURATION rows before offline retraining (does not modify active weights).",
                ),
            ):
                from scripts.retrain_from_curated import run_retrain

                dry_res = run_retrain(
                    config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                    db_path=db.db_path,
                    dry_run=True,
                )
                st.info(
                    tr(
                        f"Status Dry-Run Retrain: `{dry_res.get('status')}` | baris terkurasi: `{dry_res.get('curated_rows', 0)}` | ditambahkan ke train: `{dry_res.get('added_to_train', 0)}`.",
                        f"Retrain Dry-Run status: `{dry_res.get('status')}` | curated rows: `{dry_res.get('curated_rows', 0)}` | added to train: `{dry_res.get('added_to_train', 0)}`.",
                    )
                )
        else:
            st.caption(tr("Belum ada kandidat kurasi feedback offline.", "No offline feedback curation candidates yet."))

    # Section 4: Demo Quick Tester & 2-Step Log Reset (isolated from daily screen)
    with st.expander(translate_ui("Demo Quick Tester & Reset Log"), expanded=False):
        st.caption(
            tr(
                "Simulasi aman 1-klik untuk demonstrasi (tanpa membuka situs asli). "
                "Tombol reset dipisahkan ke mode investigasi agar tidak tersentuh saat operasional harian.",
                "Safe 1-click simulation presets for demos (no live websites visited). "
                "Reset controls are isolated in investigation mode to prevent accidental clicks during daily operations.",
            )
        )
        qt_presets = [
            ("amazon.com", "amazon.com"),
            ("cryptaa.pages.dev", "cryptaa.pages.dev"),
            ("slotgacor88-demo.pages.dev", "slotgacor88-demo.pages.dev"),
            ("kemkes.go.id", "kemkes.go.id"),
        ]
        qt_cols = st.columns([1.0, 1.3, 1.75, 1.05])
        for q_idx, (q_dom, q_label) in enumerate(qt_presets):
            if qt_cols[q_idx].button(q_label, key=f"demo_qt_{q_idx}", width="stretch"):
                res_q = classifier.classify(q_dom)
                st.session_state["last_demo_result"] = res_q
                db.log_dns_query(
                    client_ip="demo-quick-tester",
                    query_domain=q_dom,
                    normalized_domain=res_q.normalized_domain or q_dom,
                    qtype="A",
                    action=res_q.action,
                    reason=res_q.reason,
                    risk_score=res_q.risk_score,
                    threshold=res_q.threshold,
                    is_pages_dev=res_q.is_pages_dev,
                    cache_hit=res_q.cache_hit,
                    inference_ms=res_q.inference_ms,
                    total_ms=res_q.inference_ms,
                    response_ip="0.0.0.0" if res_q.blocked else "127.0.0.1 (demo)",
                    upstream_server="demo-quick-tester",
                    backend=res_q.backend,
                )
                _push_flash(
                    "success",
                    tr(
                        f"Simulasi `{res_q.normalized_domain}` dicatat sebagai `{res_q.action}` (skor `{res_q.risk_score:.4f}`).",
                        f"Simulated `{res_q.normalized_domain}` recorded as `{res_q.action}` (score `{res_q.risk_score:.4f}`).",
                    ),
                )
                st.rerun()

        last_demo = st.session_state.get("last_demo_result")
        if last_demo is not None:
            st.markdown(
                render_threshold_ruler_html(
                    last_demo.risk_score,
                    mode="dns",
                    domain=last_demo.normalized_domain,
                    active_threshold=last_demo.threshold,
                    is_protected_suffix=_is_protected_domain(last_demo.normalized_domain, prot_sufs),
                    is_whitelisted=bool(last_demo.whitelisted),
                    blocked=bool(last_demo.blocked),
                ),
                unsafe_allow_html=True,
            )

        rst1, rst2 = st.columns([3.4, 1.4], vertical_alignment="center")
        rst1.caption(
            tr(
                f"Saat ini tersimpan **{stats['total_queries']:,}** baris pada tabel `dns_logs` "
                "(whitelist, model, dan kurasi offline tetap utuh).",
                f"Currently storing **{stats['total_queries']:,}** rows in `dns_logs` "
                "(whitelist, models, and offline curation remain intact).",
            )
        )
        with rst2:
            with st.popover(tr("Reset Log Demo", "Reset Demo Logs"), width="stretch"):
                st.warning(
                    tr(
                        f"Hapus permanen {stats['total_queries']:,} baris log DNS? "
                        "Aturan whitelist dan data kurasi tidak akan terhapus.",
                        f"Permanently delete {stats['total_queries']:,} DNS log rows? "
                        "Whitelist rules and curation entries will not be deleted.",
                    )
                )
                if st.button(tr("Konfirmasi Reset Log", "Confirm Log Reset"), key="demo_reset_confirm_btn", type="primary", width="stretch"):
                    deleted = db.clear_dns_logs()
                    st.session_state.pop("last_probe_result", None)
                    st.session_state.pop("last_demo_result", None)
                    _push_flash(
                        "warning",
                        tr(f"{deleted:,} baris log DNS dibersihkan.", f"{deleted:,} DNS log rows cleared."),
                    )
                    st.rerun()
