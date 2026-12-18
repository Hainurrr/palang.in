"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _render_radar_sandbox_tab(cfg: dict, classifier: DomainClassifierClient) -> None:
    paths = cfg.get("paths", {})
    radar_cfg = cfg.get("radar_sandbox", {})
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = tuple(dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"]))
    bundle = load_radar_visual_bundle(cfg)
    hl = compute_radar_visual_highlights(bundle)

    _render_section_heading("Radar CertStream, Playwright Sandbox & Visual AI OpenVINO", "radar")

    if st.session_state.get("rs_sub_view") not in RADAR_SUB_VIEWS:
        st.session_state["rs_sub_view"] = RADAR_SUB_VIEWS[0]

    sub_view = st.radio(
        tr("Modul Investigasi", "Investigation Module"),
        list(RADAR_SUB_VIEWS),
        horizontal=True,
        key="rs_sub_view",
        help=tr(
            "Pilih tahapan investigasi tanpa tab bertingkat.",
            "Choose an investigation stage without nested tabs.",
        ),
    )

    if sub_view == "CertStream Radar":
        cs_data = bundle.get("certstream")
        cs_thr = float(dns_cfg.get("risk_threshold", 0.89))
        m1, m2, m3, m4 = st.columns(4)
        m1.metric(
            tr("Domain Dipindai", "Domains Scanned"),
            f"{hl['cs_scored']:,}",
            delta=tr("Sertifikat unik", "Unique certs"),
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Jumlah domain unik dari log penerbitan sertifikat SSL baru (CertStream) yang dinilai oleh AI.",
                "Unique domains from newly issued SSL certificate logs (CertStream) scored by AI.",
            ),
        )
        m2.metric(
            tr("Berisiko Diblokir", "Flagged High-Risk"),
            f"{hl['cs_blocked']:,}",
            delta=f"{tr('Ambang', 'Threshold')} {cs_thr:.2f}",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Domain baru yang skor risikonya melampaui ambang batas sehingga langsung ditandai blokir.",
                "Newly observed domains exceeding the risk threshold and flagged for blocking.",
            ),
        )
        m3.metric(
            tr("*.pages.dev Terpantau", "*.pages.dev Watched"),
            f"{hl['cs_pages_dev_total']:,}",
            delta=f"{hl['cs_pages_dev_blocked']} {tr('diblokir', 'blocked')}",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Subdomain Cloudflare Pages baru yang terpantau saat sertifikat SSL-nya terbit.",
                "New Cloudflare Pages subdomains observed upon SSL certificate issuance.",
            ),
        )
        m4.metric(
            tr("Antrean Sandbox", "Sandbox Queue"),
            f"{hl['cs_sandbox_queue']:,}",
            delta=f"{hl['cs_mean_ms']:.2f} ms/dom",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Domain mencurigakan atau mendekati ambang batas yang masuk antrean pemeriksaan browser terisolasi (Sandbox).",
                "Suspicious or near-threshold domains queued for isolated headless browser inspection.",
            ),
        )

        ctl1, ctl2, ctl3, ctl4 = st.columns([1.8, 0.9, 1.5, 1.5], vertical_alignment="bottom")
        replay_limit = ctl1.slider(
            tr("Jumlah Sampel Replay", "Replay Sample Count"),
            15,
            100,
            int(radar_cfg.get("replay_sample_count", 60)),
            5,
            key="rs_cs_limit",
            help=tr(
                "Banyaknya sertifikat SSL sintetis/terkurasi untuk simulasi pemindaian.",
                "Number of curated SSL certificates to simulate in offline replay.",
            ),
        )
        replay_seed = int(
            ctl2.number_input(
                tr("Seed Sampel", "Sample Seed"),
                min_value=1,
                max_value=9999,
                value=42,
                step=1,
                key="rs_cs_seed",
                help=tr(
                    "Seed deterministik agar sampel uji ulang konsisten saat demo.",
                    "Deterministic seed so replay samples remain reproducible.",
                ),
            )
        )
        if ctl3.button(
            tr("Jalankan Simulasi Replay CertStream", "Run CertStream Replay Simulation"),
            type="primary",
            width="stretch",
            key="rs_cs_run",
        ):
            with st.spinner(
                tr(
                    "Menjalankan simulasi replay CertStream (OpenVINO INT8)...",
                    "Running CertStream replay simulation (OpenVINO INT8)...",
                )
            ):
                run_replay(
                    config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                    limit=replay_limit,
                    seed=replay_seed,
                    output_path=_resolve_project_file(
                        paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json")
                    ),
                    classifier=classifier,
                )
            _read_json_cached.clear()
            _push_flash(
                "success",
                tr(
                    f"Simulasi CertStream replay selesai ({replay_limit} domain).",
                    f"CertStream replay simulation finished ({replay_limit} domains).",
                ),
            )
            st.rerun()

        if ctl4.button(
            tr("Jalankan CertStream Live (15s)", "Run CertStream Live (15s)"),
            width="stretch",
            key="rs_cs_live_run",
            help=tr(
                "Terhubung langsung ke WebSocket CertStream publik selama 15 detik dan menilai sertifikat SSL baru.",
                "Connects to the public CertStream WebSocket for 15 seconds and scores newly issued SSL certificates.",
            ),
        ):
            from src.radar_sandbox.certstream_listener import run_live

            cs_out_path = _resolve_project_file(
                paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json")
            )
            prev_cs_text = cs_out_path.read_text(encoding="utf-8") if cs_out_path.is_file() else None
            with st.spinner(
                tr(
                    "Menghubungkan ke CertStream WebSocket live (maks 15 detik)...",
                    "Connecting to live CertStream WebSocket (max 15s)...",
                )
            ):
                live_res = run_live(
                    config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                    duration_sec=15.0,
                    max_events=int(replay_limit),
                    output_path=cs_out_path,
                    classifier=classifier,
                )
            scored_cnt = int(
                (live_res.get("stats") or {}).get(
                    "domains_unique_scored",
                    len(live_res.get("events") or []),
                )
            )
            if scored_cnt == 0 and prev_cs_text is not None:
                cs_out_path.write_text(prev_cs_text, encoding="utf-8")
            _read_json_cached.clear()
            if live_res.get("connection_error"):
                _push_flash(
                    "warning",
                    tr(
                        f"CertStream live terkendala jaringan: {live_res['connection_error']}",
                        f"CertStream live connection warning: {live_res['connection_error']}",
                    ),
                )
            elif scored_cnt == 0:
                _push_flash(
                    "warning",
                    tr(
                        "Server publik CertStream (wss://certstream.calidog.io/) sedang tidak mengirim event (0 hasil). Data sebelumnya dipertahankan.",
                        "Public CertStream server (wss://certstream.calidog.io/) returned 0 events. Previous data was preserved.",
                    ),
                )
            else:
                _push_flash(
                    "success",
                    tr(
                        f"CertStream live selesai: {scored_cnt} domain dinilai.",
                        f"CertStream live finished: {scored_cnt} domains scored.",
                    ),
                )
            st.rerun()

        if cs_data and cs_data.get("events"):
            transports = cs_data.get("transports", {})
            st.caption(
                tr(
                    f"Transport aktif: `{transports.get('preferred_transport', 'websocket-client')}` "
                    f"(Python `{transports.get('python_version', '3.14')}`) | Mode laporan: `{cs_data.get('mode', 'replay')}` | "
                    f"Backend skor: `{cs_data.get('backend', classifier.backend)}`",
                    f"Active transport: `{transports.get('preferred_transport', 'websocket-client')}` "
                    f"(Python `{transports.get('python_version', '3.14')}`) | Report mode: `{cs_data.get('mode', 'replay')}` | "
                    f"Scoring backend: `{cs_data.get('backend', classifier.backend)}`",
                )
            )
            ev_df = pd.DataFrame(cs_data["events"]).copy()
            lbl_host_cat = tr("Kategori Host", "Host Category")
            lbl_pd_sub = tr("Subdomain pages.dev", "pages.dev Subdomain")
            lbl_gen_dom = tr("Domain Umum", "General Domain")
            if "is_pages_dev" in ev_df.columns:
                ev_df[lbl_host_cat] = ev_df["is_pages_dev"].map(
                    lambda v: lbl_pd_sub if bool(v) else lbl_gen_dom
                )
            ch_l, ch_r = st.columns(2)
            with ch_l:
                lbl_act = tr("Aksi", "Action")
                lbl_cnt = tr("Jumlah", "Count")
                action_counts = ev_df["action"].value_counts().reset_index()
                action_counts.columns = [lbl_act, lbl_cnt]
                fig_act = px.bar(
                    action_counts,
                    x=lbl_act,
                    y=lbl_cnt,
                    color=lbl_act,
                    text=lbl_cnt,
                    color_discrete_map={"BLOCKED": "#B91C1C", "ALLOWED": "#0F766E", "WHITELISTED": "#0E6B8A"},
                )
                _style_plotly_fig(fig_act, title="Keputusan Radar CertStream (OpenVINO INT8)", height=285, xaxis_title="", yaxis_title="Jumlah")
                st.plotly_chart(
                    fig_act,
                    width="stretch",
                    key="rs_cs_act_chart",
                    alt="CertStream scan decision distribution by blocked, allowed, and whitelisted status",
                )
            with ch_r:
                fig_hist = px.histogram(
                    ev_df,
                    x="risk_score",
                    nbins=20,
                    color=lbl_host_cat if lbl_host_cat in ev_df.columns else None,
                    color_discrete_map={lbl_pd_sub: "#D97706", lbl_gen_dom: "#0E6B8A"},
                )
                fig_hist.add_vline(x=float(cs_data.get("threshold", 0.89)), line_dash="dash", line_color="#B91C1C")
                fig_hist.add_vline(x=float(radar_cfg.get("sandbox_queue_near_threshold_min_score", 0.70)), line_dash="dot", line_color="#D97706")
                _style_plotly_fig(fig_hist, title="Distribusi Skor Risiko Domain CertStream", height=285, showlegend=True, xaxis_title="Skor Risiko", yaxis_title="Domain")
                st.plotly_chart(
                    fig_hist,
                    width="stretch",
                    key="rs_cs_hist_chart",
                    alt="CertStream domain risk score histogram with 0.70 and 0.89 threshold markers",
                )

            queue_rows = cs_data.get("sandbox_queue", [])
            if queue_rows:
                st.markdown(translate_ui("### Antrean Domain Prioritas ke Playwright Sandbox"))
                q_cols = [c for c in ["domain", "action", "risk_score", "is_pages_dev", "is_wildcard", "queue_reason", "issuer"] if c in queue_rows[0]]
                st.dataframe(
                    pd.DataFrame(queue_rows)[q_cols].head(20),
                    width="stretch",
                    hide_index=True,
                    alt="Priority domain queue from CertStream for Playwright Sandbox inspection",
                )

                # Cross-tab bridge bar: CertStream -> Sandbox or Curation (pre-fill only, no live exec)
                sb_data_check = bundle.get("sandbox") or {}
                sb_doms = {r.get("domain") for r in (sb_data_check.get("reports") or [])}
                queued_dom_list = [str(r.get("domain")) for r in queue_rows[:30] if r.get("domain")]
                if queued_dom_list:
                    br1, br2, br3 = st.columns([2.3, 1.35, 1.35], vertical_alignment="bottom")
                    pick_q = br1.selectbox(
                        tr("Aksi Lintas-Modul dari Antrean", "Cross-Module Action from Queue"),
                        queued_dom_list,
                        key="rs_cs_bridge_dom",
                    )
                    if br2.button(
                        tr("Inspeksi di Sandbox", "Inspect in Sandbox"),
                        key="rs_cs_to_sb_btn",
                        width="stretch",
                        help=tr(
                            "Membuka hasil mock Sandbox terisolasi untuk domain terpilih (atau sampel mock terdekat).",
                            "Opens isolated mock Sandbox output for the selected domain (or closest mock sample).",
                        ),
                    ):
                        target_sb = pick_q if pick_q in sb_doms else (next(iter(sb_doms)) if sb_doms else None)
                        _request_navigation(
                            MODE_INTEL,
                            rs_sub_view="Playwright Sandbox",
                            sandbox_domain=target_sb,
                            flash_msg=(
                                tr(
                                    f"Menampilkan inspeksi mock Sandbox untuk `{target_sb}`.",
                                    f"Showing mock Sandbox inspection for `{target_sb}`.",
                                )
                                if pick_q in sb_doms
                                else tr(
                                    f"Sampel mock untuk `{pick_q}` belum direkam; membuka `{target_sb}` tanpa eksekusi live (`ALLOW_LIVE_SANDBOX=false`).",
                                    f"No mock sample recorded for `{pick_q}`; opening `{target_sb}` without live execution (`ALLOW_LIVE_SANDBOX=false`).",
                                )
                            ),
                        )
                    if br3.button(
                        tr("Catat ke Kurasi Offline", "Send to Offline Curation"),
                        key="rs_cs_to_curate_btn",
                        width="stretch",
                    ):
                        q_match = next((r for r in queue_rows if r.get("domain") == pick_q), {})
                        _request_navigation(
                            MODE_INTEL,
                            curate_domain=pick_q,
                            curate_label="judol_fn" if q_match.get("action") == "ALLOWED" else "benign_fp",
                            curate_note=f"From CertStream queue ({q_match.get('queue_reason', '-')}, score {q_match.get('risk_score', 0):.4f})",
                            flash_msg=tr(
                                f"Domain `{pick_q}` sudah diisi di tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                                f"Domain `{pick_q}` pre-filled under Benchmark, Curation & Demo -> Offline Feedback Curation.",
                            ),
                        )

            cs_log_exp = st.expander(translate_ui("Log Lengkap Event CertStream"), expanded=False, on_change="rerun")
            if cs_log_exp.open:
                with cs_log_exp:
                    show_cols = [c for c in ["domain", "raw_domain", "action", "risk_score", "is_pages_dev", "whitelisted", "inference_ms", "issuer"] if c in ev_df.columns]
                    st.dataframe(
                        ev_df[show_cols],
                        width="stretch",
                        hide_index=True,
                        alt=f"Full log of {len(ev_df)} CertStream certificate events",
                    )
        else:
            st.warning(
                tr(
                    "Belum ada data `certstream_events.json`. Klik tombol simulasi di atas untuk membuatnya.",
                    "No `certstream_events.json` data yet. Click the simulation button above to generate it.",
                )
            )

    elif sub_view == "Playwright Sandbox":
        sb_data = bundle.get("sandbox")
        s1, s2, s3, s4 = st.columns(4)
        s1.metric(
            tr("Halaman Dianalisis", "Pages Analyzed"),
            f"{hl['sb_analyzed']}",
            border=True,
            height="stretch",
            help=tr(
                "Jumlah halaman target yang dibuka di browser terisolasi (Sandbox) untuk diekstrak bukti teknisnya.",
                "Target pages opened in the isolated headless sandbox to extract forensic indicators.",
            ),
        )
        s2.metric(
            tr("HTML SHA-256 Unik", "Unique HTML SHA-256"),
            f"{hl['sb_unique_sha']} / {hl['sb_analyzed']}",
            border=True,
            height="stretch",
            help=tr(
                "Sidik jari (hash) kode HTML. Nilai unik yang tinggi menandakan halaman dibuat polimorfik agar lolos blokir berbasis hash.",
                "HTML content hashes. High uniqueness indicates polymorphic pages designed to evade hash-based blocking.",
            ),
        )
        s3.metric(
            tr("Domain Stealth Terdeteksi", "Stealth Domains Detected"),
            f"{hl['sb_stealth']}",
            border=True,
            height="stretch",
            help=tr(
                "Domain yang namanya tampak bersih di level DNS, tetapi isi atau arahannya (redirect) terbukti mengarah ke situs judol.",
                "Domains with benign-looking hostnames whose page payload or redirects lead to gambling sites.",
            ),
        )
        s4.metric(
            tr("Batas Keamanan Sandbox", "Sandbox Safety Bounds"),
            f"{int(radar_cfg.get('playwright_timeout_ms', 15000)) // 1000}s / {radar_cfg.get('max_redirects', 10)} hop",
            border=True,
            height="stretch",
            help=tr(
                "Batas waktu muat maksimal dan batas lompatan redirect di Sandbox agar proses inspeksi tetap aman dan tidak macet.",
                "Strict page load timeout and redirect hop cap to keep sandbox inspection safe and bounded.",
            ),
        )

        live_sb_enabled = (
            os.environ.get("ALLOW_LIVE_SANDBOX", "").strip().lower() in {"1", "true", "yes"}
            or bool(radar_cfg.get("allow_live_sandbox", False))
        )
        sb_c1, sb_c2 = st.columns([3.2, 1.4], vertical_alignment="center")
        sb_c1.caption(
            tr(
                f"Mode {'Live Aktif' if live_sb_enabled else 'Mock'} | `ALLOW_LIVE_SANDBOX={'true' if live_sb_enabled else 'false'}` | Timeout `15s` | Max `10` hop.",
                f"{'Live Mode Active' if live_sb_enabled else 'Mock Mode'} | `ALLOW_LIVE_SANDBOX={'true' if live_sb_enabled else 'false'}` | Timeout `15s` | Max `10` hops.",
            )
        )
        if sb_c2.button(
            tr("Regenerasi Sampel Mock Sandbox", "Regenerate Mock Sandbox Samples"),
            width="stretch",
            key="rs_sb_regen",
        ):
            with st.spinner(
                tr(
                    "Membuat ulang sampel laporan & tangkapan layar mock Sandbox...",
                    "Regenerating mock Sandbox reports & screenshots...",
                )
            ):
                generate_mock_sandbox_reports(
                    config_path=PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                    output_dir=_resolve_project_file(paths.get("radar_output_dir", "data/processed/radar_sandbox")),
                    output_json=_resolve_project_file(paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json")),
                    classifier=classifier,
                )
            _read_json_cached.clear()
            _push_flash(
                "success",
                tr(
                    "Laporan & screenshot mock Playwright Sandbox diperbarui.",
                    "Mock Playwright Sandbox reports & screenshots updated.",
                ),
            )
            st.rerun()

        with st.expander(
            tr("Inspeksi URL Live & Antrean Enrichment HTML", "Live URL Inspection & HTML Enrichment Queue"),
            expanded=False,
        ):
            if not live_sb_enabled:
                st.info(
                    tr(
                        "Mode Live terkunci aman (`ALLOW_LIVE_SANDBOX=false`). Ubah `ALLOW_LIVE_SANDBOX=true` di `.env` lalu klik Muat Ulang Data untuk mengaktifkan browser live.",
                        "Live mode is safely locked (`ALLOW_LIVE_SANDBOX=false`). Set `ALLOW_LIVE_SANDBOX=true` in `.env` and reload to enable live browser inspection.",
                    )
                )
            with st.form("live_sandbox_url_form", clear_on_submit=False):
                lu1, lu2 = st.columns([3.2, 1.3], vertical_alignment="bottom")
                live_url_in = lu1.text_input(
                    tr("URL atau Domain Target Live", "Live Target URL or Domain"),
                    placeholder="https://example.com / example.com",
                    key="rs_live_url_in",
                    disabled=not live_sb_enabled,
                )
                live_url_go = lu2.form_submit_button(
                    tr("Inspeksi URL Live", "Inspect Live URL"),
                    type="primary",
                    width="stretch",
                    disabled=not live_sb_enabled,
                )
            if live_url_go:
                if not live_url_in.strip():
                    st.warning(tr("Masukkan URL target terlebih dahulu.", "Enter a target URL first."))
                else:
                    try:
                        from urllib.parse import urlparse
                        from src.radar_sandbox.playwright_sandbox import PlaywrightSandbox

                        raw_u = live_url_in.strip()
                        if "://" not in raw_u and not raw_u.lower().startswith(("javascript:", "data:", "file:", "ftp:")):
                            raw_u = f"https://{raw_u}"
                        parsed_u = urlparse(raw_u)
                        host_norm = normalize_domain(parsed_u.hostname or "")
                        clf_res = classifier.classify(host_norm) if host_norm else None
                        sb_runner = PlaywrightSandbox.from_config(
                            PROJECT_ROOT / DEFAULT_CONFIG_PATH,
                            output_dir=_resolve_project_file(paths.get("radar_output_dir", "data/processed/radar_sandbox")),
                            allow_live=True,
                        )
                        with st.spinner(tr("Membuka halaman di Chromium terisolasi...", "Opening page in isolated Chromium...")):
                            new_rep = sb_runner.capture_url(
                                raw_u,
                                lexical_risk_score=float(clf_res.risk_score) if clf_res else 0.0,
                                lexical_threshold=float(clf_res.threshold) if clf_res else 0.89,
                            )
                        new_rep.setdefault("lexical_risk_score", float(clf_res.risk_score) if clf_res else 0.0)
                        new_rep.setdefault("lexical_threshold", float(clf_res.threshold) if clf_res else 0.89)
                        new_rep.setdefault("template_group", "live_capture")
                        sb_json_file = _resolve_project_file(
                            paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json")
                        )
                        existing_sb = _read_json_cached(*_file_cache_key(sb_json_file)) if sb_json_file.is_file() else {}
                        reports_list = list((existing_sb or {}).get("reports") or [])
                        reports_list = [r for r in reports_list if r.get("domain") != new_rep.get("domain")]
                        reports_list.insert(0, new_rep)
                        payload_sb = dict(existing_sb or {})
                        payload_sb["reports"] = reports_list
                        payload_sb["mode"] = "live"
                        sb_json_file.parent.mkdir(parents=True, exist_ok=True)
                        sb_json_file.write_text(json.dumps(payload_sb, indent=2), encoding="utf-8")
                        _read_json_cached.clear()
                        st.session_state["rs_sb_dom_select"] = new_rep.get("domain")
                        _push_flash(
                            "success",
                            tr(
                                f"Inspeksi live selesai untuk `{new_rep.get('domain')}` (status `{new_rep.get('status')}`).",
                                f"Live inspection finished for `{new_rep.get('domain')}` (status `{new_rep.get('status')}`).",
                            ),
                        )
                        st.rerun()
                    except Exception as exc:
                        st.error(tr(f"Inspeksi live gagal: {exc}", f"Live inspection failed: {exc}"))

            from src.radar_sandbox.enrichment_queue import EnrichmentQueue

            _, db_enr, _ = _init_runtime_resources()
            eq = EnrichmentQueue(db_enr)
            pending_enr = db_enr.get_pending_enrichment(limit=20)
            eq_c1, eq_c2, eq_c3 = st.columns([2.2, 1.3, 1.3], vertical_alignment="bottom")
            enr_dom = eq_c1.text_input(
                tr("Tambah Domain ke Antrean Enrichment HTML", "Queue Domain for HTML Enrichment"),
                placeholder="contoh-stealth.com",
                key="rs_enr_dom_in",
            )
            if eq_c2.button(tr("Masukkan ke Antrean", "Enqueue Domain"), key="rs_enr_add_btn", width="stretch"):
                if not enr_dom.strip():
                    st.warning(tr("Masukkan nama domain terlebih dahulu.", "Enter a domain name first."))
                else:
                    added_eq = eq.enqueue(enr_dom.strip(), risk_score=0.55)
                    _push_flash(
                        "success" if added_eq else "info",
                        tr(
                            f"`{enr_dom.strip()}` {'masuk antrean enrichment' if added_eq else 'sudah ada di antrean'}.",
                            f"`{enr_dom.strip()}` {'queued for enrichment' if added_eq else 'already queued'}.",
                        ),
                    )
                    st.rerun()
            if eq_c3.button(
                tr(f"Proses Antrean ({len(pending_enr)})", f"Process Queue ({len(pending_enr)})"),
                key="rs_enr_proc_btn",
                width="stretch",
                disabled=not (live_sb_enabled and len(pending_enr) > 0),
                help=tr(
                    "Mengambil HTML ringan tanpa browser untuk domain pending (membutuhkan ALLOW_LIVE_SANDBOX=true).",
                    "Fetches lightweight HTML signals for pending domains (requires ALLOW_LIVE_SANDBOX=true).",
                ),
            ):
                with st.spinner(tr("Memproses antrean enrichment HTML...", "Processing HTML enrichment queue...")):
                    eq_res = eq.process_pending(limit=20)
                _push_flash(
                    "success",
                    tr(
                        f"Enrichment selesai: {eq_res['processed']} diproses, {eq_res['blocked']} masuk blocklist.",
                        f"Enrichment finished: {eq_res['processed']} processed, {eq_res['blocked']} staged to blocklist.",
                    ),
                )
                st.rerun()

        if sb_data and sb_data.get("reports"):
            reports = sb_data["reports"]
            dom_options = [r["domain"] for r in reports]
            sel_dom = st.selectbox(
                tr("Inspeksi Hasil Sandbox Domain", "Inspect Domain Sandbox Report"),
                dom_options,
                key="rs_sb_dom_select",
            )
            rep = next((r for r in reports if r["domain"] == sel_dom), reports[0])

            left_col, right_col = st.columns([1.45, 1.15])
            with left_col:
                lex_score = float(rep.get("lexical_risk_score", rep.get("lexical_score", 0)) or 0)
                lex_thr = float(rep.get("lexical_threshold", 0.89))
                if rep.get("is_stealth_domain"):
                    st.error(
                        tr(
                            f"Skor nama leksikal rendah (`{lex_score:.4f} < {lex_thr:.2f}`), "
                            f"namun muatan & redirect berisiko (`stealth_score={rep.get('stealth_score', 0):.2f}`).",
                            f"Low lexical score (`{lex_score:.4f} < {lex_thr:.2f}`), "
                            f"but page payload & redirects are risky (`stealth_score={rep.get('stealth_score', 0):.2f}`).",
                        ),
                        title=tr("Domain stealth terdeteksi", "Stealth domain detected"),
                    )
                elif rep.get("is_suspicious_content"):
                    st.warning(
                        tr(
                            f"Skor leksikal `{lex_score:.4f}`, `stealth_score={rep.get('stealth_score', 0):.2f}`.",
                            f"Lexical score `{lex_score:.4f}`, `stealth_score={rep.get('stealth_score', 0):.2f}`.",
                        ),
                        title=tr("Halaman judol terkonfirmasi", "Confirmed gambling page"),
                    )
                elif lex_score >= lex_thr:
                    st.warning(
                        tr(
                            f"Skor leksikal `{lex_score:.4f} >= {lex_thr:.2f}` sudah dipalang oleh AI DNS, "
                            f"namun konten sandbox tidak menampilkan muatan judol aktif "
                            f"(halaman mungkin sudah mati, terblokir ISP, atau tertahan Cloudflare; "
                            f"`stealth_score={rep.get('stealth_score', 0):.2f}`).",
                            f"Lexical score `{lex_score:.4f} >= {lex_thr:.2f}` is already blocked by DNS AI, "
                            f"while sandbox content showed no active gambling payload "
                            f"(page may be offline, ISP-blocked, or behind a Cloudflare challenge; "
                            f"`stealth_score={rep.get('stealth_score', 0):.2f}`).",
                        ),
                        title=tr(
                            "Dipalang AI DNS (Konten Sandbox Tidak Terkonfirmasi)",
                            "Blocked by DNS AI (Sandbox Content Unconfirmed)",
                        ),
                    )
                else:
                    st.success(
                        tr(
                            f"Skor leksikal `{lex_score:.4f}` di bawah ambang risiko (`{lex_thr:.2f}`) "
                            "dan tidak ditemukan sinyal judol pada konten sandbox.",
                            f"Lexical score `{lex_score:.4f}` is below the risk threshold (`{lex_thr:.2f}`) "
                            "and no gambling signals were found in sandbox content.",
                        ),
                        title=tr("Halaman bersih / non-judol", "Clean / benign page"),
                    )

                st.markdown(
                    render_threshold_ruler_html(
                        lex_score,
                        mode="dns",
                        domain=rep.get("domain", ""),
                        active_threshold=lex_thr,
                        is_protected_suffix=_is_protected_domain(rep.get("domain", ""), prot_sufs),
                        blocked=lex_score >= lex_thr,
                    ),
                    unsafe_allow_html=True,
                )

                kv_items = [
                    ("domain", rep.get("domain") or "-"),
                    ("final_url", _defang_url(str(rep.get("final_url") or "-"))),
                    ("html_sha256", rep.get("html_sha256") or "-"),
                    ("favicon_mmh3", str(rep.get("favicon_mmh3") or "-")),
                    ("redirect_hops", f"{rep.get('redirect_hops', 0)} ({tr('batas', 'max')} {rep.get('max_redirects', 10)})"),
                    ("tracker_ids", ", ".join(rep.get("tracker_ids") or ["-"])),
                    ("livechat_ids", ", ".join(rep.get("livechat_ids") or ["-"])),
                    ("chokepoints", ", ".join(rep.get("chokepoint_matches") or ["-"])),
                    ("cta_hosts", ", ".join(rep.get("cta_hosts") or ["-"])),
                    ("stealth_reasons", ", ".join(rep.get("stealth_reasons") or ["-"])),
                ]
                kv_rows_html = "".join(
                    f'<div class="palang-kv-row"><div class="palang-kv-key">{html.escape(k)}</div>'
                    f'<div class="palang-kv-val">{html.escape(str(v))}</div></div>'
                    for k, v in kv_items
                )
                st.markdown(f'<div class="palang-kv-card">{kv_rows_html}</div>', unsafe_allow_html=True)

                # Bridge buttons from Sandbox -> Curation or Takedown
                sb_br1, sb_br2 = st.columns([1.3, 1.8])
                if sb_br1.button(tr("Catat ke Kurasi Offline", "Send to Offline Curation"), key="rs_sb_to_curate", width="stretch"):
                    lbl = "judol_fn" if (rep.get("is_stealth_domain") or rep.get("is_suspicious_content")) else "benign_fp"
                    _request_navigation(
                        MODE_INTEL,
                        curate_domain=rep.get("domain"),
                        curate_label=lbl,
                        curate_note=f"Sandbox finding: stealth={rep.get('stealth_score', 0):.2f}, sha256={str(rep.get('html_sha256', ''))[:12]}",
                        flash_msg=tr(
                            f"Domain `{rep.get('domain')}` sudah diisi pada tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                            f"Domain `{rep.get('domain')}` pre-filled under Benchmark, Curation & Demo -> Offline Feedback Curation.",
                        ),
                    )
                if sb_br2.button(
                    tr("Siapkan Draf Takedown (Pending Review)", "Prepare Takedown Draft (Pending Review)"),
                    key="rs_sb_to_td",
                    width="stretch",
                ):
                    agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    drafts_cur = agent.list_drafts()
                    matched = next(
                        (
                            d["draft_id"]
                            for d in drafts_cur
                            if any(str(ch) in str(d.get("packet", {}).get("target_value", "")) for ch in (rep.get("chokepoint_matches") or []))
                        ),
                        drafts_cur[0]["draft_id"] if drafts_cur else None,
                    )
                    _request_navigation(
                        MODE_INTEL,
                        takedown_draft_id=matched,
                        flash_msg=(
                            tr(
                                f"Buka tab Takedown Drafts untuk meninjau paket `{matched}` (tidak otomatis disetujui/dikirim).",
                                f"Open Takedown Drafts to review packet `{matched}` (never auto-approved/dispatched).",
                            )
                            if matched
                            else tr(
                                "Buka tab Syndicate Chokepoints atau Takedown Drafts untuk membuat draf baru.",
                                "Open Syndicate Chokepoints or Takedown Drafts to create a new draft.",
                            )
                        ),
                    )

                chain = rep.get("redirect_chain") or []
                if chain:
                    st.markdown(tr("**Rantai Redirect AMP / CTA (Ter-defang):**", "**AMP / CTA Redirect Chain (Defanged):**"))
                    for idx_hop, hop in enumerate(chain, start=1):
                        st.caption(
                            f"{idx_hop}. [{hop.get('status')}] `{_defang_url(hop.get('from_url', ''))}` -> `{_defang_url(hop.get('to_url', ''))}`"
                        )
            with right_col:
                shot_rel = rep.get("screenshot_path")
                shot_abs = _resolve_project_file(shot_rel) if shot_rel else None
                if shot_abs is not None and shot_abs.exists():
                    st.image(
                        str(shot_abs),
                        caption=f"{tr('Tangkapan Layar Sandbox', 'Sandbox Screenshot')}: {rep.get('domain')} ({rep.get('template_group', '-')})",
                        width="stretch",
                        alt=f"Mock Playwright Sandbox screenshot for {rep.get('domain')} template group {rep.get('template_group', '-')}",
                    )
                else:
                    st.caption(tr("Screenshot lokal tidak ditemukan untuk domain ini.", "Local screenshot not found for this domain."))

            sb_tbl = pd.DataFrame(
                [
                    {
                        "domain": r.get("domain", "-"),
                        "lexical_score": float(r.get("lexical_risk_score", r.get("lexical_score", 0.0)) or 0.0),
                        "stealth_score": float(r.get("stealth_score", 0.0) or 0.0),
                        "is_stealth": bool(r.get("is_stealth_domain", False)),
                        "redirect_hops": int(r.get("redirect_hops", 0) or 0),
                        "favicon_mmh3": r.get("favicon_mmh3"),
                        "html_sha256_prefix": str(r.get("html_sha256") or "")[:16],
                        "chokepoints": ", ".join(r.get("chokepoint_matches") or []),
                    }
                    for r in reports
                ]
            )
            st.dataframe(
                sb_tbl,
                width="stretch",
                hide_index=True,
                alt=f"Summary of {len(sb_tbl)} Playwright Sandbox reports with stealth score and HTML hash",
            )
        else:
            st.warning(
                tr(
                    "Belum ada data `sandbox_reports.json`. Jalankan generator mock di atas.",
                    "No `sandbox_reports.json` data yet. Run the mock generator above.",
                )
            )

    else:
        vis_data = bundle.get("visual")
        vis_backend_labels = {
            "openvino_visual_fp16": "OpenVINO FP16",
            "openvino_visual_fp32": "OpenVINO FP32",
            "numpy_fallback": "Fallback NumPy",
        }
        vis_thr = float((vis_data or {}).get("threshold", 0.85))
        v1, v2, v3, v4 = st.columns(4)
        v1.metric(
            tr("Backend Visual", "Visual Backend"),
            vis_backend_labels.get(hl["vis_backend"], hl["vis_backend"]),
            delta=tr("CPU lokal", "Local CPU"),
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Mesin AI visi yang mengekstrak ciri visual tangkapan layar halaman secara lokal di CPU.",
                "Local CPU vision engine extracting visual feature embeddings from page screenshots.",
            ),
        )
        v2.metric(
            "Mean Latency CPU",
            f"{hl['vis_mean_ms']:.3f} ms",
            delta="OpenVINO IR",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Rata-rata waktu untuk mengubah 1 tangkapan layar halaman menjadi vektor fitur visual.",
                "Average time to encode 1 page screenshot into a visual feature vector.",
            ),
        )
        v3.metric(
            tr("Pasangan Polimorfik", "Polymorphic Pairs"),
            f"{hl['vis_poly_pairs']}",
            delta=tr("Hash beda, visual identik", "Diff hash, identical layout"),
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Pasangan halaman yang kode HTML-nya berbeda (hash berbeda), tetapi tampilan visualnya hampir identik karena memakai template sama.",
                "Page pairs with different HTML hashes yet near-identical visual layout from the same template.",
            ),
        )
        v4.metric(
            tr("Klaster Visual", "Visual Clusters"),
            f"{hl['vis_clusters']}",
            delta=f"{tr('Ambang', 'Threshold')} {vis_thr:.2f}",
            delta_color="off",
            delta_arrow="off",
            border=True,
            height="stretch",
            help=tr(
                "Jumlah kelompok situs yang disatukan berdasarkan kemiripan visual kosinus (>= 0.85).",
                "Number of site groups clustered by visual cosine similarity (>= 0.85).",
            ),
        )

        if hl["vis_same_min"] is not None and hl["vis_benign_max"] is not None:
            st.caption(
                tr(
                    f"Separasi Kosinus: pasangan template sama min **`{hl['vis_same_min']:.4f}`** vs "
                    f"judol-vs-sah maks **`{hl['vis_benign_max']:.4f}`** (ambang visual `{(vis_data or {}).get('threshold', 0.85):.2f}`).",
                    f"Cosine Separation: same-template pairs min **`{hl['vis_same_min']:.4f}`** vs "
                    f"gambling-vs-benign max **`{hl['vis_benign_max']:.4f}`** (visual threshold `{(vis_data or {}).get('threshold', 0.85):.2f}`).",
                )
            )

        if st.button(tr("Re-analisis Embedding Visual OpenVINO", "Re-run OpenVINO Visual Embedding Analysis"), key="rs_vis_rerun"):
            sb_file = _resolve_project_file(paths.get("sandbox_reports_json", "data/processed/radar_sandbox/sandbox_reports.json"))
            if sb_file.exists():
                with st.spinner(
                    tr(
                        "Menghitung ulang embedding visual OpenVINO FP16...",
                        "Recomputing OpenVINO FP16 visual embeddings...",
                    )
                ):
                    analyze_sandbox_reports(
                        sandbox_json=sb_file,
                        output_json=_resolve_project_file(
                            paths.get("visual_similarity_json", "data/processed/radar_sandbox/visual_similarity_summary.json")
                        ),
                        ov_dir=_resolve_project_file(paths.get("visual_embedding_dir", "models/openvino/visual")),
                        precision=str(radar_cfg.get("visual_default_precision", "fp16")),
                        threshold=float(radar_cfg.get("visual_similarity_threshold", 0.85)),
                        run_benchmark=True,
                    )
                _read_json_cached.clear()
                _push_flash(
                    "success",
                    tr(
                        "Analisis embedding visual OpenVINO diperbarui.",
                        "OpenVINO visual embedding analysis updated.",
                    ),
                )
                st.rerun()

        if vis_data and vis_data.get("domains") and vis_data.get("similarity_matrix"):
            doms = vis_data["domains"]
            sim_mat = vis_data["similarity_matrix"]
            thr_val = float(vis_data.get("threshold", 0.85))
            # Calibrate heatmap stop directly on 0.85 (`(-0.5..1.0)` span -> normalized 0.90)
            fig_hm = go.Figure(
                data=go.Heatmap(
                    z=sim_mat,
                    x=doms,
                    y=doms,
                    zmin=-0.5,
                    zmax=1.0,
                    colorscale=[
                        [0.0, "#F1F6F8"],
                        [0.45, "#D9E8EE"],
                        [0.899, "#94C3D4"],
                        [0.90, "#D97706"],
                        [1.0, "#B91C1C"],
                    ],
                    text=[[f"{v:.2f}" for v in row] for row in sim_mat],
                    texttemplate="%{text}",
                    hovertemplate="%{y} vs %{x}<br>Cosine Similarity: %{z:.4f}<extra></extra>",
                )
            )
            _style_plotly_fig(
                fig_hm,
                title=tr(
                    f"Matriks Cosine Similarity Visual AI (Ambang >= {thr_val:.2f})",
                    f"Visual AI Cosine Similarity Matrix (Threshold >= {thr_val:.2f})",
                ),
                height=480,
                margin=dict(l=24, r=24, t=48, b=115),
            )
            fig_hm.update_xaxes(tickangle=-32, automargin=True)
            fig_hm.update_yaxes(automargin=True)
            st.plotly_chart(
                fig_hm,
                width="stretch",
                key="rs_vis_heatmap",
                alt=f"OpenVINO visual cosine similarity heatmap for {len(doms)} domains against threshold {thr_val:.2f}",
            )

            st.markdown(translate_ui("### Komparator Screenshot Polimorfik Side-by-Side"))
            items_list = vis_data.get("items", [])
            items_by_dom = {item["domain"]: item for item in items_list}
            default_b_idx = 3 if len(doms) > 3 else min(1, len(doms) - 1)
            cmp1, cmp2 = st.columns(2, vertical_alignment="bottom")
            dom_a = cmp1.selectbox("Domain A", doms, index=0, key="rs_vis_dom_a")
            dom_b = cmp2.selectbox("Domain B", doms, index=default_b_idx, key="rs_vis_dom_b")

            idx_a = doms.index(dom_a)
            idx_b = doms.index(dom_b)
            pair_sim = float(sim_mat[idx_a][idx_b])
            item_a = items_by_dom[dom_a]
            item_b = items_by_dom[dom_b]
            same_hash = item_a["html_sha256"] == item_b["html_sha256"]

            if dom_a != dom_b and not same_hash and pair_sim >= thr_val:
                st.error(
                    tr(
                        f"Cosine Similarity = **`{pair_sim:.4f}`** (>= `{thr_val:.2f}`) "
                        f"meskipun `html_sha256` berbeda 100%! "
                        f"({'Memuat domain Stealth!' if (item_a.get('is_stealth_domain') or item_b.get('is_stealth_domain')) else 'Klon template sindikat'})",
                        f"Cosine Similarity = **`{pair_sim:.4f}`** (>= `{thr_val:.2f}`) "
                        f"even though `html_sha256` differs 100%! "
                        f"({'Includes Stealth domain!' if (item_a.get('is_stealth_domain') or item_b.get('is_stealth_domain')) else 'Syndicate template clone'})",
                    ),
                    title=tr("Polimorfik terdeteksi", "Polymorphic clone detected"),
                )
            elif pair_sim >= thr_val:
                st.info(
                    tr(
                        f"Cosine Similarity = **`{pair_sim:.4f}`** (visual serupa).",
                        f"Cosine Similarity = **`{pair_sim:.4f}`** (visually similar).",
                    )
                )
            else:
                st.success(
                    tr(
                        f"Cosine Similarity = **`{pair_sim:.4f}`** (tampilan visual berbeda di bawah ambang `{thr_val:.2f}`).",
                        f"Cosine Similarity = **`{pair_sim:.4f}`** (visually distinct below threshold `{thr_val:.2f}`).",
                    )
                )

            st.markdown(
                render_threshold_ruler_html(
                    pair_sim,
                    mode="visual",
                    domain=f"{dom_a} vs {dom_b}",
                    active_threshold=thr_val,
                ),
                unsafe_allow_html=True,
            )

            img_c1, img_c2 = st.columns(2)
            with img_c1:
                st.caption(
                    f"**{dom_a}** | `sha256: {item_a['html_sha256'][:16]}...` | `stealth={item_a['is_stealth_domain']}`"
                )
                pa = _resolve_project_file(item_a["screenshot_path"]) if item_a.get("screenshot_path") else None
                if pa and pa.exists():
                    st.image(
                        str(pa),
                        width="stretch",
                        alt=f"Left comparison screenshot for {dom_a} (stealth={item_a['is_stealth_domain']})",
                    )
                if st.button(tr(f"Catat `{dom_a}` ke Kurasi", f"Send `{dom_a}` to Curation"), key="rs_vis_cur_a", width="stretch"):
                    _request_navigation(
                        MODE_INTEL,
                        curate_domain=dom_a,
                        curate_label="judol_fn" if item_a.get("is_stealth_domain") else "benign_fp",
                        curate_note=f"Visual AI comparison vs {dom_b} (cosine {pair_sim:.4f})",
                        flash_msg=tr(
                            f"Domain `{dom_a}` sudah diisi di tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                            f"Domain `{dom_a}` pre-filled under Benchmark, Curation & Demo -> Offline Feedback Curation.",
                        ),
                    )
            with img_c2:
                st.caption(
                    f"**{dom_b}** | `sha256: {item_b['html_sha256'][:16]}...` | `stealth={item_b['is_stealth_domain']}`"
                )
                pb = _resolve_project_file(item_b["screenshot_path"]) if item_b.get("screenshot_path") else None
                if pb and pb.exists():
                    st.image(
                        str(pb),
                        width="stretch",
                        alt=f"Right comparison screenshot for {dom_b} (stealth={item_b['is_stealth_domain']})",
                    )
                if st.button(tr(f"Catat `{dom_b}` ke Kurasi", f"Send `{dom_b}` to Curation"), key="rs_vis_cur_b", width="stretch"):
                    _request_navigation(
                        MODE_INTEL,
                        curate_domain=dom_b,
                        curate_label="judol_fn" if item_b.get("is_stealth_domain") else "benign_fp",
                        curate_note=f"Visual AI comparison vs {dom_a} (cosine {pair_sim:.4f})",
                        flash_msg=tr(
                            f"Domain `{dom_b}` sudah diisi di tab Benchmark, Kurasi & Demo -> Kurasi Feedback Offline.",
                            f"Domain `{dom_b}` pre-filled under Benchmark, Curation & Demo -> Offline Feedback Curation.",
                        ),
                    )

            if vis_data.get("visual_clusters"):
                st.markdown(translate_ui("### Klaster Visual Polimorfik Terdeteksi"))
                st.dataframe(
                    pd.DataFrame(vis_data["visual_clusters"]),
                    width="stretch",
                    hide_index=True,
                    alt="Detected polymorphic visual clusters from OpenVINO visual embeddings",
                )

            bench = vis_data.get("benchmark") or {}
            if bench.get("results"):
                vis_bench_exp = st.expander(
                    tr(
                        "Benchmark CPU Visual Embedding (OpenVINO FP32/FP16 vs PyTorch)",
                        "Visual Embedding CPU Benchmark (OpenVINO FP32/FP16 vs PyTorch)",
                    ),
                    expanded=False,
                    on_change="rerun",
                )
                if vis_bench_exp.open:
                    with vis_bench_exp:
                        st.dataframe(
                            pd.DataFrame(bench["results"]),
                            width="stretch",
                            hide_index=True,
                            alt="Visual embedding CPU latency and disk size benchmark across OpenVINO and PyTorch",
                        )
        else:
            st.warning(
                tr(
                    "Belum ada ringkasan `visual_similarity_summary.json`.",
                    "No `visual_similarity_summary.json` summary available yet.",
                )
            )
