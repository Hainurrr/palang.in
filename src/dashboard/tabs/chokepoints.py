"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _build_bridge_graph_fig(bridge_demo: dict, show_after: bool) -> go.Figure:
    """Build interactive Plotly graph showing poisoned-pivot collapse vs denoised separation."""
    nodes = bridge_demo.get("nodes", [])
    edges = bridge_demo.get("edges_after" if show_after else "edges_before", [])

    g = nx.Graph()
    node_meta: dict[str, dict] = {}
    for n in nodes:
        if show_after and n.get("is_poisoned"):
            continue
        nid = str(n["id"])
        g.add_node(nid)
        node_meta[nid] = n
    for u, v in edges:
        if u in node_meta and v in node_meta:
            g.add_edge(u, v)

    if g.number_of_nodes() == 0:
        return go.Figure()

    pos = nx.spring_layout(g, seed=42, k=0.95)
    edge_x: list[float | None] = []
    edge_y: list[float | None] = []
    for u, v in g.edges():
        x0, y0 = pos[u]
        x1, y1 = pos[v]
        edge_x.extend([x0, x1, None])
        edge_y.extend([y0, y1, None])

    fig = go.Figure()
    fig.add_trace(
        go.Scatter(
            x=edge_x,
            y=edge_y,
            mode="lines",
            line=dict(width=1.1, color="#94A3B8"),
            hoverinfo="none",
            showlegend=False,
        )
    )

    color_map = {
        "poisoned_pivot": "#B91C1C",
        "clean_pivot": "#0E6B8A",
        "domain": "#D97706",
    }
    size_map = {
        "poisoned_pivot": 24,
        "clean_pivot": 16,
        "domain": 10,
    }
    label_map = {
        "poisoned_pivot": "Poisoned Pivot",
        "clean_pivot": tr("Pivot Identitas Bersih", "Clean Identity Pivot"),
        "domain": tr("Domain Judol", "Gambling Domain"),
    }

    for kind in ("domain", "clean_pivot", "poisoned_pivot"):
        pts = [nid for nid, meta in node_meta.items() if meta.get("kind") == kind]
        if not pts:
            continue
        fig.add_trace(
            go.Scatter(
                x=[pos[nid][0] for nid in pts],
                y=[pos[nid][1] for nid in pts],
                mode="markers",
                name=label_map[kind],
                marker=dict(
                    size=size_map[kind],
                    color=color_map[kind],
                    line=dict(width=1.2, color="#FFFFFF"),
                ),
                text=[
                    f"{node_meta[nid]['label']} ({node_meta[nid]['group']})"
                    for nid in pts
                ],
                hoverinfo="text",
            )
        )

    title_txt = (
        tr("Sesudah: Klaster Terpisah Bersih", "After: Cleanly Separated Clusters")
        if show_after
        else tr(
            f"Sebelum: Collapse oleh {bridge_demo.get('bridge_pivot', 'ln.run')}",
            f"Before: Collapse via {bridge_demo.get('bridge_pivot', 'ln.run')}",
        )
    )
    _style_plotly_fig(fig, title=title_txt, height=320, showlegend=True, margin=dict(l=12, r=12, t=42, b=12))
    fig.update_layout(legend=dict(orientation="h", y=-0.05))
    fig.update_xaxes(showgrid=False, zeroline=False, showticklabels=False)
    fig.update_yaxes(showgrid=False, zeroline=False, showticklabels=False)
    return fig


def _render_chokepoints_tab(cfg: dict) -> None:
    _render_section_heading("Pemetaan Titik Cekik Bandar", "network")
    if st.button(
        tr("Jalankan Ulang Graph-Denoising & Chokepoints", "Re-run Graph-Denoising & Chokepoints"),
        key="gi_regen_btn",
        help=tr(
            "Menghitung ulang graf bersih dan peringkat Top 100 Chokepoints dari dataset mentah lokal.",
            "Recomputes denoised syndicate clusters and Top 100 Chokepoints from local raw datasets.",
        ),
    ):
        from src.graph_intel.chokepoint_mapper import run_chokepoint_mapping
        from src.graph_intel.graph_denoiser import run_graph_denoising

        with st.spinner(tr("Memproses Graph-Denoising & Chokepoint Mapper...", "Running Graph-Denoising & Chokepoint Mapper...")):
            run_graph_denoising(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
            run_chokepoint_mapping(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
        _read_json_cached.clear()
        _read_csv_cached.clear()
        _push_flash(
            "success",
            tr(
                "Graph-Denoising dan Top 100 Chokepoints berhasil diperbarui.",
                "Graph-Denoising and Top 100 Chokepoints updated.",
            ),
        )
        st.rerun()
    paths = cfg.get("paths", {})
    gd_path = PROJECT_ROOT / paths.get("graph_denoising_json", "data/processed/graph_denoising_summary.json")
    cp_path = PROJECT_ROOT / paths.get("chokepoints_json", "data/processed/chokepoints_summary.json")
    cp_csv_path = PROJECT_ROOT / paths.get("chokepoints_csv", "data/processed/top_chokepoints.csv")

    gd_data, cp_data, _ = load_graph_intel_bundle(gd_path, cp_path, cp_csv_path)
    if gd_data is None or cp_data is None:
        st.warning(
            tr(
                "Output Graph Denoiser / Chokepoint Mapper belum tersedia. "
                "Jalankan `python -m src.graph_intel.graph_denoiser` dan "
                "`python -m src.graph_intel.chokepoint_mapper`.",
                "Graph Denoiser / Chokepoint Mapper outputs are not available yet. "
                "Run `python -m src.graph_intel.graph_denoiser` and "
                "`python -m src.graph_intel.chokepoint_mapper`.",
            )
        )
        return

    hl = compute_denoising_highlights(gd_data, cp_data)

    k1, k2, k3, k4 = st.columns(4)
    k1.metric(
        tr("LCC Sebelum Denoising", "LCC Before Denoising"),
        f"{hl['raw_strong_lcc']:,}",
        delta=tr(f"{hl['raw_strong_clusters']:,} klaster", f"{hl['raw_strong_clusters']:,} clusters"),
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Largest Connected Component (kelompok jaringan terbesar) sebelum tautan palsu dibersihkan; sering menyatu jadi klaster raksasa.",
            "Largest Connected Component before poisoned pivots are removed; often collapses into one giant cluster.",
        ),
    )
    k2.metric(
        tr("LCC Core Sesudah", "LCC Core After"),
        f"{hl['core_lcc']:,}",
        delta=tr(f"-{hl['lcc_reduction_core_pct']:.1f}% | {hl['core_clusters']:,} klaster", f"-{hl['lcc_reduction_core_pct']:.1f}% | {hl['core_clusters']:,} clusters"),
        delta_color="inverse",
        border=True,
        height="stretch",
        help=tr(
            "Ukuran kelompok terbesar setelah pembersihan graf, sehingga sindikat terpisah menjadi klaster yang akurat.",
            "Size of the largest cluster after graph denoising, separating syndicates into accurate groups.",
        ),
    )
    k3.metric(
        tr("Edge Beracun Disaring", "Poisoned Edges Filtered"),
        f"{hl['removed_extended_all_edges']:,}",
        delta=tr("Poisoned pivots disaring", "Poisoned pivots filtered"),
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Jumlah penghubung palsu/umum (seperti ln.run, #, atau token verifikasi kosong) yang dibuang agar klaster tidak menyatu keliru.",
            "Number of noisy/shared pivots (like ln.run, #, or placeholder tokens) removed to prevent false cluster collapse.",
        ),
    )
    k4.metric(
        tr("Cakupan Top 100 Tracker", "Top 100 Tracker Coverage"),
        f"{hl['top_k_tracker_coverage_pct']:.2f}%",
        delta=f"{hl['top_k_tracker_coverage_domains']:,} domain",
        delta_color="off",
        delta_arrow="off",
        border=True,
        height="stretch",
        help=tr(
            "Persentase domain judol terlacak yang dikendalikan oleh 100 ID pelacak (tracker) teratas sebagai titik potong (chokepoint).",
            "Share of tracked gambling domains controlled by the top 100 tracker IDs acting as infrastructure chokepoints.",
        ),
    )

    stage_labels = {
        "raw_all_non_net": "1. Raw Non-Net",
        "raw_strong_pivots": "2. Raw Strong",
        "denoised_explicit_4": "3. -4 Poisoned",
        "denoised_extended": "4. -Extended",
        "high_precision_core": "5. Core Identity",
    }
    lbl_stage = tr("Tahap", "Stage")
    lbl_total_clu = tr("Total Klaster", "Total Clusters")
    stage_rows = []
    for skey, slabel in stage_labels.items():
        st_m = gd_data.get("stages", {}).get(skey, {})
        if not st_m:
            continue
        stage_rows.append(
            {
                lbl_stage: slabel,
                "Largest Cluster (LCC)": int(st_m.get("largest_cluster_size", 0)),
                lbl_total_clu: int(st_m.get("cluster_count", 0)),
                "Share LCC (%)": float(st_m.get("largest_cluster_share_pct", 0.0)),
                "HHI": float(st_m.get("hhi_concentration", 0.0)),
            }
        )
    stage_df = pd.DataFrame(stage_rows)

    c_left, c_right = st.columns(2)
    with c_left:
        fig_lcc = px.bar(
            stage_df,
            x=lbl_stage,
            y="Largest Cluster (LCC)",
            color=lbl_stage,
            text="Largest Cluster (LCC)",
            color_discrete_sequence=["#64748B", "#B91C1C", "#D97706", "#0E6B8A", "#0F766E"],
        )
        _style_plotly_fig(fig_lcc, title="Penyusutan LCC Sebelum vs Sesudah Denoising", height=300, xaxis_title="", yaxis_title="LCC")
        st.plotly_chart(
            fig_lcc,
            width="stretch",
            key="gi_lcc_chart",
            alt="Largest Connected Component reduction across graph denoising stages",
        )

    with c_right:
        fig_clu = px.bar(
            stage_df,
            x=lbl_stage,
            y=lbl_total_clu,
            color=lbl_stage,
            text=lbl_total_clu,
            color_discrete_sequence=["#64748B", "#B91C1C", "#D97706", "#0E6B8A", "#0F766E"],
        )
        _style_plotly_fig(fig_clu, title="Pemisahan Klaster Sindikat Bersih", height=300, xaxis_title="", yaxis_title=tr("Klaster", "Clusters"))
        st.plotly_chart(
            fig_clu,
            width="stretch",
            key="gi_clusters_chart",
            alt="Clean syndicate cluster separation after removing poisoned pivots",
        )

    bridge_demo = gd_data.get("bridge_demo_subgraph", {})
    if bridge_demo.get("nodes"):
        st.markdown(
            tr(
                f"### Simulasi Subgraf Nyata: Efek Poisoned Pivot `{bridge_demo.get('bridge_pivot')}` "
                f"({bridge_demo.get('bridge_total_domains', 0):,} domain terhubung)",
                f"### Real Subgraph Simulation: Poisoned Pivot Effect `{bridge_demo.get('bridge_pivot')}` "
                f"({bridge_demo.get('bridge_total_domains', 0):,} connected domains)",
            )
        )
        b1, b2 = st.columns(2)
        with b1:
            st.plotly_chart(
                _build_bridge_graph_fig(bridge_demo, show_after=False),
                width="stretch",
                key="gi_bridge_before",
                alt="Subgraph before denoising showing cluster collapse from a poisoned pivot",
            )
        with b2:
            st.plotly_chart(
                _build_bridge_graph_fig(bridge_demo, show_after=True),
                width="stretch",
                key="gi_bridge_after",
                alt="Subgraph after denoising separating clean syndicate clusters",
            )

    gp_exp = st.expander(
        tr(
            "Audit Poisoned Pivots & Perbandingan Klaster Mentah (`SYN-1F96161981`)",
            "Poisoned Pivots Audit & Raw Cluster Comparison (`SYN-1F96161981`)",
        ),
        expanded=False,
        on_change="rerun",
    )
    if gp_exp.open:
        with gp_exp:
            audit_rows = gd_data.get("poisoned_pivot_audit", [])
            if audit_rows:
                st.markdown(
                    tr(
                        "**Pivot Beracun yang Disaring (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`, dll.)**",
                        "**Filtered Poisoned Pivots (`ln.run`, `#`, `your-verification-code`, `gambleaware.org`, etc.)**",
                    )
                )
                st.dataframe(
                    pd.DataFrame(audit_rows),
                    width="stretch",
                    hide_index=True,
                    alt="Audit of filtered poisoned pivots preventing super-cluster collapse",
                )
            syn_top = gd_data.get("raw_syndicates_top10", [])
            if syn_top:
                st.markdown(
                    tr(
                        "**Top 10 Klaster Mentah `syndicates.csv` Sebelum Pembersihan Lintas-Graf**",
                        "**Top 10 Raw `syndicates.csv` Clusters Before Graph Denoising**",
                    )
                )
                st.dataframe(
                    pd.DataFrame(syn_top),
                    width="stretch",
                    hide_index=True,
                    alt="Top 10 largest raw syndicate clusters before denoising",
                )

    st.divider()
    _render_section_heading("Ranking Top 100 Chokepoints Infrastruktur Bandar", "shield-alert")

    cat_keys = ["tracker_id", "livechat_id", "non_cloudflare_ip", "pages_dev_cluster", "top_overall"]
    cat_labels = {
        "tracker_id": tr("tracker_id (Analitik/Ad-Tech)", "tracker_id (Analytics/Ad-Tech)"),
        "livechat_id": tr("livechat_id (Operator CS)", "livechat_id (Livechat Support)"),
        "non_cloudflare_ip": tr("IP Non-Cloudflare (Origin Server)", "Non-Cloudflare IP (Origin Server)"),
        "pages_dev_cluster": tr("Klaster *.pages.dev", "*.pages.dev Clusters"),
        "top_overall": tr("Gabungan (Impact Score)", "Combined (Impact Score)"),
    }
    if st.session_state.get("gi_cat_select") not in cat_keys:
        st.session_state["gi_cat_select"] = "tracker_id"
    sel_col1, sel_col2 = st.columns([1.8, 2.2], vertical_alignment="bottom")
    cat_key = sel_col1.selectbox(
        tr("Kategori Chokepoint", "Chokepoint Category"),
        cat_keys,
        format_func=lambda k: cat_labels.get(k, k),
        key="gi_cat_select",
        help=tr(
            "Pilih jenis indikator hulu; seluruh pivot beracun telah disaring dari peringkat ini.",
            "Select upstream indicator type; all poisoned pivots have been filtered out.",
        ),
    )
    sel_label = cat_labels.get(cat_key, cat_key)
    cp_search = sel_col2.text_input(
        tr("Cari nilai chokepoint / domain sampel / ASN", "Search chokepoint value / sample domain / ASN"),
        type="search",
        placeholder=tr(
            "contoh: ua-39467830, 209.74.68.3, lc_15937692",
            "e.g. ua-39467830, 209.74.68.3, lc_15937692",
        ),
        key="gi_search",
    )

    if cat_key == "top_overall":
        rows = list(cp_data.get("top_overall", []))
    else:
        rows = list(cp_data.get("categories", {}).get(cat_key, []))

    if cp_search.strip():
        q = cp_search.strip().lower()
        rows = [
            r
            for r in rows
            if q in str(r.get("chokepoint_value", "")).lower()
            or q in str(r.get("primary_asn", "")).lower()
            or any(q in d.lower() for d in r.get("sample_domains", []))
        ]

    if rows:
        disp_df = pd.DataFrame(rows)
        top15 = disp_df.head(15).iloc[::-1]
        fig_top = px.bar(
            top15,
            x="domain_count",
            y="chokepoint_value",
            orientation="h",
            color="impact_score",
            color_continuous_scale=["#99D0DF", "#0E6B8A", "#0A3B4E"],
            labels={
                "domain_count": tr("Jumlah Domain", "Domain Count"),
                "chokepoint_value": "Chokepoint",
                "impact_score": tr("Skor Dampak", "Impact Score"),
            },
        )
        _style_plotly_fig(
            fig_top,
            title=f"Top 15 Chokepoint - {sel_label}",
            height=360,
            xaxis_title=tr("Jumlah Domain Terhubung", "Connected Domains"),
            yaxis_title="",
        )
        st.plotly_chart(
            fig_top,
            width="stretch",
            key=f"gi_bar_{cat_key}",
            alt=f"Top 15 chokepoints for category {sel_label} by connected domain count",
        )

        if cat_key == "tracker_id" and "cumulative_coverage_pct" in disp_df.columns:
            fig_cov = px.line(
                disp_df,
                x="rank",
                y="cumulative_coverage_pct",
                markers=False,
            )
            fig_cov.update_traces(line_color="#0E6B8A", line_width=2.5)
            _style_plotly_fig(
                fig_cov,
                title=tr(
                    f"Cakupan Kumulatif Top {len(disp_df)} tracker_id ({hl['top_k_tracker_coverage_pct']:.2f}%)",
                    f"Cumulative Coverage Top {len(disp_df)} tracker_id ({hl['top_k_tracker_coverage_pct']:.2f}%)",
                ),
                height=280,
                xaxis_title=tr("Peringkat tracker_id", "tracker_id Rank"),
                yaxis_title=tr("Cakupan Domain (%)", "Domain Coverage (%)"),
            )
            st.plotly_chart(
                fig_cov,
                width="stretch",
                key="gi_tracker_cov",
                alt=f"Cumulative coverage curve of top {len(disp_df)} tracker_id reaching {hl['top_k_tracker_coverage_pct']:.2f}%",
            )

        show_cols = [
            c
            for c in (
                "overall_rank",
                "rank",
                "category",
                "chokepoint_value",
                "domain_count",
                "pages_dev_count",
                "pages_dev_pct",
                "primary_asn",
                "impact_score",
                "cumulative_coverage_pct",
                "sample_domains",
            )
            if c in disp_df.columns
        ]
        view_df = disp_df[show_cols].copy()
        if "primary_asn" in view_df.columns:
            has_asn = view_df["primary_asn"].map(lambda x: str(x or "").strip() not in ("", "-", "None")).any()
            if not has_asn:
                view_df = view_df.drop(columns=["primary_asn"])
        if "sample_domains" in view_df.columns:
            view_df["sample_domains"] = view_df["sample_domains"].map(
                lambda x: ", ".join(x[:4]) if isinstance(x, list) else str(x)
            )
        st.dataframe(
            view_df,
            width="stretch",
            hide_index=True,
            alt=f"Top {len(view_df)} syndicate chokepoints for category {sel_label}",
        )

        with st.expander(translate_ui("Buat Draf Takedown dari Chokepoint Terpilih"), expanded=False):
            options_rows = rows[:50]
            opt_indices = list(range(len(options_rows)))
            _dom_word = tr("domain", "domains")
            opt_labels = {
                i: (
                    f"#{options_rows[i].get('rank')} [{options_rows[i].get('category')}] "
                    f"{options_rows[i].get('chokepoint_value')} - {options_rows[i].get('domain_count')} {_dom_word}"
                )
                for i in opt_indices
            }
            if st.session_state.get("gi_pick_draft") not in opt_indices:
                st.session_state["gi_pick_draft"] = 0
            bd1, bd2 = st.columns([2.8, 1.3], vertical_alignment="bottom")
            chosen_idx = bd1.selectbox(
                tr("Pilih Chokepoint (`PENDING_REVIEW`)", "Select Chokepoint (`PENDING_REVIEW`)"),
                opt_indices,
                format_func=lambda i, _m=opt_labels: _m.get(i, str(i)),
                key="gi_pick_draft",
            )
            if bd2.button(
                tr("Buat Draf Takedown (Pending Review)", "Create Takedown Draft (Pending Review)"),
                type="primary",
                key="gi_create_draft_btn",
                width="stretch",
            ):
                chosen_row = options_rows[chosen_idx]
                with st.spinner(tr("Menyusun paket bukti...", "Building evidence packet...")):
                    builder = EvidenceBuilder.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    max_doms = int(cfg.get("takedown_agent", {}).get("max_evidence_domains", 50))
                    pkt = builder.build_for_chokepoint(chosen_row, max_domains=max_doms)
                    agent = TakedownDraftAgent.from_config(PROJECT_ROOT / DEFAULT_CONFIG_PATH)
                    new_draft = agent.create_draft(
                        pkt,
                        note="Created from Syndicate Chokepoints (awaiting human review).",
                    )
                st.session_state["palang_last_created_draft_id"] = new_draft["draft_id"]
                _push_flash(
                    "success",
                    tr(
                        f"Draf `{new_draft['draft_id']}` dibuat (`{new_draft['status']}`) dan dipilih otomatis di tab Takedown Drafts.",
                        f"Draft `{new_draft['draft_id']}` created (`{new_draft['status']}`) and pre-selected in Takedown Drafts.",
                    ),
                )
                st.rerun()
    else:
        st.info(tr("Tidak ada chokepoint yang cocok dengan filter pencarian.", "No chokepoints match the search filter."))
