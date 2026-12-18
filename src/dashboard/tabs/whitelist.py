"""Modular tab renderer for the PALANG.IN dashboard."""

from __future__ import annotations

from src.dashboard.shared import *  # noqa: F401,F403


def _render_whitelist_tab(
    cfg: dict,
    db: FirewallDB,
    classifier: DomainClassifierClient,
) -> None:
    dns_cfg = cfg.get("dns_firewall", {})
    prot_sufs = dns_cfg.get("protected_suffixes", ["go.id", "ac.id", "mil.id", "sch.id"])
    prot_thr = float(dns_cfg.get("protected_suffix_threshold", 0.97))

    _render_section_heading("Manajemen Whitelist", "list-check")
    st.caption(
        tr(
            f"Domain platform bersama otomatis exact-only | Instansi {', '.join(f'`*.{s}`' for s in prot_sufs)} "
            f"memakai guardrail ketat `>= {prot_thr:.2f}`.",
            f"Shared hosting roots are automatically exact-only | Institutional suffixes {', '.join(f'`*.{s}`' for s in prot_sufs)} "
            f"enforce strict `>= {prot_thr:.2f}` guardrail.",
        )
    )

    last_deleted = st.session_state.get("palang_last_deleted_wl")
    if isinstance(last_deleted, dict) and last_deleted.get("domain"):
        u1, u2 = st.columns([3.4, 1.3], vertical_alignment="center")
        u1.info(
            tr(
                f"Entri `{last_deleted['domain']}` baru saja dihapus dari whitelist.",
                f"Entry `{last_deleted['domain']}` was just removed from the whitelist.",
            )
        )
        if u2.button(tr("Urungkan Penghapusan", "Undo Removal"), key="wl_undo_btn", type="primary", width="stretch"):
            restored = db.add_whitelist(
                domain=last_deleted["domain"],
                match_subdomains=bool(last_deleted.get("match_subdomains", 0)),
                source=str(last_deleted.get("source") or "manual"),
                note=str(last_deleted.get("note") or ""),
            )
            classifier.invalidate_cache(restored)
            classifier.refresh_whitelist()
            st.session_state.pop("palang_last_deleted_wl", None)
            _push_flash(
                "success",
                tr(
                    f"Penghapusan dibatalkan: `{restored}` dikembalikan ke whitelist.",
                    f"Removal undone: `{restored}` restored to whitelist.",
                ),
            )
            st.rerun()

    with st.form("add_whitelist_form", clear_on_submit=False):
        c1, c2, c3, c4 = st.columns([2.1, 2.0, 1.35, 1.25], vertical_alignment="bottom")
        new_dom = c1.text_input(
            tr("Domain untuk di-whitelist", "Domain to whitelist"),
            placeholder=tr("contoh: example.pages.dev", "e.g. example.pages.dev"),
            key="wl_new_dom_in",
            help=tr("Masukkan domain tanpa skema http/https.", "Enter domain without http/https scheme."),
        )
        note = c2.text_input(
            tr("Catatan (opsional)", "Note (optional)"),
            placeholder=tr("Alasan pemulihan / situs sah", "Recovery reason / legitimate site"),
            key="wl_new_note_in",
            help=tr(
                "Catat konteks verifikasi agar mudah diaudit operator lain.",
                "Record verification context for auditability.",
            ),
        )
        match_sub = c3.checkbox(
            tr("Termasuk *.subdomain", "Include *.subdomains"),
            value=True,
            help=tr(
                "Otomatis dinonaktifkan (exact-only) untuk root hosting bersama seperti pages.dev atau jimdofree.com.",
                "Automatically coerced to exact-only for shared cloud roots like pages.dev or jimdofree.com.",
            ),
        )
        add_btn = c4.form_submit_button(
            tr("Tambah ke Whitelist", "Add to Whitelist"),
            type="primary",
            width="stretch",
        )

    if add_btn:
        if not new_dom.strip():
            st.warning(
                tr(
                    "Isi nama domain sebelum menekan Tambah ke Whitelist.",
                    "Enter a domain name before clicking Add to Whitelist.",
                )
            )
        else:
            try:
                saved = db.add_whitelist(
                    new_dom.strip(),
                    match_subdomains=match_sub,
                    source="dashboard_manual",
                    note=note.strip(),
                )
                classifier.invalidate_cache(saved)
                classifier.refresh_whitelist()
                _push_flash(
                    "success",
                    tr(
                        f"Domain `{saved}` berhasil ditambahkan ke whitelist.",
                        f"Domain `{saved}` added to whitelist.",
                    ),
                )
                st.session_state["palang_clear_keys"] = ["wl_new_dom_in", "wl_new_note_in"]
                st.rerun()
            except ValueError as exc:
                st.error(
                    tr(
                        f"Gagal menambahkan whitelist: {exc}. Gunakan format domain valid (mis. `contoh.com`).",
                        f"Failed to add whitelist entry: {exc}. Use a valid domain format (e.g. `example.com`).",
                    ),
                    title=tr("Domain whitelist tidak valid", "Invalid whitelist domain"),
                )

    all_entries = db.get_whitelist_entries()
    flt1, flt2, flt3 = st.columns([2.0, 2.25, 0.75], vertical_alignment="bottom")
    wl_search = flt1.text_input(
        tr("Filter daftar whitelist", "Filter whitelist entries"),
        type="search",
        placeholder=tr("Cari domain atau catatan whitelist...", "Search whitelisted domain or note..."),
        key="wl_search_input",
    )
    _wl_src_labels = {
        "Semua": tr("Semua", "All"),
        "Seed Sistem": tr("Seed Sistem", "System Seed"),
        "1-Klik": tr("1-Klik", "1-Click"),
        "Manual": "Manual",
    }
    src_filter = (
        flt2.segmented_control(
            tr("Filter sumber aturan", "Filter rule source"),
            ["Semua", "Seed Sistem", "1-Klik", "Manual"],
            default="Semua",
            selection_mode="single",
            required=True,
            key="wl_source_filter",
            format_func=lambda s, _m=_wl_src_labels: _m.get(s, s),
            help=tr(
                "Pisahkan aturan dasar Seed Sistem dari pemulihan 1-Klik dan Manual.",
                "Separate System Seed baseline rules from 1-Click and Manual overrides.",
            ),
        )
        or "Semua"
    )
    page_size = 15

    filtered = list(all_entries)
    if wl_search.strip():
        q = wl_search.strip().lower()
        filtered = [e for e in filtered if q in e["domain"].lower() or q in str(e.get("note", "")).lower()]
    if src_filter == "Seed Sistem":
        filtered = [e for e in filtered if e.get("source") == "seed"]
    elif src_filter == "1-Klik":
        filtered = [e for e in filtered if e.get("source") == "dashboard_1click"]
    elif src_filter == "Manual":
        filtered = [e for e in filtered if e.get("source") in ("dashboard_manual", "manual")]

    total_pages = max(1, (len(filtered) + page_size - 1) // page_size)
    wl_page = int(
        flt3.number_input(
            tr(f"Halaman (/{total_pages})", f"Page (/{total_pages})"),
            min_value=1,
            max_value=total_pages,
            value=1,
            step=1,
            key="wl_page_num",
        )
    )
    start_i = (wl_page - 1) * page_size
    page_entries = filtered[start_i : start_i + page_size]

    # Batch action for non-seed entries only
    non_seed = [e for e in filtered if e.get("source") != "seed"]
    bar_l, bar_r = st.columns([3.4, 1.4], vertical_alignment="center")
    bar_l.caption(
        tr(
            f"Menampilkan {len(page_entries)} dari {len(filtered)} entri whitelist (total {len(all_entries)}).",
            f"Showing {len(page_entries)} of {len(filtered)} whitelist entries ({len(all_entries)} total).",
        )
    )
    if non_seed:
        with bar_r:
            with st.popover(tr(f"Hapus Non-Seed ({len(non_seed)})", f"Remove Non-Seed ({len(non_seed)})"), width="stretch"):
                st.warning(
                    tr(
                        f"Menghapus {len(non_seed)} aturan non-seed pada filter saat ini (aturan Seed Sistem tetap dilindungi).",
                        f"Removes {len(non_seed)} non-seed rules in the current filter (System Seed rules stay protected).",
                    ),
                    title=tr("Konfirmasi hapus massal", "Confirm bulk removal"),
                )
                if st.button(
                    tr("Konfirmasi Hapus Massal", "Confirm Bulk Delete"),
                    type="primary",
                    key="wl_batch_del_confirm",
                    width="stretch",
                ):
                    for item in non_seed:
                        db.remove_whitelist(item["domain"])
                    classifier.refresh_whitelist()
                    _push_flash(
                        "warning",
                        tr(
                            f"{len(non_seed)} entri whitelist non-seed dihapus.",
                            f"{len(non_seed)} non-seed whitelist entries removed.",
                        ),
                    )
                    st.rerun()

    for entry in page_entries:
        is_seed = entry.get("source") == "seed"
        badge_cls = (
            "palang-src-seed"
            if is_seed
            else ("palang-src-1click" if entry.get("source") == "dashboard_1click" else "palang-src-manual")
        )
        raw_src_lbl = SOURCE_BADGE_LABELS.get(str(entry.get("source") or ""), str(entry.get("source") or "Manual"))
        src_lbl = {
            "Seed Sistem": tr("Seed Sistem", "System Seed"),
            "1-Klik": tr("1-Klik", "1-Click"),
        }.get(raw_src_lbl, raw_src_lbl)
        scope_lbl = (
            tr("Mencakup subdomain", "Includes subdomains")
            if entry["match_subdomains"]
            else tr("Hanya domain persis", "Exact domain only")
        )
        c_dom, c_meta, c_del = st.columns([2.6, 3.4, 0.95], vertical_alignment="center")
        c_dom.markdown(
            f"<span class='palang-source-badge {badge_cls}'>{html.escape(src_lbl)}</span>"
            f"<span class='mono-domain'>{html.escape(entry['domain'])}</span>",
            unsafe_allow_html=True,
        )
        c_meta.caption(f"{scope_lbl} | {entry.get('note') or '-'}")
        with c_del:
            with st.popover(tr("Hapus", "Remove"), width="stretch"):
                if is_seed:
                    st.error(
                        tr(
                            f"`{entry['domain']}` adalah aturan **Seed Sistem** yang melindungi "
                            "situs kritikal seperti perbankan atau portal resmi.",
                            f"`{entry['domain']}` is a **System Seed** rule protecting critical sites "
                            "such as banking or official portals.",
                        ),
                        title=tr("Aturan seed sistem dilindungi", "Protected system seed rule"),
                    )
                else:
                    st.warning(
                        tr(f"Hapus `{entry['domain']}` dari whitelist?", f"Remove `{entry['domain']}` from whitelist?"),
                        title=tr("Konfirmasi hapus entri", "Confirm entry removal"),
                    )
                if st.button(
                    tr("Konfirmasi Hapus", "Confirm Remove"),
                    key=f"confirm_del_wl_{entry['id']}",
                    type="primary",
                    width="stretch",
                ):
                    st.session_state["palang_last_deleted_wl"] = dict(entry)
                    db.remove_whitelist(entry["domain"])
                    classifier.refresh_whitelist()
                    _push_flash(
                        "warning",
                        tr(
                            f"`{entry['domain']}` dihapus dari whitelist (gunakan Urungkan Penghapusan bila tidak sengaja).",
                            f"`{entry['domain']}` removed from whitelist (use Undo Removal if accidental).",
                        ),
                    )
                    st.rerun()

    _render_blocklist_section(db, classifier)


def _render_blocklist_section(db: FirewallDB, classifier: DomainClassifierClient) -> None:
    """Render human-confirmed blocklist management (wins over whitelist & model score)."""
    st.markdown(translate_ui("### Blocklist Terkonfirmasi Manusia"))
    st.caption(
        tr(
            "Domain judol yang dikonfirmasi manusia langsung diblokir di DNS tanpa menunggu skor model. "
            "Blocklist menang atas whitelist dan skor AI.",
            "Human-confirmed gambling domains are blocked immediately at DNS without waiting for model scoring. "
            "Blocklist overrides whitelist and AI scores.",
        )
    )
    with st.form("add_blocklist_form", clear_on_submit=False):
        b1, b2, b3 = st.columns([2.4, 2.2, 1.4], vertical_alignment="bottom")
        bl_dom = b1.text_input(
            tr("Domain untuk diblokir", "Domain to block"),
            placeholder=tr("contoh: slotgacor88.pages.dev", "e.g. slotgacor88.pages.dev"),
            key="bl_new_dom_in",
            help=tr("Masukkan domain tanpa skema http/https.", "Enter domain without http/https scheme."),
        )
        bl_note = b2.text_input(
            tr("Catatan (opsional)", "Note (optional)"),
            placeholder=tr("Alasan blokir / sumber verifikasi", "Block reason / verification source"),
            key="bl_new_note_in",
        )
        bl_add = b3.form_submit_button(tr("Tambah ke Blocklist", "Add to Blocklist"), type="primary", width="stretch")

    if bl_add:
        if not bl_dom.strip():
            st.warning(
                tr(
                    "Isi nama domain sebelum menekan Tambah ke Blocklist.",
                    "Please enter a domain before clicking Add to Blocklist.",
                )
            )
        else:
            try:
                saved_bl = db.add_blocklist(
                    bl_dom.strip(),
                    source="dashboard_manual",
                    note=bl_note.strip(),
                )
                classifier.invalidate_cache(saved_bl)
                classifier.refresh_blocklist()
                _push_flash(
                    "success",
                    tr(
                        f"Domain `{saved_bl}` berhasil ditambahkan ke blocklist.",
                        f"Domain `{saved_bl}` added to blocklist.",
                    ),
                )
                st.session_state["palang_clear_keys"] = ["bl_new_dom_in", "bl_new_note_in"]
                st.rerun()
            except ValueError as exc:
                st.error(
                    tr(
                        f"Gagal menambahkan blocklist: {exc}. Gunakan format domain valid (mis. `contoh.com`).",
                        f"Failed to add blocklist entry: {exc}. Use a valid hostname (e.g. `example.com`).",
                    ),
                    title=tr("Domain blocklist tidak valid", "Invalid blocklist domain"),
                )

    bl_entries = db.get_blocklist_entries()
    if not bl_entries:
        st.caption(tr("Belum ada domain di blocklist.", "No domains in the blocklist yet."))
        return

    bl_df = pd.DataFrame(bl_entries)
    if "created_at" in bl_df.columns:
        bl_df["created_at"] = bl_df["created_at"].map(_format_wib_ts)
    show_bl_cols = [c for c in ("id", "domain", "source", "note", "created_at") if c in bl_df.columns]
    st.dataframe(
        bl_df[show_bl_cols],
        width="stretch",
        hide_index=True,
        alt=f"Daftar {len(bl_df)} domain blocklist terkonfirmasi manusia",
        column_config={
            "id": st.column_config.NumberColumn("ID", width="small"),
            "domain": st.column_config.TextColumn("Domain", width="medium"),
            "source": st.column_config.TextColumn(tr("Sumber", "Source"), width="small"),
            "note": st.column_config.TextColumn(tr("Catatan", "Note"), width="medium"),
            "created_at": st.column_config.TextColumn(tr("Waktu (WIB)", "Time (WIB)"), width="medium"),
        },
    )
    for entry in bl_entries:
        c1, c2 = st.columns([4.2, 1.0], vertical_alignment="center")
        c1.markdown(f"`{entry['domain']}`")
        if c2.button(tr("Hapus", "Remove"), key=f"bl_del_{entry['id']}", width="stretch"):
            db.remove_blocklist(entry["domain"])
            classifier.invalidate_cache(entry["domain"])
            classifier.refresh_blocklist()
            _push_flash(
                "warning",
                tr(f"`{entry['domain']}` dihapus dari blocklist.", f"`{entry['domain']}` removed from blocklist."),
            )
            st.rerun()
