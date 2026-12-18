"""PALANG.IN Admin Dashboard - Thin Router & Backwards-Compatible Entrypoint."""

from __future__ import annotations

import html
from datetime import timedelta

import streamlit as st

from src.dashboard.shared import *  # noqa: F401,F403
from src.dashboard.tabs.benchmark import _render_benchmark_tab  # noqa: F401
from src.dashboard.tabs.chokepoints import _build_bridge_graph_fig, _render_chokepoints_tab  # noqa: F401
from src.dashboard.tabs.live import _render_live_tab, _render_probe_result_card  # noqa: F401
from src.dashboard.tabs.radar_sandbox import _render_radar_sandbox_tab  # noqa: F401
from src.dashboard.tabs.router_guide import _render_router_guide_tab  # noqa: F401
from src.dashboard.tabs.takedown import _render_takedown_tab  # noqa: F401
from src.dashboard.tabs.whitelist import _render_blocklist_section, _render_whitelist_tab  # noqa: F401


def main() -> None:
    page_icon = build_brand_logo_data_uri(icon_only=True, theme="light") or None
    st.set_page_config(
        page_title="PALANG.IN - Local AI-DNS Firewall",
        page_icon=page_icon,
        layout="wide",
        initial_sidebar_state="auto",
    )
    st.markdown(f"<style>\n{load_dashboard_css()}\n</style>", unsafe_allow_html=True)
    if load_dotenv is not None:
        load_dotenv()
    if not _render_login_gate():
        st.stop()

    _apply_pending_navigation()
    _apply_pending_form_clears()

    cfg, db, classifier = _init_runtime_resources()
    dns_cfg = cfg.get("dns_firewall", {})
    brand_cfg = cfg.get("brand", {})
    svc_status = db.get_service_status(stale_after_sec=20.0)
    stats = db.get_summary_stats()

    if st.session_state.get("palang_work_mode") not in (MODE_OPERATIONAL, MODE_INTEL):
        st.session_state["palang_work_mode"] = MODE_OPERATIONAL

    # Committed Deep Petroleum-Teal Navigation Rail
    with st.sidebar:
        if st.session_state.get("palang_lang") not in ("ID", "EN"):
            st.session_state["palang_lang"] = "ID"
        lang = get_lang()
        lang_btn_label = "Bahasa: ID  ->  EN" if lang == "ID" else "Language: EN  ->  ID"
        lang_btn_help = (
            "Aktif: Bahasa Indonesia (ID). Klik untuk beralih ke Inggris (EN)."
            if lang == "ID"
            else "Active: English (EN). Click to switch to Indonesian (ID)."
        )
        if st.button(lang_btn_label, key="palang_lang_toggle_btn", width="stretch", help=lang_btn_help):
            next_lang = "EN" if lang == "ID" else "ID"
            st.session_state["palang_lang"] = next_lang
            st.toast(
                "Language switched to English (EN)" if next_lang == "EN" else "Bahasa diubah ke Indonesia (ID)"
            )
            st.rerun()
        work_mode = st.radio(
            tr("Mode Tugas", "Work Mode", lang),
            [MODE_OPERATIONAL, MODE_INTEL],
            key="palang_work_mode",
            format_func=lambda m: (
                tr("Operasional Harian", "Daily Operations", lang)
                if m == MODE_OPERATIONAL
                else tr("Intelijen & Investigasi", "Intelligence & Investigation", lang)
            ),
            help=tr(
                "Operasional Harian: pantau log DNS, pulihkan false positive, & atur router. "
                "Intelijen & Investigasi: Radar Sandbox, Chokepoints, Takedown Drafts, Benchmark, & Demo.",
                "Daily Operations: monitor DNS logs, recover false positives, & configure router. "
                "Intelligence & Investigation: Radar Sandbox, Chokepoints, Takedown Drafts, Benchmark, & Demo.",
                lang,
            ),
        )

        if svc_status.get("is_alive"):
            bind_lbl = f"{html.escape(str(svc_status.get('host')))}:{svc_status.get('port')}"
            st.markdown(
                f'<div class="palang-sidebar-status palang-sidebar-on">'
                f'{render_svg_icon("shield-check", size=15)}'
                f"<div>{tr('Palang Aktif', 'Shield Active', lang)} | <code>{bind_lbl}</code></div>"
                f"</div>",
                unsafe_allow_html=True,
            )
        else:
            st.markdown(
                f'<div class="palang-sidebar-status palang-sidebar-off">'
                f'{render_svg_icon("shield-pause", size=15)}'
                f"<div>{tr('DNS Standby (Lokal/Uji)', 'DNS Standby (Local/Test)', lang)}</div>"
                "</div>",
                unsafe_allow_html=True,
            )

        st.markdown(
            f'<div class="palang-kv-list">'
            f'<span class="k">Backend</span> <code>{html.escape(str(classifier.backend))}</code><br/>'
            f'<span class="k">{tr("Ambang", "Threshold", lang)}</span> <code>{classifier.threshold:.2f}</code> | '
            f'<code>{float(dns_cfg.get("protected_suffix_threshold", 0.97)):.2f}</code><br/>'
            f'<span class="k">Visual AI</span> <code>0.85</code> {tr("kosinus", "cosine", lang)}<br/>'
            f'<span class="k">Upstream</span> <code>{html.escape(str(dns_cfg.get("upstream_dns", "1.1.1.1")))}</code>'
            f"</div>",
            unsafe_allow_html=True,
        )

        if st.button(tr("Muat Ulang Data", "Reload Data", lang), width="stretch", key="palang_refresh_btn"):
            st.rerun()

        auto_refresh = st.toggle("Auto-refresh", value=False, key="palang_auto_refresh")
        refresh_sec = (
            st.slider(tr("Interval (detik)", "Interval (sec)", lang), 2, 15, 5, key="palang_refresh_sec")
            if auto_refresh
            else 5
        )
        with st.popover(tr("? Glosarium Istilah", "? Term Glossary", lang), width="stretch"):
            st.markdown(
                tr(
                    "**Operasional DNS**\n"
                    "- **Query DNS:** Permintaan penerjemahan nama situs menjadi alamat IP.\n"
                    "- **BLOCKED / ALLOWED:** Diblokir (`0.0.0.0`) atau diizinkan.\n"
                    "- **Whitelist:** Daftar situs aman yang selalu diizinkan (1-klik untuk memulihkan salah blokir).\n"
                    "- **Cache hit:** Jawaban diambil dari memori cepat tanpa hitung ulang AI.\n"
                    "- **Upstream (`1.1.1.1`):** Server DNS publik tujuan untuk situs yang aman.\n\n"
                    "**AI & Guardrail**\n"
                    "- **OpenVINO INT8:** Mesin AI ringan di CPU agar cek domain selesai di bawah 1 ms.\n"
                    "- **Skor Risiko (`0.00-1.00`):** Peluang sebuah nama domain terkait judi online.\n"
                    "- **Ambang `0.89` / `0.97`:** Batas blokir umum (`0.89`) dan batas ketat khusus situs pemerintah/kampus `.go.id`/`.ac.id` (`0.97`).\n\n"
                    "**Intelijen & Takedown**\n"
                    "- **CertStream Radar:** Pemantau sertifikat SSL baru untuk menangkap domain segar.\n"
                    "- **Playwright Sandbox:** Browser terisolasi untuk memeriksa situs mencurigakan dengan aman.\n"
                    "- **Visual AI (`0.85`):** Deteksi kemiripan tampilan halaman palsu/polimorfik.\n"
                    "- **Chokepoint & HITL:** Titik pusat sindikat hasil graf bersih dan wajib persetujuan manusia sebelum laporan dikirim.",
                    "**DNS Operations**\n"
                    "- **DNS Query:** Request to resolve a website domain name into an IP address.\n"
                    "- **BLOCKED / ALLOWED:** Blocked (`0.0.0.0`) or permitted.\n"
                    "- **Whitelist:** Trusted domains always allowed (1-click recovery for false positives).\n"
                    "- **Cache hit:** Served from fast memory without re-running AI inference.\n"
                    "- **Upstream (`1.1.1.1`):** Public DNS resolver used for safe domains.\n\n"
                    "**AI & Guardrails**\n"
                    "- **OpenVINO INT8:** Lightweight CPU AI engine scoring domains in under 1 ms.\n"
                    "- **Risk Score (`0.00-1.00`):** Probability that a domain belongs to online gambling.\n"
                    "- **Threshold `0.89` / `0.97`:** Standard block threshold (`0.89`) and strict institutional guardrail for `.go.id`/`.ac.id` (`0.97`).\n\n"
                    "**Intelligence & Takedown**\n"
                    "- **CertStream Radar:** Live SSL certificate monitor catching newly registered domains.\n"
                    "- **Playwright Sandbox:** Isolated browser inspecting suspicious sites safely.\n"
                    "- **Visual AI (`0.85`):** Cosine similarity detector for polymorphic template clones.\n"
                    "- **Chokepoint & HITL:** Denoised syndicate infrastructure hubs and mandatory human sign-off before dispatch.",
                    lang,
                )
            )
        if is_dashboard_auth_enabled():
            if st.button(tr("Keluar", "Sign Out", lang), width="stretch", key="palang_logout_btn"):
                st.session_state["palang_auth_ok"] = False
                st.rerun()

    tagline_text = (
        "Blocked at the Network Edge, Disrupted at the Syndicate Core."
        if lang == "EN"
        else brand_cfg.get("tagline", "Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar.")
    )
    st.markdown(
        render_wordmark_html(
            tagline=tagline_text,
            is_alive=None,
        ),
        unsafe_allow_html=True,
    )
    _render_flash_banner()

    if work_mode == MODE_OPERATIONAL:
        tab_live, tab_wl, tab_router = st.tabs(
            [
                tr("Live Firewall & Log", "Live Firewall & Logs", lang),
                "Whitelist (Human-in-the-Loop)",
                tr("Panduan Router DNS", "Router DNS Guide", lang),
            ]
        )
        with tab_live:
            if auto_refresh:
                @st.fragment(run_every=timedelta(seconds=int(refresh_sec)))
                def _live_auto_panel() -> None:
                    _render_live_tab(cfg, db, classifier, db.get_summary_stats())

                _live_auto_panel()
            else:
                _render_live_tab(cfg, db, classifier, stats)
        with tab_wl:
            _render_whitelist_tab(cfg, db, classifier)
        with tab_router:
            _render_router_guide_tab(cfg, db)
    else:
        tab_radar, tab_choke, tab_td, tab_bm = st.tabs(
            [
                "Radar, Sandbox & Visual AI",
                "Syndicate Chokepoints",
                "Takedown Drafts",
                tr("Benchmark, Kurasi & Demo", "Benchmark, Curation & Demo", lang),
            ]
        )
        with tab_radar:
            _render_radar_sandbox_tab(cfg, classifier)
        with tab_choke:
            _render_chokepoints_tab(cfg)
        with tab_td:
            _render_takedown_tab(cfg)
        with tab_bm:
            _render_benchmark_tab(cfg, db, classifier, stats)


if __name__ == "__main__":
    main()
