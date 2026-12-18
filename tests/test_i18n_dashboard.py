"""Tests for comprehensive bilingual (ID / EN) dashboard support."""

from __future__ import annotations

import re
from pathlib import Path

from streamlit.testing.v1 import AppTest

from src.dashboard.i18n import tr, translate_ui

PROJECT_ROOT = Path(__file__).resolve().parents[1]

INDONESIAN_UI_LEAK_RE = re.compile(
    r"\b("
    r"yang|untuk|tidak|dengan|dari|pada|atau|belum|sudah|dapat|hanya|semua|hapus|halaman|"
    r"menampilkan|catatan|contoh|tambah|masukkan|pilih|simpan|jalankan|daftar|sumber|alasan|"
    r"peringatan|batasan|perangkat|modul|investigasi|keputusan|tampilkan|berhasil|gagal|"
    r"diblokir|diizinkan|ditambahkan|dihapus|mengaktifkan|memintas|terdekat|terverifikasi|"
    r"antrean|kurasi|draf|klaster|sindikat|bukti|persetujuan|manusia|tinjau|kirim|ekspor|"
    r"tangkapan|layar|kemiripan|ambang|latensi|ukuran|uji|periksa|pulihkan|muat|ulang|"
    r"keluar|masuk|aktifkan|nonaktifkan|setujui|tolak|buat|salin|unduh|ringkasan|analisis|"
    r"kelemahan|jaringan|lokal|panduan|langkah|situs|aman|risiko|skor|waktu|baris|cari|"
    r"terkini|terbanyak|seluruh|sebelum|sesudah|disaring|terdeteksi|dianalisis|dipindai|terpantau"
    r")\b",
    re.I,
)


def _find_indonesian_leaks(at: AppTest) -> list[tuple[str, str]]:
    leaks: list[tuple[str, str]] = []
    for attr in ("markdown", "caption", "subheader", "info", "warning", "error", "success", "code"):
        for widget in getattr(at, attr):
            val = str(getattr(widget, "value", "") or "")
            # Whitelist database notes come verbatim from SQLite seed/user entries.
            if "Includes subdomains |" in val or "Exact domain only |" in val:
                continue
            if INDONESIAN_UI_LEAK_RE.search(val):
                leaks.append((attr, val.replace("\n", " ")[:120]))
    for attr in (
        "button",
        "text_input",
        "selectbox",
        "number_input",
        "checkbox",
        "toggle",
        "radio",
        "metric",
        "expander",
        "slider",
    ):
        for widget in getattr(at, attr):
            lbl = str(getattr(widget, "label", "") or "")
            if INDONESIAN_UI_LEAK_RE.search(lbl):
                leaks.append((attr, lbl[:120]))
    return leaks


def test_tr_helper_switches_between_id_and_en() -> None:
    assert tr("Situs dipalang", "Sites Blocked", lang="ID") == "Situs dipalang"
    assert tr("Situs dipalang", "Sites Blocked", lang="EN") == "Sites Blocked"
    assert translate_ui("Manajemen Whitelist", lang="EN") == "Whitelist Management"


def test_dashboard_language_switch_id_and_en_zero_leaks() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "src/dashboard/app.py"), default_timeout=30)
    at.run()
    assert not at.exception
    assert "Live Firewall & Log" in [t.label for t in at.tabs]
    assert "Panduan Router DNS" in [t.label for t in at.tabs]
    assert at.button(key="palang_lang_toggle_btn").label == "Bahasa: ID  ->  EN"

    # Click single toggle button to switch ID -> EN
    at.button(key="palang_lang_toggle_btn").click()
    at.run()
    assert not at.exception
    assert at.session_state["palang_lang"] == "EN"
    assert at.button(key="palang_lang_toggle_btn").label == "Language: EN  ->  ID"
    assert "Live Firewall & Logs" in [t.label for t in at.tabs]
    assert "Router DNS Guide" in [t.label for t in at.tabs]
    metric_labels = [m.label for m in at.metric]
    assert "Total Checked" in metric_labels
    assert "Sites Blocked" in metric_labels
    assert _find_indonesian_leaks(at) == []

    # Switch to Intelligence & Investigation mode in EN and check all 3 Radar sub-views + all 4 tabs
    at.radio(key="palang_work_mode").set_value("Intelijen & Investigasi")
    at.run()
    assert not at.exception
    intel_tabs = [t.label for t in at.tabs]
    assert "Radar, Sandbox & Visual AI" in intel_tabs
    assert "Syndicate Chokepoints" in intel_tabs
    assert "Takedown Drafts" in intel_tabs
    assert "Benchmark, Curation & Demo" in intel_tabs
    assert _find_indonesian_leaks(at) == []

    for sub in ("Playwright Sandbox", "Visual AI (OpenVINO)"):
        at.radio(key="rs_sub_view").set_value(sub)
        at.run()
        assert not at.exception
        assert _find_indonesian_leaks(at) == []

    # Click single toggle button again on Intel mode to switch EN -> ID cleanly
    at.button(key="palang_lang_toggle_btn").click()
    at.run()
    assert not at.exception
    assert at.session_state["palang_lang"] == "ID"
    assert at.button(key="palang_lang_toggle_btn").label == "Bahasa: ID  ->  EN"
