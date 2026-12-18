"""Lightweight bilingual (ID / EN) helper for the PALANG.IN Streamlit dashboard."""

from __future__ import annotations

from typing import Literal

LangCode = Literal["ID", "EN"]
DEFAULT_LANG: LangCode = "ID"

# Exact UI string translations for headings, expanders, and shared labels.
EN_TRANSLATIONS: dict[str, str] = {
    "Log DNS & Whitelist 1-Klik": "DNS Logs & 1-Click Whitelist",
    "Manajemen Whitelist": "Whitelist Management",
    "Panduan Router DNS Lokal": "Local Router DNS Guide",
    "Benchmark Intel OpenVINO IR vs PyTorch CPU (Fase 1)": "Intel OpenVINO IR vs PyTorch CPU Benchmark (Phase 1)",
    "Pemetaan Titik Cekik Bandar": "Syndicate Chokepoint Mapping",
    "Ranking Top 100 Chokepoints Infrastruktur Bandar": "Top 100 Syndicate Infrastructure Chokepoints",
    "Draf Bukti Siap Tinjau Manusia": "Human-in-the-Loop Takedown Evidence Drafts",
    "Radar CertStream, Playwright Sandbox & Visual AI OpenVINO": "CertStream Radar, Playwright Sandbox & OpenVINO Visual AI",
    "Catat Domain Judol Terverifikasi (Antrean Kurasi HITL)": "Submit Verified Gambling Domain (HITL Curation Queue)",
    "Laporkan Domain Lolos ke Antrean Kurasi HITL": "Report Allowed Domain to HITL Curation Queue",
    "Top 10 Domain Terblokir": "Top 10 Blocked Domains",
    "Audit Kelemahan & Data Drift Eksternal (weakness_audit.json)": "Weakness & External Data Drift Audit (weakness_audit.json)",
    "Kurasi Feedback Offline (Human-in-the-Loop)": "Offline Feedback Curation (Human-in-the-Loop)",
    "Demo Quick Tester & Reset Log": "Demo Quick Tester & Log Reset",
    "Buat Draf Takedown dari Chokepoint Terpilih": "Create Takedown Draft from Selected Chokepoint",
    "Buat Draf Baru dari Top Chokepoints": "Create New Draft from Top Chokepoints",
    "Log Lengkap Event CertStream": "Full CertStream Event Log",
    "### Blocklist Terkonfirmasi Manusia": "### Human-Confirmed Blocklist",
    "### Keputusan Reviewer Manusia": "### Human Reviewer Decision",
    "### Pengiriman Terkontrol & Ekspor Final": "### Controlled Dispatch & Final Export",
    "### Antrean Domain Prioritas ke Playwright Sandbox": "### Priority Domain Queue to Playwright Sandbox",
    "### Komparator Screenshot Polimorfik Side-by-Side": "### Side-by-Side Polymorphic Screenshot Comparator",
    "### Klaster Visual Polimorfik Terdeteksi": "### Detected Polymorphic Visual Clusters",
    # Plotly chart titles and axis labels
    "Distribusi Keputusan DNS": "DNS Decision Distribution",
    "Aktivitas per Menit": "Activity per Minute",
    "Lalu-Lintas *.pages.dev": "*.pages.dev Traffic",
    "Latensi Single-Query CPU (b=1, ms)": "Single-Query CPU Latency (b=1, ms)",
    "Throughput Batch CPU (b=256, dom/s)": "Batch CPU Throughput (b=256, dom/s)",
    "Ukuran Artefak Model pada Disk (KB)": "Model Artifact Disk Size (KB)",
    "Penyusutan LCC Sebelum vs Sesudah Denoising": "LCC Reduction Before vs After Denoising",
    "Pemisahan Klaster Sindikat Bersih": "Clean Syndicate Cluster Separation",
    "Keputusan Radar CertStream (OpenVINO INT8)": "CertStream Radar Decisions (OpenVINO INT8)",
    "Distribusi Skor Risiko Domain CertStream": "CertStream Domain Risk Score Distribution",
    "Jumlah Domain": "Domain Count",
    "Jumlah Klaster": "Cluster Count",
    "Jumlah": "Count",
    "Query": "Queries",
    "Skor Risiko": "Risk Score",
}


def get_lang() -> LangCode:
    """Return active dashboard language ('ID' or 'EN'), defaulting to 'ID'."""
    try:
        import streamlit as st

        val = str(st.session_state.get("palang_lang", DEFAULT_LANG)).upper()
        return "EN" if val == "EN" else "ID"
    except Exception:
        return DEFAULT_LANG


def tr(id_text: str, en_text: str, lang: str | None = None) -> str:
    """Return Indonesian or English string for the active dashboard language."""
    eff = str(lang).upper() if lang is not None else get_lang()
    return en_text if eff == "EN" else id_text


def translate_ui(text: str, lang: str | None = None) -> str:
    """Translate known Indonesian UI strings to English when EN is active."""
    eff = str(lang).upper() if lang is not None else get_lang()
    if eff == "EN":
        return EN_TRANSLATIONS.get(text, text)
    return text
