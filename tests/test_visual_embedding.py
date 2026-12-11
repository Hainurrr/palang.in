"""Tests for Fase 4 OpenVINO Visual Embedding & Streamlit 7-tab AppTest."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import torch
from streamlit.testing.v1 import AppTest

from src.ai_models.visual_embedding import (
    LightweightVisualEmbedder,
    VisualEmbeddingClient,
    cosine_similarity,
    find_polymorphic_clusters,
    numpy_embed_batch,
    pairwise_similarity_matrix,
    preprocess_image,
)
from src.radar_sandbox.playwright_sandbox import render_template_screenshot

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_visual_embedder_shape_l2_norm_and_numpy_parity() -> None:
    rng = np.random.default_rng(12)
    x_np = rng.random((3, 3, 128, 128), dtype=np.float32)

    pt_model = LightweightVisualEmbedder(image_size=128, embedding_dim=128, seed=42)
    with torch.no_grad():
        pt_emb = pt_model(torch.from_numpy(x_np)).cpu().numpy()

    np_emb = numpy_embed_batch(x_np, embedding_dim=128, seed=42)
    assert pt_emb.shape == (3, 128)
    assert np_emb.shape == (3, 128)

    norms = np.linalg.norm(pt_emb, axis=1)
    assert np.allclose(norms, 1.0, atol=1e-5)
    assert float(np.max(np.abs(pt_emb - np_emb))) < 1e-4


def test_visual_openvino_ir_fp32_fp16_parity() -> None:
    ov_dir = PROJECT_ROOT / "models/openvino/visual"
    assert (ov_dir / "fp32" / "visual_embedder.xml").exists()
    assert (ov_dir / "fp16" / "visual_embedder.xml").exists()

    rng = np.random.default_rng(99)
    x_np = rng.random((4, 3, 128, 128), dtype=np.float32)

    pt_model = LightweightVisualEmbedder(image_size=128, embedding_dim=128, seed=42)
    with torch.no_grad():
        pt_emb = pt_model(torch.from_numpy(x_np)).cpu().numpy()

    fp32_client = VisualEmbeddingClient(ov_dir=ov_dir, precision="fp32")
    fp16_client = VisualEmbeddingClient(ov_dir=ov_dir, precision="fp16")
    fb_client = VisualEmbeddingClient(ov_dir=ov_dir, force_fallback=True)

    assert fp32_client.backend == "openvino_visual_fp32"
    assert fp16_client.backend == "openvino_visual_fp16"
    assert fb_client.backend == "numpy_fallback"

    ov32, _ = fp32_client.embed_array(x_np)
    ov16, ms16 = fp16_client.embed_array(x_np)
    assert ms16 >= 0.0
    assert float(np.max(np.abs(pt_emb - ov32))) < 1e-4
    assert float(np.max(np.abs(pt_emb - ov16))) < 1e-2

    for i in range(4):
        assert cosine_similarity(pt_emb[i], ov16[i]) > 0.999


def test_polymorphic_similarity_and_benign_separation(tmp_path: Path) -> None:
    shot_a1 = render_template_screenshot(
        "slot_purple_gold", tmp_path / "a1.png", variant=0, headline="SLOT GACOR 1"
    )
    shot_a2 = render_template_screenshot(
        "slot_purple_gold", tmp_path / "a2.png", variant=2, headline="SLOT GACOR 2 POLI"
    )
    shot_benign = render_template_screenshot(
        "benign_white_docs", tmp_path / "docs.png", variant=0, headline="Astro Docs"
    )

    client = VisualEmbeddingClient(ov_dir=PROJECT_ROOT / "models/openvino/visual", precision="fp16")
    embs, _ = client.embed_batch([shot_a1, shot_a2, shot_benign])
    assert preprocess_image(shot_a1).shape == (1, 3, 128, 128)

    sim_poly = cosine_similarity(embs[0], embs[1])
    sim_diff = cosine_similarity(embs[0], embs[2])
    assert sim_poly >= 0.88, f"Expected high polymorphic cosine sim, got {sim_poly}"
    assert sim_diff < 0.70, f"Expected low cross-template cosine sim, got {sim_diff}"
    assert (sim_poly - sim_diff) >= 0.30


def test_find_polymorphic_clusters_logic() -> None:
    embs = np.array(
        [
            [1.0, 0.0, 0.0],
            [0.98, 0.19, 0.0],   # polymorphic with idx 0 (different hash)
            [1.0, 0.0, 0.0],     # identical hash with idx 0 -> cluster yes, polymorphic pair no
            [0.0, 0.0, 1.0],     # unrelated benign
        ],
        dtype=np.float32,
    )
    sim_mat = pairwise_similarity_matrix(embs)
    records = [
        {"domain": "a.pages.dev", "html_sha256": "h1", "is_stealth_domain": False},
        {"domain": "stealth.pages.dev", "html_sha256": "h2", "is_stealth_domain": True},
        {"domain": "mirror.pages.dev", "html_sha256": "h1", "is_stealth_domain": False},
        {"domain": "docs.pages.dev", "html_sha256": "h9", "is_stealth_domain": False},
    ]
    res = find_polymorphic_clusters(records, sim_mat, threshold=0.85)
    assert len(res["visual_clusters"]) == 1
    assert res["visual_clusters"][0]["member_count"] == 3
    assert "stealth.pages.dev" in res["visual_clusters"][0]["stealth_members"]
    assert res["stealth_matched_count"] == 1
    # Pairs (0,1) and (1,2) have different html_sha256; pair (0,2) shares h1
    assert len(res["polymorphic_pairs"]) == 2
    assert all(p["different_html_hash"] for p in res["polymorphic_pairs"])


def test_real_visual_similarity_artifact() -> None:
    vs_path = PROJECT_ROOT / "data/processed/radar_sandbox/visual_similarity_summary.json"
    assert vs_path.exists()
    vs = json.loads(vs_path.read_text(encoding="utf-8"))
    st = vs["stats"]
    assert st["screenshots_embedded"] == 8
    assert st["polymorphic_pairs_detected"] >= 4
    assert st["visual_clusters_detected"] >= 2
    assert st["stealth_domains_matched"] >= 1
    assert st["min_same_template_cosine"] >= 0.90
    assert st["max_judol_vs_benign_cosine"] < 0.50
    assert len(vs["similarity_matrix"]) == 8
    assert all(len(row) == 8 for row in vs["similarity_matrix"])
    assert vs["benchmark"]["results"]


def test_streamlit_dashboard_all_7_tabs_apptest() -> None:
    at = AppTest.from_file(str(PROJECT_ROOT / "src/dashboard/app.py"), default_timeout=30)
    at.run()
    assert not at.exception, f"Streamlit AppTest failed with exceptions: {at.exception}"

    op_tabs = [t.label for t in at.tabs]
    for expected in (
        "Live Firewall & Log",
        "Whitelist (Human-in-the-Loop)",
        "Panduan Router DNS",
    ):
        assert expected in op_tabs, f"Missing expected operational tab: {expected}"

    at.radio(key="palang_work_mode").set_value("Intelijen & Investigasi").run()
    assert not at.exception, f"Intel mode failed: {at.exception}"

    intel_tabs = [t.label for t in at.tabs]
    for expected in (
        "Radar, Sandbox & Visual AI",
        "Syndicate Chokepoints",
        "Takedown Drafts",
        "Benchmark, Kurasi & Demo",
    ):
        assert expected in intel_tabs, f"Missing expected intel tab: {expected}"

    # Default sub-view: CertStream Radar
    cs_text = "\n".join([*(m.value for m in at.markdown), *(s.value for s in at.subheader)])
    assert "Radar CertStream, Playwright Sandbox & Visual AI OpenVINO" in cs_text
    assert "Antrean Domain Prioritas ke Playwright Sandbox" in cs_text
    charts_count = len(at.get("plotly_chart"))

    # Switch to Playwright Sandbox sub-view
    at.radio(key="rs_sub_view").set_value("Playwright Sandbox").run()
    assert not at.exception, f"Playwright Sandbox view failed: {at.exception}"
    sb_labels = [sb.label for sb in at.selectbox]
    assert "Inspeksi Hasil Sandbox Domain" in sb_labels

    # Switch to Visual AI sub-view
    at.radio(key="rs_sub_view").set_value("Visual AI (OpenVINO)").run()
    assert not at.exception, f"Visual AI view failed: {at.exception}"
    vis_text = "\n".join([*(m.value for m in at.markdown), *(s.value for s in at.subheader)])
    assert "Komparator Screenshot Polimorfik Side-by-Side" in vis_text
    assert "Klaster Visual Polimorfik Terdeteksi" in vis_text
    assert (charts_count + len(at.get("plotly_chart"))) >= 6
