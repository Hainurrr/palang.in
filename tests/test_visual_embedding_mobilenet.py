"""Dedicated D2 tests for MobileNetV3-Small visual backbone & OpenVINO IR (FP32/FP16/INT8)."""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pytest
import torch

from src.ai_models.visual_embedding import (
    DEFAULT_EMBEDDING_DIM,
    DEFAULT_IMAGE_SIZE,
    DEFAULT_MOBILENET_IMAGE_SIZE,
    MOBILENET_V3_SMALL_FEATURE_DIM,
    MobileNetV3SmallEmbedder,
    VisualEmbeddingClient,
    build_visual_embedder,
    cosine_similarity,
    export_visual_embedder,
    numpy_embed_batch,
    preprocess_image,
)
from src.radar_sandbox.playwright_sandbox import render_template_screenshot

PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = PROJECT_ROOT / "config/settings.yaml"
MOBILENET_OV_DIR = PROJECT_ROOT / "models/openvino/visual_mobilenet_v3_small"
LIGHTWEIGHT_OV_DIR = PROJECT_ROOT / "models/openvino/visual"
MOBILENET_SUMMARY_JSON = (
    PROJECT_ROOT / "data/processed/radar_sandbox/visual_similarity_mobilenet_summary.json"
)


def test_mobilenet_v3_small_embedder_shape_l2_norm_and_validation() -> None:
    rng = np.random.default_rng(21)
    x_np = rng.random((2, 3, DEFAULT_MOBILENET_IMAGE_SIZE, DEFAULT_MOBILENET_IMAGE_SIZE), dtype=np.float32)
    x_t = torch.from_numpy(x_np)

    model_128 = MobileNetV3SmallEmbedder(
        image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim=DEFAULT_EMBEDDING_DIM,
        pretrained=True,
        seed=42,
    )
    with torch.no_grad():
        emb_a = model_128(x_t).cpu().numpy()
        emb_b = model_128(x_t).cpu().numpy()

    assert emb_a.shape == (2, DEFAULT_EMBEDDING_DIM)
    assert np.allclose(np.linalg.norm(emb_a, axis=1), 1.0, atol=1e-5)
    assert np.allclose(emb_a, emb_b, atol=1e-6)

    # Full 576-D pooled mode (no orthogonal projection)
    model_576 = build_visual_embedder(
        backbone="mobilenet_v3_small",
        image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim=MOBILENET_V3_SMALL_FEATURE_DIM,
        pretrained=False,
        seed=42,
    )
    with torch.no_grad():
        emb_576 = model_576(x_t).cpu().numpy()
    assert emb_576.shape == (2, MOBILENET_V3_SMALL_FEATURE_DIM)
    assert np.allclose(np.linalg.norm(emb_576, axis=1), 1.0, atol=1e-5)

    with pytest.raises(ValueError):
        build_visual_embedder(backbone="unknown_backbone")
    with pytest.raises(ValueError):
        MobileNetV3SmallEmbedder(image_size=100, pretrained=False)
    with pytest.raises(ValueError):
        MobileNetV3SmallEmbedder(embedding_dim=MOBILENET_V3_SMALL_FEATURE_DIM + 1, pretrained=False)


def test_mobilenet_v3_small_openvino_ir_fp32_fp16_int8_parity() -> None:
    assert (MOBILENET_OV_DIR / "fp32" / "visual_embedder.xml").exists()
    assert (MOBILENET_OV_DIR / "fp16" / "visual_embedder.xml").exists()
    assert (MOBILENET_OV_DIR / "int8" / "visual_embedder.xml").exists()
    meta_path = MOBILENET_OV_DIR / "metadata.json"
    assert meta_path.exists()
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    assert meta["backbone"] == "mobilenet_v3_small"
    assert meta["architecture"] == "MobileNetV3SmallEmbedder"
    assert meta["int8_status"] == "exported"

    shot_dir = PROJECT_ROOT / "data/processed/radar_sandbox/screenshots"
    pngs = sorted(shot_dir.glob("*.png"))[:4]
    assert len(pngs) == 4
    x_np = np.concatenate([preprocess_image(p, size=DEFAULT_MOBILENET_IMAGE_SIZE) for p in pngs], axis=0)

    pt_model = MobileNetV3SmallEmbedder(
        image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim=DEFAULT_EMBEDDING_DIM,
        pretrained=True,
        seed=42,
    )
    with torch.no_grad():
        pt_emb = pt_model(torch.from_numpy(x_np)).cpu().numpy()

    fp32_client = VisualEmbeddingClient(
        ov_dir=MOBILENET_OV_DIR,
        precision="fp32",
        image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim=DEFAULT_EMBEDDING_DIM,
        backbone="mobilenet_v3_small",
    )
    fp16_client = VisualEmbeddingClient(
        ov_dir=MOBILENET_OV_DIR,
        precision="fp16",
        image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim=DEFAULT_EMBEDDING_DIM,
        backbone="mobilenet_v3_small",
    )
    int8_client = VisualEmbeddingClient(
        ov_dir=MOBILENET_OV_DIR,
        precision="int8",
        image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
        embedding_dim=DEFAULT_EMBEDDING_DIM,
        backbone="mobilenet_v3_small",
    )

    assert fp32_client.backend == "openvino_visual_mobilenet_v3_small_fp32"
    assert fp16_client.backend == "openvino_visual_mobilenet_v3_small_fp16"
    assert int8_client.backend == "openvino_visual_mobilenet_v3_small_int8"
    assert not fp32_client.fallback_used
    assert not fp16_client.fallback_used
    assert not int8_client.fallback_used

    ov32, _ = fp32_client.embed_array(x_np)
    ov16, ms16 = fp16_client.embed_array(x_np)
    ov8, ms8 = int8_client.embed_array(x_np)
    assert ms16 >= 0.0 and ms8 >= 0.0

    assert float(np.max(np.abs(pt_emb - ov32))) < 1e-4
    assert float(np.max(np.abs(pt_emb - ov16))) < 2e-2
    assert np.allclose(np.linalg.norm(ov8, axis=1), 1.0, atol=5e-2)

    for i in range(len(pngs)):
        assert cosine_similarity(pt_emb[i], ov32[i]) > 0.9999
        assert cosine_similarity(pt_emb[i], ov16[i]) > 0.999
        assert cosine_similarity(pt_emb[i], ov8[i]) > 0.92


def test_mobilenet_v3_small_polymorphic_and_benign_separation(tmp_path: Path) -> None:
    shot_a1 = render_template_screenshot(
        "slot_purple_gold", tmp_path / "slot1.png", variant=0, headline="SLOT GACOR 1"
    )
    shot_a2 = render_template_screenshot(
        "slot_purple_gold", tmp_path / "slot2.png", variant=2, headline="SLOT GACOR 2 POLI"
    )
    shot_benign = render_template_screenshot(
        "benign_white_docs", tmp_path / "docs.png", variant=0, headline="Astro Docs"
    )

    for prec in ("fp16", "int8"):
        client = VisualEmbeddingClient(
            ov_dir=MOBILENET_OV_DIR,
            precision=prec,
            image_size=DEFAULT_MOBILENET_IMAGE_SIZE,
            embedding_dim=DEFAULT_EMBEDDING_DIM,
            backbone="mobilenet_v3_small",
        )
        embs, _ = client.embed_batch([shot_a1, shot_a2, shot_benign])
        assert embs.shape == (3, DEFAULT_EMBEDDING_DIM)

        sim_poly = cosine_similarity(embs[0], embs[1])
        sim_diff = cosine_similarity(embs[0], embs[2])
        assert sim_poly >= 0.90, f"[{prec}] Expected high polymorphic cosine sim, got {sim_poly}"
        assert sim_diff < 0.75, f"[{prec}] Expected lower benign cosine sim, got {sim_diff}"
        assert (sim_poly - sim_diff) >= 0.25, f"[{prec}] Insufficient separation margin"


def test_mobilenet_v3_small_from_config_and_deterministic_fallback_hierarchy(tmp_path: Path) -> None:
    # 1. Default from_config uses MobileNetV3-Small FP16 OpenVINO IR
    cfg_client = VisualEmbeddingClient.from_config(config_path=CONFIG_PATH)
    assert cfg_client.backbone == "mobilenet_v3_small"
    assert cfg_client.backend == "openvino_visual_mobilenet_v3_small_fp16"
    assert cfg_client.image_size == DEFAULT_MOBILENET_IMAGE_SIZE
    assert cfg_client.fallback_used is False

    # 2. Explicit backbone="lightweight" still loads deterministic OpenVINO IR cleanly
    lw_client = VisualEmbeddingClient.from_config(config_path=CONFIG_PATH, backbone="lightweight")
    assert lw_client.backbone == "lightweight"
    assert lw_client.backend == "openvino_visual_fp16"
    assert lw_client.image_size == DEFAULT_IMAGE_SIZE
    assert lw_client.fallback_used is False

    # 3. Missing MobileNetV3 IR gracefully falls back to deterministic lightweight OpenVINO IR
    missing_dir = tmp_path / "no_mobilenet_here"
    fb_ov_client = VisualEmbeddingClient(
        ov_dir=missing_dir,
        precision="fp16",
        backbone="mobilenet_v3_small",
        fallback_ov_dir=LIGHTWEIGHT_OV_DIR,
    )
    assert fb_ov_client.fallback_used is True
    assert fb_ov_client.backbone == "lightweight"
    assert fb_ov_client.backend == "openvino_visual_fp16"
    assert fb_ov_client.image_size == DEFAULT_IMAGE_SIZE
    shot = render_template_screenshot("benign_white_docs", tmp_path / "fb.png", variant=0, headline="Docs")
    vec_fb_ov, _ = fb_ov_client.embed_image(shot)
    assert vec_fb_ov.shape == (DEFAULT_EMBEDDING_DIM,)
    assert np.isclose(np.linalg.norm(vec_fb_ov), 1.0, atol=1e-3)

    # 4. Missing both IRs (or force_fallback=True) falls back to pure-NumPy deterministic embedder
    fb_np_client = VisualEmbeddingClient(
        ov_dir=missing_dir,
        precision="fp16",
        backbone="mobilenet_v3_small",
        fallback_ov_dir=tmp_path / "also_missing",
    )
    assert fb_np_client.fallback_used is True
    assert fb_np_client.backend == "numpy_fallback"
    x_arr = preprocess_image(shot, size=fb_np_client.image_size)
    emb_client, _ = fb_np_client.embed_array(x_arr)
    emb_ref = numpy_embed_batch(x_arr, embedding_dim=DEFAULT_EMBEDDING_DIM, seed=42)
    assert float(np.max(np.abs(emb_client - emb_ref))) < 1e-6


def test_mobilenet_v3_small_summary_artifact_and_tmp_export(tmp_path: Path) -> None:
    assert MOBILENET_SUMMARY_JSON.exists()
    summary = json.loads(MOBILENET_SUMMARY_JSON.read_text(encoding="utf-8"))
    assert summary["backbone"] == "mobilenet_v3_small"
    assert summary["backend"] == "openvino_visual_mobilenet_v3_small_fp16"
    assert summary["fallback_used"] is False

    st = summary["stats"]
    assert st["screenshots_embedded"] == 8
    assert st["polymorphic_pairs_detected"] >= 6
    assert st["visual_clusters_detected"] == 2
    assert st["stealth_domains_matched"] >= 1
    assert st["min_same_template_cosine"] >= 0.90
    assert st["max_judol_vs_benign_cosine"] < 0.75

    bench_backends = {r["backend"] for r in summary["benchmark"]["results"]}
    assert {"pytorch_cpu", "openvino_fp32", "openvino_fp16", "openvino_int8", "numpy_fallback"}.issubset(
        bench_backends
    )

    # Verify clean isolated export pipeline in tmp_path (offline-safe pretrained=False)
    tmp_meta = export_visual_embedder(
        onnx_path=tmp_path / "mbv3_tmp.onnx",
        ov_dir=tmp_path / "ov_mbv3",
        image_size=128,
        embedding_dim=64,
        backbone="mobilenet_v3_small",
        pretrained=False,
        enable_int8=False,
    )
    assert tmp_meta["backbone"] == "mobilenet_v3_small"
    assert tmp_meta["int8_status"] == "disabled"
    assert tmp_meta["artifacts"]["fp32"]["min_cosine_parity"] > 0.9999
    assert tmp_meta["artifacts"]["fp16"]["min_cosine_parity"] > 0.999
