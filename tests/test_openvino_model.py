"""Unit and integration tests for PALANG.IN CharCNN & Intel OpenVINO IR."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
import torch

from src.ai_models.openvino_env import ensure_openvino  # isort:skip

ov = ensure_openvino()

from src.ai_models.char_cnn import (
    DEFAULT_ALPHABET,
    DEFAULT_MAX_LEN,
    PAD_IDX,
    UNK_IDX,
    CharCNN,
    CharCNNConfig,
    CharCNNProbWrapper,
    build_char_vocab,
    encode_batch,
    encode_domain,
    load_pytorch_checkpoint,
)
from src.ai_models.export_openvino import export_onnx_model

PROJECT_ROOT = Path(__file__).resolve().parents[1]
HAS_ONNX = importlib.util.find_spec("onnx") is not None
HAS_NNCF = importlib.util.find_spec("nncf") is not None


def test_vocab_and_encoding() -> None:
    vocab = build_char_vocab(DEFAULT_ALPHABET)
    assert vocab["<PAD>"] == PAD_IDX
    assert vocab["<UNK>"] == UNK_IDX
    assert len(vocab) == 2 + len(DEFAULT_ALPHABET)

    arr = encode_domain("https://www.Vite-Docs.pages.dev/guide", max_len=32, char_to_idx=vocab)
    assert arr.shape == (32,)
    assert arr.dtype == np.int64
    assert arr[0] == vocab["v"]
    assert arr[-1] == PAD_IDX

    # Unknown char handling & >max_len prefix+suffix preservation
    long_dom = ("a" * 30) + ("z" * 30) + ".pages.dev"
    encoded_long = encode_domain(long_dom, max_len=24, char_to_idx=vocab)
    assert encoded_long.shape == (24,)
    assert encoded_long[0] == vocab["a"]
    assert encoded_long[-1] == vocab["v"]  # preserves trailing `.pages.dev`

    unknown_enc = encode_domain("abc~def.com", max_len=16, char_to_idx=vocab)
    assert unknown_enc[3] == UNK_IDX

    batch = encode_batch(["google.com", "slotgacor88.pages.dev"], max_len=64, char_to_idx=vocab)
    assert batch.shape == (2, 64)
    assert batch.dtype == np.int64


def test_char_cnn_forward_and_eval_determinism() -> None:
    vocab = build_char_vocab()
    cfg = CharCNNConfig(
        vocab_size=len(vocab),
        max_len=64,
        embed_dim=16,
        kernel_sizes=(3, 5),
        num_filters=16,
        proj_channels=24,
        fc_hidden=16,
        dropout=0.2,
    )
    model = CharCNN(cfg).eval()
    x = torch.from_numpy(encode_batch(["google.com", "slotgacor88.com", "vite.pages.dev", "togel.pages.dev"], max_len=64, char_to_idx=vocab))
    with torch.inference_mode():
        logits = model(x)
        probs_batch = model.predict_proba(x)
        probs_single = model.predict_proba(x[:1])

    assert logits.shape == (4, 1)
    assert probs_batch.shape == (4, 1)
    assert torch.all((probs_batch >= 0.0) & (probs_batch <= 1.0))
    assert torch.allclose(probs_batch[:1], probs_single, atol=1e-6)


def test_tiny_openvino_export_parity(tmp_path: Path) -> None:
    vocab = build_char_vocab()
    cfg = CharCNNConfig(
        vocab_size=len(vocab),
        max_len=32,
        embed_dim=16,
        kernel_sizes=(3, 5),
        num_filters=16,
        proj_channels=24,
        fc_hidden=16,
        dropout=0.0,
    )
    model = CharCNN(cfg).eval()
    wrapper = CharCNNProbWrapper(model).eval()

    x = encode_batch(["google.com", "slot88.pages.dev", "docs.pages.dev"], max_len=32, char_to_idx=vocab)
    with torch.inference_mode():
        pt_probs = wrapper(torch.from_numpy(x)).numpy()

    if HAS_ONNX:
        onnx_path = tmp_path / "tiny.onnx"
        export_onnx_model(wrapper, onnx_path, max_len=32, opset_version=17)
        assert onnx_path.exists()
        ov_model = ov.convert_model(str(onnx_path))
    else:
        ov_model = ov.convert_model(wrapper, example_input=torch.zeros((2, 32), dtype=torch.long))
        ov_model.reshape({0: ov.PartialShape([-1, 32])})

    fp32_xml = tmp_path / "fp32.xml"
    fp16_xml = tmp_path / "fp16.xml"
    ov.save_model(ov_model, str(fp32_xml), compress_to_fp16=False)
    ov.save_model(ov_model, str(fp16_xml), compress_to_fp16=True)

    core = ov.Core()
    fp32_out = core.compile_model(str(fp32_xml), "CPU")(x)[0]
    fp16_out = core.compile_model(str(fp16_xml), "CPU")(x)[0]

    assert np.max(np.abs(pt_probs - fp32_out)) < 1e-4
    assert np.max(np.abs(pt_probs - fp16_out)) < 2e-2


def test_production_artifacts_openvino_inference_and_benchmarks() -> None:
    ckpt_path = PROJECT_ROOT / "models/pytorch/char_cnn_best.pt"
    meta_path = PROJECT_ROOT / "models/openvino/model_metadata.json"
    bm_path = PROJECT_ROOT / "data/processed/benchmark_results.json"

    assert ckpt_path.exists()
    assert meta_path.exists()
    assert bm_path.exists()

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    if HAS_ONNX:
        onnx_path = Path(meta["artifacts"]["onnx"]["path"])
        assert onnx_path.exists()

    pt_model, ckpt = load_pytorch_checkpoint(ckpt_path, device="cpu")
    wrapper = CharCNNProbWrapper(pt_model).eval()
    max_len = int(meta["max_len"])
    vocab = build_char_vocab(meta["alphabet"])

    core = ov.Core()
    precisions = ["fp32", "fp16"]
    if HAS_NNCF and meta.get("int8_status") == "exported":
        precisions.append("int8")

    # Test dynamic batch=1 and batch=16 on CPU using real held-out test.csv domains
    test_df = pd.read_csv(PROJECT_ROOT / "data/processed/test.csv", dtype={"fqdn": str, "stratum": str})
    train_fqdns = set(
        pd.read_csv(PROJECT_ROOT / "data/processed/train.csv", usecols=["fqdn"], dtype=str)["fqdn"]
    )
    val_fqdns = set(
        pd.read_csv(PROJECT_ROOT / "data/processed/val.csv", usecols=["fqdn"], dtype=str)["fqdn"]
    )
    test_fqdns = set(test_df["fqdn"])

    sampled_parts = [
        test_df[test_df["stratum"] == stratum].sort_values("fqdn").sample(n=4, random_state=42)
        for stratum in ("non_pages_neg", "pages_neg", "non_pages_pos", "pages_pos")
    ]
    domains_16 = pd.concat(sampled_parts, ignore_index=True)["fqdn"].tolist()
    assert len(domains_16) == 16
    x16 = encode_batch(domains_16, max_len=max_len, char_to_idx=vocab)
    x1 = x16[:1]
    with torch.inference_mode():
        pt16 = wrapper(torch.from_numpy(x16)).numpy().reshape(-1)

    for prec in precisions:
        xml_path = Path(meta["artifacts"][f"openvino_{prec}"]["xml_path"])
        assert xml_path.exists()
        assert xml_path.with_suffix(".bin").exists()

        compiled = core.compile_model(str(xml_path), "CPU")
        out1 = compiled(x1)[0].reshape(-1)
        out16 = compiled(x16)[0].reshape(-1)

        assert out1.shape == (1,)
        assert out16.shape == (16,)
        assert np.all(np.isfinite(out16))
        assert np.all((out16 >= 0.0) & (out16 <= 1.0))

        max_diff = float(np.max(np.abs(pt16 - out16)))
        mean_diff = float(np.mean(np.abs(pt16 - out16)))
        if prec == "fp32":
            assert max_diff < 1e-4
        elif prec == "fp16":
            assert max_diff < 2e-2
        elif prec == "int8":
            assert max_diff < 0.15
            assert mean_diff < 0.05

        # Directional sanity on real held-out domains: benign avg < judol avg (overall & pages.dev)
        benign_mean = float(np.mean(out16[:8]))
        judol_mean = float(np.mean(out16[8:]))
        assert judol_mean > benign_mean + 0.3, f"{prec} directional fail: {benign_mean} vs {judol_mean}"

        benign_pd = float(np.mean(out16[4:8]))
        judol_pd = float(np.mean(out16[12:16]))
        assert judol_pd > benign_pd + 0.3, f"{prec} pages.dev directional fail: {benign_pd} vs {judol_pd}"

    # Verify benchmark output completeness & held-out sanity probe provenance
    bm = json.loads(bm_path.read_text(encoding="utf-8"))
    for key in ["pytorch_cpu", "openvino_fp32", "openvino_fp16"]:
        assert key in bm["backends"]
    if HAS_NNCF and meta.get("int8_status") == "exported":
        assert "openvino_int8" in bm["backends"]

    for b_name, b_data in bm["backends"].items():
        assert b_data["latency_batch1"]["mean_ms"] > 0
        assert b_data["throughput"]["domains_per_sec"] > 0
        if b_name.startswith("openvino_"):
            assert b_data["throughput"]["async_domains_per_sec"] > 0
        for thr_key in ("metrics_at_0_50", "metrics_at_calibrated"):
            for subset in ("overall", "pages_dev"):
                m = b_data[thr_key][subset]
                for metric_name in ("accuracy", "precision", "recall", "f1", "fpr"):
                    assert metric_name in m

    probe_items = bm["sanity_probe"]["items"]
    assert len(probe_items) == 12
    for item in probe_items:
        dom = item["domain"]
        assert item["split"] == "test"
        assert dom in test_fqdns
        assert dom not in train_fqdns
        assert dom not in val_fqdns

    err_analysis = bm["pages_dev_error_analysis"]
    for req_key in ("fp_count", "fn_count", "false_positives", "false_negatives_lowest"):
        assert req_key in err_analysis
    assert "tranco_error_summary" in bm
    assert "top_10k_fp_count" in bm["tranco_error_summary"]
