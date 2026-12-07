"""Export trained CharCNN to ONNX and Intel OpenVINO IR (FP32, FP16, INT8)."""

from __future__ import annotations

import argparse
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch

from src.ai_models.openvino_env import ensure_openvino  # isort:skip
from src.ai_models.char_cnn import (
    CharCNNProbWrapper,
    build_char_vocab,
    encode_batch,
    load_pytorch_checkpoint,
)
from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings


def _ir_disk_size_kb(xml_path: Path) -> float:
    bin_path = xml_path.with_suffix(".bin")
    total_bytes = 0
    if xml_path.exists():
        total_bytes += xml_path.stat().st_size
    if bin_path.exists():
        total_bytes += bin_path.stat().st_size
    return round(total_bytes / 1024.0, 2)


def _sample_stratified(df: pd.DataFrame, n_samples: int, seed: int = 42) -> pd.DataFrame:
    if len(df) <= n_samples:
        return df.copy().reset_index(drop=True)
    if "stratum" not in df.columns:
        return df.sample(n=n_samples, random_state=seed).reset_index(drop=True)

    counts = df["stratum"].value_counts()
    parts: list[pd.DataFrame] = []
    remaining = n_samples
    strata = sorted(counts.index.tolist())
    for idx, stratum in enumerate(strata):
        sub = df[df["stratum"] == stratum]
        if idx == len(strata) - 1:
            take = min(len(sub), remaining)
        else:
            share = max(1, round(n_samples * (len(sub) / len(df))))
            take = min(len(sub), share, remaining)
        if take > 0:
            parts.append(sub.sample(n=take, random_state=seed + idx))
            remaining -= take
    out = pd.concat(parts, ignore_index=True)
    if len(out) < n_samples:
        rest = df.drop(index=out.index, errors="ignore")
        if len(rest) > 0:
            extra = rest.sample(n=min(len(rest), n_samples - len(out)), random_state=seed)
            out = pd.concat([out, extra], ignore_index=True)
    return out.sample(frac=1.0, random_state=seed).reset_index(drop=True)


def export_onnx_model(
    wrapper: CharCNNProbWrapper,
    onnx_path: Path,
    max_len: int,
    opset_version: int = 17,
) -> Path:
    """Export probability-emitting CharCNN wrapper to ONNX and verify the graph."""
    import onnx

    onnx_path.parent.mkdir(parents=True, exist_ok=True)
    data_sidecar = onnx_path.with_suffix(".onnx.data")
    if data_sidecar.exists():
        data_sidecar.unlink()

    dummy = torch.zeros((2, max_len), dtype=torch.long)
    try:
        batch_dim = torch.export.Dim("batch_size", min=1)
        torch.onnx.export(
            wrapper,
            (dummy,),
            str(onnx_path),
            input_names=["input_ids"],
            output_names=["probabilities"],
            dynamic_shapes={"input_ids": {0: batch_dim}},
            opset_version=max(opset_version, 18),
            dynamo=True,
            external_data=False,
        )
    except Exception:
        torch.onnx.export(
            wrapper,
            (dummy,),
            str(onnx_path),
            input_names=["input_ids"],
            output_names=["probabilities"],
            dynamic_axes={"input_ids": {0: "batch_size"}, "probabilities": {0: "batch_size"}},
            opset_version=opset_version,
            do_constant_folding=True,
            dynamo=False,
        )

    model_proto = onnx.load(str(onnx_path))
    onnx.checker.check_model(model_proto)
    return onnx_path


def _measure_parity(
    ov_core: object,
    xml_path: Path,
    x_sample: np.ndarray,
    pt_probs: np.ndarray,
    device: str = "CPU",
) -> dict:
    compiled = ov_core.compile_model(str(xml_path), device)
    out = compiled(x_sample)[0].reshape(-1)
    diff = np.abs(pt_probs.reshape(-1) - out.astype(np.float64))
    return {
        "max_abs_diff": round(float(np.max(diff)), 7),
        "mean_abs_diff": round(float(np.mean(diff)), 7),
    }


def run_export(
    config_path: Path = DEFAULT_CONFIG_PATH,
    skip_int8: bool = False,
) -> dict:
    """Export trained CharCNN to ONNX and OpenVINO IR (FP32, FP16, INT8)."""
    cfg = load_settings(config_path)
    paths = cfg["paths"]
    ov_cfg = cfg.get("openvino", {})

    toolkit_dir = str(ov_cfg.get("toolkit_dir", "") or "").strip() or None
    ov = ensure_openvino(toolkit_dir=toolkit_dir)
    ov_core = ov.Core()

    ckpt_path = Path(paths["pytorch_dir"]) / "char_cnn_best.pt"
    pt_model, ckpt = load_pytorch_checkpoint(ckpt_path, device="cpu")
    alphabet = str(ckpt.get("alphabet", cfg["model"]["alphabet"]))
    max_len = int(ckpt.get("max_len", cfg["model"]["max_len"]))
    char_to_idx = build_char_vocab(alphabet)

    wrapper = CharCNNProbWrapper(pt_model).eval()
    opset_version = int(ov_cfg.get("opset_version", 17))
    device_name = str(ov_cfg.get("device", "CPU"))

    onnx_path = Path(paths["onnx_dir"]) / "char_cnn.onnx"
    has_onnx = importlib.util.find_spec("onnx") is not None
    onnx_status = "exported"
    if has_onnx:
        export_onnx_model(wrapper, onnx_path, max_len=max_len, opset_version=opset_version)
        ov_model = ov.convert_model(str(onnx_path))
    else:
        onnx_status = "skipped_missing_onnx"
        dummy = torch.zeros((2, max_len), dtype=torch.long)
        ov_model = ov.convert_model(wrapper, example_input=dummy)
        ov_model.reshape({0: ov.PartialShape([-1, max_len])})
        ov_model.inputs[0].set_names({"input_ids"})
        ov_model.outputs[0].set_names({"probabilities"})

    ov_base_dir = Path(paths["openvino_dir"])
    fp32_xml = ov_base_dir / "fp32" / "char_cnn.xml"
    fp16_xml = ov_base_dir / "fp16" / "char_cnn.xml"
    int8_xml = ov_base_dir / "int8" / "char_cnn.xml"
    for p in (fp32_xml, fp16_xml, int8_xml):
        p.parent.mkdir(parents=True, exist_ok=True)

    ov.save_model(ov_model, str(fp32_xml), compress_to_fp16=False)
    ov.save_model(ov_model, str(fp16_xml), compress_to_fp16=True)

    # INT8 Post-Training Quantization via NNCF (using stratified training samples only).
    enable_int8 = bool(ov_cfg.get("enable_int8", True)) and not skip_int8
    has_nncf = importlib.util.find_spec("nncf") is not None
    int8_status = "exported"
    if enable_int8 and has_nncf:
        import nncf

        train_df = pd.read_csv(paths["train_csv"], dtype={"fqdn": str, "stratum": str})
        n_calib = int(ov_cfg.get("int8_calibration_samples", 1024))
        calib_bs = int(ov_cfg.get("int8_batch_size", 64))
        calib_df = _sample_stratified(
            train_df, n_samples=n_calib, seed=int(cfg["training"].get("seed", 42))
        )
        calib_arr = encode_batch(calib_df["fqdn"].tolist(), max_len=max_len, char_to_idx=char_to_idx)
        calib_batches = [
            calib_arr[i : i + calib_bs] for i in range(0, len(calib_arr), calib_bs)
        ]
        input_name = ov_model.inputs[0].get_any_name()
        calib_dataset = nncf.Dataset(
            calib_batches, lambda batch: {input_name: batch}
        )
        scope_cls = getattr(nncf, "Scope", None) or nncf.IgnoredScope
        ov_int8_model = nncf.quantize(
            ov_model,
            calib_dataset,
            preset=nncf.QuantizationPreset.MIXED,
            subset_size=len(calib_batches),
            ignored_scope=scope_cls(types=["Sigmoid"]),
        )
        ov.save_model(ov_int8_model, str(int8_xml), compress_to_fp16=False)
    elif skip_int8 or not bool(ov_cfg.get("enable_int8", True)):
        int8_status = "skipped_by_config_or_flag"
    else:
        int8_status = "skipped_missing_nncf"

    # Numerical parity verification against PyTorch CPU on 128 stratified validation samples.
    val_df = pd.read_csv(paths["val_csv"], dtype={"fqdn": str, "stratum": str})
    parity_df = _sample_stratified(val_df, n_samples=128, seed=42)
    x_parity = encode_batch(parity_df["fqdn"].tolist(), max_len=max_len, char_to_idx=char_to_idx)
    with torch.inference_mode():
        pt_probs = wrapper(torch.from_numpy(x_parity)).numpy().reshape(-1).astype(np.float64)

    parity: dict[str, dict] = {
        "fp32": _measure_parity(ov_core, fp32_xml, x_parity, pt_probs, device=device_name),
        "fp16": _measure_parity(ov_core, fp16_xml, x_parity, pt_probs, device=device_name),
    }
    if int8_status == "exported":
        parity["int8"] = _measure_parity(
            ov_core, int8_xml, x_parity, pt_probs, device=device_name
        )

    versions = {
        "torch": torch.__version__,
        "openvino": getattr(ov, "__version__", "unknown"),
    }
    if has_onnx:
        import onnx

        versions["onnx"] = onnx.__version__
    if has_nncf:
        import nncf

        versions["nncf"] = getattr(nncf, "__version__", "unknown")

    metadata = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "input_name": ov_model.inputs[0].get_any_name(),
        "output_name": ov_model.outputs[0].get_any_name(),
        "output_type": "probability",
        "max_len": max_len,
        "alphabet": alphabet,
        "vocab_size": len(char_to_idx),
        "default_threshold": 0.50,
        "calibrated_threshold": float(ckpt.get("calibrated_threshold", 0.50)),
        "onnx_status": onnx_status,
        "int8_status": int8_status,
        "versions": versions,
        "artifacts": {
            "pytorch_checkpoint": {
                "path": str(ckpt_path),
                "size_kb": round(ckpt_path.stat().st_size / 1024.0, 2),
            },
            "onnx": {
                "path": str(onnx_path) if has_onnx else None,
                "size_kb": round(onnx_path.stat().st_size / 1024.0, 2)
                if has_onnx and onnx_path.exists()
                else None,
            },
            "openvino_fp32": {
                "xml_path": str(fp32_xml),
                "size_kb": _ir_disk_size_kb(fp32_xml),
            },
            "openvino_fp16": {
                "xml_path": str(fp16_xml),
                "size_kb": _ir_disk_size_kb(fp16_xml),
            },
            "openvino_int8": {
                "xml_path": str(int8_xml) if int8_status == "exported" else None,
                "size_kb": _ir_disk_size_kb(int8_xml)
                if int8_status == "exported"
                else None,
            },
        },
        "parity_vs_pytorch_cpu": parity,
    }
    meta_path = ov_base_dir / "model_metadata.json"
    meta_path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export PALANG.IN CharCNN to ONNX & Intel OpenVINO IR."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--skip-int8", action="store_true")
    args = parser.parse_args()

    meta = run_export(config_path=args.config, skip_int8=args.skip_int8)
    print(json.dumps(meta, indent=2))


if __name__ == "__main__":
    main()
