"""Benchmark PyTorch CPU vs Intel OpenVINO IR (FP32, FP16, INT8) on CPU."""

from __future__ import annotations

import argparse
import json
import os
import platform
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import numpy as np
import pandas as pd
import psutil
import torch

from src.ai_models.openvino_env import ensure_openvino  # isort:skip
from src.ai_models.char_cnn import (
    CharCNNProbWrapper,
    build_char_vocab,
    encode_batch,
    load_pytorch_checkpoint,
)
from src.ai_models.train_zero_day import evaluate_subsets, predict_probabilities
from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings, load_tranco_csv


def _load_legit_pages_source_map(legit_pages_csv: Path | None) -> dict[str, str]:
    if not legit_pages_csv or not legit_pages_csv.exists():
        return {}
    df = pd.read_csv(legit_pages_csv, dtype=str)
    if "domain" not in df.columns or "source" not in df.columns:
        return {}
    return dict(zip(df["domain"].astype(str).str.lower(), df["source"].astype(str)))


def select_heldout_sanity_probe(
    test_df: pd.DataFrame,
    tranco_csv: Path | None,
    legit_pages_csv: Path | None,
    seed: int = 42,
    per_group: int = 3,
) -> list[dict]:
    """Select real held-out domains strictly from `test_df` across all 4 strata."""
    probe: list[dict] = []

    tranco_rank_map: dict[str, int] = {}
    if tranco_csv and tranco_csv.exists():
        tr_df = load_tranco_csv(tranco_csv)
        tranco_rank_map = dict(
            zip(tr_df["domain"].astype(str).str.lower(), tr_df["rank"].astype(int))
        )
    legit_source_map = _load_legit_pages_source_map(legit_pages_csv)

    # 1. benign_popular: lowest-rank Tranco domains present in test_df
    non_pages_neg = test_df[test_df["stratum"] == "non_pages_neg"].copy()
    if not non_pages_neg.empty:
        non_pages_neg["_rank"] = non_pages_neg["fqdn"].map(
            lambda d: tranco_rank_map.get(str(d).lower(), 10**9)
        )
        picked = non_pages_neg.sort_values(["_rank", "fqdn"]).head(per_group)
        for _, row in picked.iterrows():
            probe.append(
                {
                    "domain": str(row["fqdn"]),
                    "expected_group": "benign_popular",
                    "source": "tranco",
                    "true_label": int(row["label"]),
                    "split": "test",
                }
            )

    # 2. benign_pages_dev: prefer github_api / hackernews provenance in test_df
    pages_neg = test_df[test_df["stratum"] == "pages_neg"].copy()
    if not pages_neg.empty:
        pages_neg["_orig_src"] = pages_neg["fqdn"].map(
            lambda d: legit_source_map.get(str(d).lower(), "legitimate_pages_dev")
        )
        preferred = pages_neg[pages_neg["_orig_src"].isin(["github_api", "hackernews"])]
        pool = preferred if len(preferred) >= per_group else pages_neg
        pool = pool.sort_values("fqdn")
        picked = pool.sample(n=min(per_group, len(pool)), random_state=seed)
        for _, row in picked.iterrows():
            probe.append(
                {
                    "domain": str(row["fqdn"]),
                    "expected_group": "benign_pages_dev",
                    "source": str(row["_orig_src"]),
                    "true_label": int(row["label"]),
                    "split": "test",
                }
            )

    # 3 & 4. judol_non_pages & judol_pages_dev from held-out test_df
    for stratum, group_name in (
        ("non_pages_pos", "judol_non_pages"),
        ("pages_pos", "judol_pages_dev"),
    ):
        sub = test_df[test_df["stratum"] == stratum].sort_values("fqdn")
        if not sub.empty:
            picked = sub.sample(n=min(per_group, len(sub)), random_state=seed)
            for _, row in picked.iterrows():
                probe.append(
                    {
                        "domain": str(row["fqdn"]),
                        "expected_group": group_name,
                        "source": str(row.get("source_group", "judol_domains")),
                        "true_label": int(row["label"]),
                        "split": "test",
                    }
                )

    return probe


def build_pages_dev_error_analysis(
    test_df: pd.DataFrame,
    probs: np.ndarray,
    legit_source_map: dict[str, str],
    backend_name: str,
    threshold: float,
    max_fn: int = 20,
) -> dict:
    """Summarize false positives and lowest-scoring false negatives on `pages.dev`."""
    work = test_df[["fqdn", "label", "is_pages_dev"]].copy()
    work["risk_score"] = np.asarray(probs, dtype=np.float64).ravel()
    pd_sub = work[work["is_pages_dev"] == 1]

    fp_df = pd_sub[(pd_sub["label"] == 0) & (pd_sub["risk_score"] >= threshold)].sort_values(
        "risk_score", ascending=False
    )
    fn_df = pd_sub[(pd_sub["label"] == 1) & (pd_sub["risk_score"] < threshold)].sort_values(
        "risk_score", ascending=True
    )

    return {
        "backend": backend_name,
        "threshold": float(threshold),
        "total_pos": int((pd_sub["label"] == 1).sum()),
        "total_neg": int((pd_sub["label"] == 0).sum()),
        "fp_count": int(len(fp_df)),
        "fn_count": int(len(fn_df)),
        "false_positives": [
            {
                "domain": str(r["fqdn"]),
                "source": legit_source_map.get(str(r["fqdn"]).lower(), "legitimate_pages_dev"),
                "risk_score": round(float(r["risk_score"]), 6),
            }
            for _, r in fp_df.iterrows()
        ],
        "false_negatives_lowest": [
            {
                "domain": str(r["fqdn"]),
                "risk_score": round(float(r["risk_score"]), 6),
            }
            for _, r in fn_df.head(max_fn).iterrows()
        ],
    }


def _measure_single_latency(
    predict_single_fn: Callable[[np.ndarray], np.ndarray],
    samples: np.ndarray,
    warmup_runs: int,
    latency_runs: int,
) -> dict:
    n = len(samples)
    for i in range(warmup_runs):
        _ = predict_single_fn(samples[i % n : (i % n) + 1])

    latencies_ms: list[float] = []
    for i in range(latency_runs):
        xb = samples[i % n : (i % n) + 1]
        t0 = time.perf_counter_ns()
        _ = predict_single_fn(xb)
        t1 = time.perf_counter_ns()
        latencies_ms.append((t1 - t0) / 1e6)

    arr = np.asarray(latencies_ms, dtype=np.float64)
    mean_ms = float(np.mean(arr))
    return {
        "mean_ms": round(mean_ms, 4),
        "p50_ms": round(float(np.percentile(arr, 50)), 4),
        "p95_ms": round(float(np.percentile(arr, 95)), 4),
        "p99_ms": round(float(np.percentile(arr, 99)), 4),
        "min_ms": round(float(np.min(arr)), 4),
        "qps": round(1000.0 / mean_ms, 2) if mean_ms > 0 else 0.0,
    }


def _measure_batch_throughput(
    predict_batch_fn: Callable[[np.ndarray], np.ndarray],
    x_batch: np.ndarray,
    warmup_runs: int,
    bench_runs: int,
) -> dict:
    for _ in range(warmup_runs):
        _ = predict_batch_fn(x_batch)

    batch_size = int(len(x_batch))
    times_ms: list[float] = []
    for _ in range(bench_runs):
        t0 = time.perf_counter_ns()
        _ = predict_batch_fn(x_batch)
        t1 = time.perf_counter_ns()
        times_ms.append((t1 - t0) / 1e6)

    mean_batch_ms = float(np.mean(times_ms))
    domains_per_sec = (batch_size / (mean_batch_ms / 1000.0)) if mean_batch_ms > 0 else 0.0
    return {
        "batch_size": batch_size,
        "batch_mean_ms": round(mean_batch_ms, 4),
        "domains_per_sec": round(domains_per_sec, 2),
    }


def _measure_async_throughput(
    ov_module: object,
    compiled_tp: object,
    x_batch: np.ndarray,
    warmup_runs: int,
    bench_runs: int,
) -> dict:
    """Measure multi-stream asynchronous CPU throughput via OpenVINO AsyncInferQueue."""
    streams = int(compiled_tp.get_property("OPTIMAL_NUMBER_OF_INFER_REQUESTS"))
    queue = ov_module.AsyncInferQueue(compiled_tp, jobs=streams)
    input_name = compiled_tp.inputs[0].get_any_name()
    n_warmup = max(warmup_runs, streams)
    n_bench = max(bench_runs, streams * 4)

    for _ in range(n_warmup):
        queue.start_async({input_name: x_batch})
    queue.wait_all()

    t0 = time.perf_counter_ns()
    for _ in range(n_bench):
        queue.start_async({input_name: x_batch})
    queue.wait_all()
    t1 = time.perf_counter_ns()

    elapsed_sec = (t1 - t0) / 1e9
    total_domains = int(len(x_batch)) * n_bench
    return {
        "async_domains_per_sec": round(total_domains / elapsed_sec, 2) if elapsed_sec > 0 else 0.0,
        "async_streams": streams,
    }


def _predict_openvino_dataset(
    compiled_model: object,
    x_data: np.ndarray,
    batch_size: int = 1024,
) -> np.ndarray:
    preds: list[np.ndarray] = []
    for start in range(0, len(x_data), batch_size):
        xb = x_data[start : start + batch_size]
        out = compiled_model(xb)[0].reshape(-1)
        preds.append(out.astype(np.float32))
    return np.concatenate(preds, axis=0) if preds else np.empty((0,), dtype=np.float32)


def build_tranco_error_summary(
    test_df: pd.DataFrame,
    probs: np.ndarray,
    tranco_rank_map: dict[str, int],
    backend_name: str,
    threshold: float,
    safe_rank_cutoff: int = 10_000,
    max_top_items: int = 15,
) -> dict:
    """Summarize Tranco false positives on `test_df` with rank context."""
    work = test_df[test_df["source_group"] == "tranco"][["fqdn"]].copy()
    work["risk_score"] = np.asarray(probs, dtype=np.float64).ravel()[work.index]
    work["rank"] = work["fqdn"].map(lambda d: tranco_rank_map.get(str(d).lower(), 10**9))
    fp_df = work[work["risk_score"] >= threshold].sort_values(["rank", "risk_score"])
    top_fp_df = fp_df[fp_df["rank"] <= safe_rank_cutoff]
    return {
        "backend": backend_name,
        "threshold": float(threshold),
        "total_tranco_test": int(len(work)),
        "fp_count": int(len(fp_df)),
        "top_10k_fp_count": int(len(top_fp_df)),
        "top_10k_fps": [
            {
                "rank": int(r["rank"]),
                "domain": str(r["fqdn"]),
                "risk_score": round(float(r["risk_score"]), 6),
            }
            for _, r in top_fp_df.head(max_top_items).iterrows()
        ],
        "lowest_rank_fps": [
            {
                "rank": int(r["rank"]),
                "domain": str(r["fqdn"]),
                "risk_score": round(float(r["risk_score"]), 6),
            }
            for _, r in fp_df.head(max_top_items).iterrows()
        ],
    }


def run_benchmark(
    config_path: Path = DEFAULT_CONFIG_PATH,
    latency_runs: int | None = None,
    batch_runs: int | None = None,
) -> dict:
    """Run full CPU accuracy & latency/throughput benchmark across PyTorch & OpenVINO IR."""
    cfg = load_settings(config_path)
    paths = cfg["paths"]
    ov_cfg = cfg.get("openvino", {})
    bm_cfg = cfg.get("benchmark", {})

    toolkit_dir = str(ov_cfg.get("toolkit_dir", "") or "").strip() or None
    ov = ensure_openvino(toolkit_dir=toolkit_dir)
    ov_core = ov.Core()
    ov_device = str(ov_cfg.get("device", "CPU"))

    warmup_runs = int(bm_cfg.get("warmup_runs", 100))
    n_latency_runs = int(latency_runs if latency_runs is not None else bm_cfg.get("latency_runs", 1000))
    tp_batch_size = int(bm_cfg.get("batch_size", 256))
    tp_warmup = int(bm_cfg.get("batch_warmup", 5))
    n_batch_runs = int(batch_runs if batch_runs is not None else bm_cfg.get("batch_runs", 30))

    ckpt_path = Path(paths["pytorch_dir"]) / "char_cnn_best.pt"
    pt_model, ckpt = load_pytorch_checkpoint(ckpt_path, device="cpu")
    pt_wrapper = CharCNNProbWrapper(pt_model).eval()

    meta_path = Path(paths["openvino_dir"]) / "model_metadata.json"
    metadata = json.loads(meta_path.read_text(encoding="utf-8"))

    alphabet = str(ckpt.get("alphabet", cfg["model"]["alphabet"]))
    max_len = int(ckpt.get("max_len", cfg["model"]["max_len"]))
    char_to_idx = build_char_vocab(alphabet)
    cal_threshold = float(ckpt.get("calibrated_threshold", metadata.get("calibrated_threshold", 0.50)))

    test_df = pd.read_csv(
        paths["test_csv"],
        dtype={"fqdn": str, "group_key": str, "source_group": str, "stratum": str},
    )
    x_test = encode_batch(test_df["fqdn"].tolist(), max_len=max_len, char_to_idx=char_to_idx)
    x_sample_pool = x_test[: min(len(x_test), 2048)]
    x_tp_batch = x_test[: min(len(x_test), tp_batch_size)]

    proc = psutil.Process(os.getpid())
    backends_results: dict[str, dict] = {}

    # 1. PyTorch CPU Baseline
    rss_before = proc.memory_info().rss / (1024 * 1024)
    with torch.inference_mode():
        pt_test_probs = predict_probabilities(pt_model, torch.from_numpy(x_test), device=torch.device("cpu"))

        def _pt_single(xb: np.ndarray) -> np.ndarray:
            return pt_wrapper(torch.from_numpy(xb)).numpy()

        def _pt_batch(xb: np.ndarray) -> np.ndarray:
            return pt_wrapper(torch.from_numpy(xb)).numpy()

        pt_lat = _measure_single_latency(_pt_single, x_sample_pool, warmup_runs, n_latency_runs)
        pt_tp = _measure_batch_throughput(_pt_batch, x_tp_batch, tp_warmup, n_batch_runs)
    rss_after = proc.memory_info().rss / (1024 * 1024)

    backends_results["pytorch_cpu"] = {
        "disk_size_kb": round(ckpt_path.stat().st_size / 1024.0, 2),
        "rss_mb": round(rss_after, 2),
        "rss_delta_mb": round(max(0.0, rss_after - rss_before), 2),
        "latency_batch1": pt_lat,
        "throughput": pt_tp,
        "metrics_at_0_50": evaluate_subsets(test_df, pt_test_probs, threshold=0.50),
        "metrics_at_calibrated": evaluate_subsets(test_df, pt_test_probs, threshold=cal_threshold),
    }

    # 2. OpenVINO IR Backends (FP32, FP16, INT8)
    ir_specs = [
        ("openvino_fp32", metadata["artifacts"]["openvino_fp32"]),
        ("openvino_fp16", metadata["artifacts"]["openvino_fp16"]),
        ("openvino_int8", metadata["artifacts"]["openvino_int8"]),
    ]
    ov_probs_by_backend: dict[str, np.ndarray] = {}

    for backend_name, art_info in ir_specs:
        xml_str = art_info.get("xml_path")
        if not xml_str or not Path(xml_str).exists():
            continue
        xml_path = Path(xml_str)
        rss_before = proc.memory_info().rss / (1024 * 1024)

        compiled_lat = ov_core.compile_model(
            str(xml_path), ov_device, {"PERFORMANCE_HINT": "LATENCY"}
        )
        infer_req = compiled_lat.create_infer_request()
        input_name = compiled_lat.inputs[0].get_any_name()
        output_port = compiled_lat.outputs[0]

        def _ov_single(xb: np.ndarray, req=infer_req, in_name=input_name, out_p=output_port) -> np.ndarray:
            req.infer({in_name: xb})
            return req.get_tensor(out_p).data

        ov_lat = _measure_single_latency(_ov_single, x_sample_pool, warmup_runs, n_latency_runs)

        def _ov_batch(xb: np.ndarray, cm=compiled_lat) -> np.ndarray:
            return cm(xb)[0]

        ov_tp = _measure_batch_throughput(_ov_batch, x_tp_batch, tp_warmup, n_batch_runs)
        compiled_tp = ov_core.compile_model(
            str(xml_path), ov_device, {"PERFORMANCE_HINT": "THROUGHPUT"}
        )
        ov_async_tp = _measure_async_throughput(
            ov, compiled_tp, x_tp_batch, tp_warmup, n_batch_runs
        )
        ov_tp.update(ov_async_tp)

        ov_test_probs = _predict_openvino_dataset(compiled_lat, x_test)
        ov_probs_by_backend[backend_name] = ov_test_probs
        rss_after = proc.memory_info().rss / (1024 * 1024)

        lat_speedup = (
            pt_lat["mean_ms"] / ov_lat["mean_ms"] if ov_lat["mean_ms"] > 0 else 1.0
        )
        tp_speedup = (
            ov_tp["domains_per_sec"] / pt_tp["domains_per_sec"]
            if pt_tp["domains_per_sec"] > 0
            else 1.0
        )
        ov_lat["speedup_vs_pytorch"] = round(lat_speedup, 3)
        ov_tp["speedup_vs_pytorch"] = round(tp_speedup, 3)

        backends_results[backend_name] = {
            "disk_size_kb": art_info.get("size_kb"),
            "rss_mb": round(rss_after, 2),
            "rss_delta_mb": round(max(0.0, rss_after - rss_before), 2),
            "latency_batch1": ov_lat,
            "throughput": ov_tp,
            "metrics_at_0_50": evaluate_subsets(test_df, ov_test_probs, threshold=0.50),
            "metrics_at_calibrated": evaluate_subsets(test_df, ov_test_probs, threshold=cal_threshold),
        }

    # Add explicit fields on PyTorch baseline for uniform schema
    backends_results["pytorch_cpu"]["latency_batch1"]["speedup_vs_pytorch"] = 1.0
    backends_results["pytorch_cpu"]["throughput"]["speedup_vs_pytorch"] = 1.0
    backends_results["pytorch_cpu"]["throughput"]["async_domains_per_sec"] = None
    backends_results["pytorch_cpu"]["throughput"]["async_streams"] = None

    # Sanity probe using real held-out domains from test.csv
    default_prec = str(ov_cfg.get("default_precision", "fp16")).lower()
    probe_backend_key = f"openvino_{default_prec}"
    if probe_backend_key not in backends_results:
        probe_backend_key = "openvino_fp16"
    probe_xml = metadata["artifacts"][probe_backend_key]["xml_path"]
    probe_compiled = ov_core.compile_model(str(probe_xml), ov_device)

    tranco_csv = Path(paths["tranco_csv"]) if paths.get("tranco_csv") else None
    legit_pages_csv = (
        Path(paths["legitimate_pages_dev_csv"]) if paths.get("legitimate_pages_dev_csv") else None
    )
    legit_source_map = _load_legit_pages_source_map(legit_pages_csv)
    probe_specs = select_heldout_sanity_probe(
        test_df=test_df,
        tranco_csv=tranco_csv,
        legit_pages_csv=legit_pages_csv,
        seed=int(cfg.get("data_prep", {}).get("seed", 42)),
        per_group=3,
    )
    probe_domains = [item["domain"] for item in probe_specs]
    x_probe = encode_batch(probe_domains, max_len=max_len, char_to_idx=char_to_idx)
    probe_scores = probe_compiled(x_probe)[0].reshape(-1).tolist()
    probe_records = [
        {
            "domain": spec["domain"],
            "expected_group": spec["expected_group"],
            "source": spec["source"],
            "true_label": spec["true_label"],
            "split": spec["split"],
            "risk_score": round(float(score), 6),
            "blocked_at_0_50": bool(score >= 0.50),
            "blocked_at_calibrated": bool(score >= cal_threshold),
        }
        for spec, score in zip(probe_specs, probe_scores)
    ]

    probe_probs = ov_probs_by_backend.get(probe_backend_key, pt_test_probs)
    pages_dev_errors = build_pages_dev_error_analysis(
        test_df=test_df,
        probs=probe_probs,
        legit_source_map=legit_source_map,
        backend_name=probe_backend_key,
        threshold=cal_threshold,
    )
    tranco_rank_map: dict[str, int] = {}
    if tranco_csv and tranco_csv.exists():
        tr_df = load_tranco_csv(tranco_csv)
        tranco_rank_map = dict(
            zip(tr_df["domain"].astype(str).str.lower(), tr_df["rank"].astype(int))
        )
    tranco_errors = build_tranco_error_summary(
        test_df=test_df,
        probs=probe_probs,
        tranco_rank_map=tranco_rank_map,
        backend_name=probe_backend_key,
        threshold=cal_threshold,
        safe_rank_cutoff=int(cfg.get("data_prep", {}).get("tranco_safe_rank_cutoff", 10_000)),
    )

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "python_version": platform.python_version(),
            "cpu_cores_logical": os.cpu_count(),
            "processor": platform.processor(),
            "openvino_device": ov_device,
            "openvino_version": getattr(ov, "__version__", "unknown"),
        },
        "test_rows": int(len(test_df)),
        "test_pages_dev_rows": int((test_df["is_pages_dev"] == 1).sum()),
        "calibrated_threshold": cal_threshold,
        "backends": backends_results,
        "sanity_probe": {
            "backend": probe_backend_key,
            "split": "test",
            "items": probe_records,
        },
        "pages_dev_error_analysis": pages_dev_errors,
        "tranco_error_summary": tranco_errors,
    }

    bm_json = Path(paths["benchmark_json"])
    bm_csv = Path(paths["benchmark_csv"])
    bm_md = Path(paths["benchmark_md"])
    bm_json.parent.mkdir(parents=True, exist_ok=True)
    bm_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    # Build tidy CSV summary across backends x threshold_mode x subset
    csv_rows: list[dict] = []
    for b_name, b_data in backends_results.items():
        lat = b_data["latency_batch1"]
        tp = b_data["throughput"]
        for thr_mode, m_key in (("default_0.50", "metrics_at_0_50"), ("calibrated", "metrics_at_calibrated")):
            for subset_name, m in b_data[m_key].items():
                if m.get("total", 0) == 0:
                    continue
                csv_rows.append(
                    {
                        "backend": b_name,
                        "threshold_mode": thr_mode,
                        "threshold": m["threshold"],
                        "subset": subset_name,
                        "total": m["total"],
                        "accuracy": m["accuracy"],
                        "precision": m["precision"],
                        "recall": m["recall"],
                        "f1": m["f1"],
                        "fpr": m["fpr"],
                        "roc_auc": m["roc_auc"],
                        "pr_auc": m["pr_auc"],
                        "latency_mean_ms": lat["mean_ms"],
                        "latency_p95_ms": lat["p95_ms"],
                        "qps": lat["qps"],
                        "throughput_domains_per_sec": tp["domains_per_sec"],
                        "async_throughput_domains_per_sec": tp.get("async_domains_per_sec"),
                        "speedup_latency": lat["speedup_vs_pytorch"],
                        "speedup_throughput": tp["speedup_vs_pytorch"],
                        "disk_size_kb": b_data["disk_size_kb"],
                    }
                )
    pd.DataFrame(csv_rows).to_csv(bm_csv, index=False)

    # Generate concise Markdown report
    lines = [
        "# PALANG.IN — Benchmark Report (CPU Inference & Pages.dev Evaluation)",
        "",
        f"- **Generated:** `{summary['generated_at']}`",
        f"- **Device:** `{ov_device}` (Logical Cores: `{summary['environment']['cpu_cores_logical']}`, OpenVINO `{summary['environment']['openvino_version']}`)",
        f"- **Test Set:** `{summary['test_rows']}` domains (`{summary['test_pages_dev_rows']}` `*.pages.dev`)",
        f"- **Calibrated Threshold:** `{cal_threshold:.2f}`",
        "",
        "## 1. Latensi & Throughput CPU",
        "",
        "| Backend | Disk (KB) | Mean Lat (ms) | P95 Lat (ms) | QPS (b=1) | Speedup (Lat) | Sync TP (dom/s) | Speedup (TP) | Async TP (dom/s) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for b_name, b_data in backends_results.items():
        lat = b_data["latency_batch1"]
        tp = b_data["throughput"]
        async_tp_val = tp.get("async_domains_per_sec")
        async_str = f"{async_tp_val:.1f}" if async_tp_val is not None else "-"
        lines.append(
            f"| `{b_name}` | {b_data['disk_size_kb']} | {lat['mean_ms']:.4f} | {lat['p95_ms']:.4f} | "
            f"{lat['qps']:.1f} | {lat['speedup_vs_pytorch']:.2f}x | {tp['domains_per_sec']:.1f} | "
            f"{tp['speedup_vs_pytorch']:.2f}x | {async_str} |"
        )

    lines.extend(
        [
            "",
            f"## 2. Akurasi, Precision, Recall & FPR (Threshold Terkalibrasi `{cal_threshold:.2f}`)",
            "",
            "| Backend | Subset | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for b_name, b_data in backends_results.items():
        for subset_name in ("overall", "pages_dev", "non_pages_dev", "tranco_only"):
            m = b_data["metrics_at_calibrated"].get(subset_name, {})
            if not m or m.get("total", 0) == 0:
                continue
            auc_str = f"{m['roc_auc']:.4f}" if m.get("roc_auc") is not None else "N/A"
            lines.append(
                f"| `{b_name}` | `{subset_name}` | {m['accuracy']:.4f} | {m['precision']:.4f} | "
                f"{m['recall']:.4f} | {m['f1']:.4f} | {m['fpr']:.4f} | {auc_str} |"
            )

    lines.extend(
        [
            "",
            f"## 3. Sanity Probe — Held-Out Test Split ({probe_backend_key})",
            "",
            "| Domain | Group | Source | Label | Risk Score | Blocked (`0.50`) | Blocked (`cal`) |",
            "| :--- | :--- | :--- | :---: | ---: | :---: | :---: |",
        ]
    )
    for item in probe_records:
        lines.append(
            f"| `{item['domain']}` | `{item['expected_group']}` | `{item['source']}` | {item['true_label']} | "
            f"{item['risk_score']:.4f} | {item['blocked_at_0_50']} | {item['blocked_at_calibrated']} |"
        )

    lines.extend(
        [
            "",
            f"## 4. Error Analysis — Subset `pages.dev` ({probe_backend_key}, thr={cal_threshold:.2f})",
            "",
            f"- **False Positives:** `{pages_dev_errors['fp_count']}` / `{pages_dev_errors['total_neg']}`",
            f"- **False Negatives:** `{pages_dev_errors['fn_count']}` / `{pages_dev_errors['total_pos']}`",
            "",
            "### False Positives (`pages.dev` sah terblokir)",
            "",
            "| Domain | Source | Risk Score |",
            "| :--- | :--- | ---: |",
        ]
    )
    if pages_dev_errors["false_positives"]:
        for fp_item in pages_dev_errors["false_positives"]:
            lines.append(
                f"| `{fp_item['domain']}` | `{fp_item['source']}` | {fp_item['risk_score']:.4f} |"
            )
    else:
        lines.append("| *(none)* | - | - |")

    lines.extend(
        [
            "",
            "### False Negatives Terendah (15 skor terendah dari `pages.dev` judol)",
            "",
            "| Domain | Risk Score |",
            "| :--- | ---: |",
        ]
    )
    for fn_item in pages_dev_errors["false_negatives_lowest"][:15]:
        lines.append(f"| `{fn_item['domain']}` | {fn_item['risk_score']:.4f} |")

    bm_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Benchmark PALANG.IN PyTorch vs OpenVINO IR.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--latency-runs", type=int, default=None)
    parser.add_argument("--batch-runs", type=int, default=None)
    args = parser.parse_args()

    res = run_benchmark(
        config_path=args.config,
        latency_runs=args.latency_runs,
        batch_runs=args.batch_runs,
    )
    print(Path(load_settings(args.config)["paths"]["benchmark_md"]).read_text(encoding="utf-8"))
    print("Saved JSON:", load_settings(args.config)["paths"]["benchmark_json"])


if __name__ == "__main__":
    main()
