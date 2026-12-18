"""Offline, human-triggered retraining pipeline from curated HITL feedback.

Consumes `APPROVED_FOR_CURATION` rows from `curated_feedback` (judol_fn -> positive,
benign_fp -> negative), merges them into the existing train split, retrains CharCNN,
exports OpenVINO IR, and only promotes the new artifacts when the regression gate passes.

`curated_feedback.auto_retrain` stays false: this script is always run manually.
"""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.ai_models.export_openvino import run_export
from src.ai_models.train_zero_day import run_training
from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings
from src.dns_firewall.db import FirewallDB

DEFAULT_GATE = {
    "max_fpr": 0.010,
    "min_pages_dev_f1": 0.990,
    "max_institutional_fp": 0,
}


def load_curated_rows(db_path: str | Path) -> list[dict]:
    """Return APPROVED_FOR_CURATION rows with usable labels (judol_fn / benign_fp)."""
    db = FirewallDB(db_path)
    rows = db.get_curated_feedback(status="APPROVED_FOR_CURATION")
    usable: list[dict] = []
    for row in rows:
        lbl = str(row.get("feedback_label") or "")
        if lbl not in ("judol_fn", "benign_fp"):
            continue
        if str(row.get("guardrail_flag") or ""):
            continue
        usable.append(row)
    return usable


def build_curated_frame(rows: list[dict]) -> pd.DataFrame:
    """Convert curated rows into the training CSV schema."""
    records = []
    for row in rows:
        lbl = str(row["feedback_label"])
        records.append(
            {
                "fqdn": str(row["domain"]),
                "label": 1 if lbl == "judol_fn" else 0,
                "group_key": str(row["domain"]),
                "source_group": "curated_feedback",
                "stratum": "curated_pos" if lbl == "judol_fn" else "curated_neg",
            }
        )
    return pd.DataFrame(records)


def merge_curated_into_train(train_csv: Path, curated_df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Merge curated rows into train split, dropping duplicates already present."""
    train_df = pd.read_csv(
        train_csv,
        dtype={"fqdn": str, "group_key": str, "source_group": str, "stratum": str},
    )
    existing = set(train_df["fqdn"].astype(str).str.lower())
    fresh = curated_df[~curated_df["fqdn"].str.lower().isin(existing)].copy()
    if fresh.empty:
        return train_df, 0
    merged = pd.concat([train_df, fresh], ignore_index=True)
    return merged, len(fresh)


def evaluate_gate(
    metrics: dict,
    gate: dict | None = None,
) -> tuple[bool, list[str]]:
    """Check regression gate assertions against benchmark-style metrics dict."""
    g = dict(DEFAULT_GATE)
    if gate:
        g.update(gate)
    failures: list[str] = []

    fpr = float(metrics.get("fpr", 1.0))
    if fpr > float(g["max_fpr"]):
        failures.append(f"fpr {fpr:.4f} > {g['max_fpr']:.4f}")

    pd_f1 = float(metrics.get("pages_dev_f1", 0.0))
    if pd_f1 < float(g["min_pages_dev_f1"]):
        failures.append(f"pages_dev_f1 {pd_f1:.4f} < {g['min_pages_dev_f1']:.4f}")

    inst_fp = int(metrics.get("institutional_fp", 0))
    if inst_fp > int(g["max_institutional_fp"]):
        failures.append(f"institutional_fp {inst_fp} > {g['max_institutional_fp']}")

    return (len(failures) == 0), failures


def _backup_artifacts(cfg: dict, backup_dir: Path) -> None:
    paths = cfg["paths"]
    backup_dir.mkdir(parents=True, exist_ok=True)
    for key in ("pytorch_dir", "onnx_dir", "openvino_dir"):
        src = Path(paths[key])
        if src.exists():
            dst = backup_dir / key
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)


def _restore_artifacts(cfg: dict, backup_dir: Path) -> None:
    paths = cfg["paths"]
    for key in ("pytorch_dir", "onnx_dir", "openvino_dir"):
        src = backup_dir / key
        dst = Path(paths[key])
        if src.exists():
            if dst.exists():
                shutil.rmtree(dst)
            shutil.copytree(src, dst)


def _extract_gate_metrics(train_result: dict) -> dict:
    """Pull gate-relevant metrics from training result (best-effort, conservative defaults)."""
    metrics = train_result.get("metrics", {}) if isinstance(train_result, dict) else {}
    test = metrics.get("test", {}) if isinstance(metrics, dict) else {}
    pd_m = metrics.get("test_pages_dev", {}) if isinstance(metrics, dict) else {}
    return {
        "fpr": float(test.get("fpr", 1.0)),
        "pages_dev_f1": float(pd_m.get("f1", 0.0)),
        "institutional_fp": int(metrics.get("institutional_fp", 0)),
    }


def run_retrain(
    config_path: Path = DEFAULT_CONFIG_PATH,
    db_path: str | Path | None = None,
    epochs: int | None = None,
    min_curated_rows: int = 1,
    dry_run: bool = False,
    gate: dict | None = None,
) -> dict:
    """Run curated retraining with regression gate; promote only on pass."""
    cfg = load_settings(config_path)
    paths = cfg["paths"]
    eff_db = Path(db_path or paths.get("db_path", "data/db/palang_in.db"))

    rows = load_curated_rows(eff_db)
    if len(rows) < int(min_curated_rows):
        return {
            "status": "insufficient_curated_rows",
            "curated_rows": len(rows),
            "min_curated_rows": int(min_curated_rows),
        }

    curated_df = build_curated_frame(rows)
    train_csv = Path(paths["train_csv"])
    merged, added = merge_curated_into_train(train_csv, curated_df)

    if dry_run:
        return {
            "status": "dry_run",
            "curated_rows": len(rows),
            "added_to_train": added,
            "train_rows_after": len(merged),
        }

    backup_dir = Path(paths["processed_dir"]) / "retrain_backup"
    _backup_artifacts(cfg, backup_dir)

    original_train = train_csv.read_text(encoding="utf-8")
    try:
        merged.to_csv(train_csv, index=False)
        train_result = run_training(config_path=config_path, epochs=epochs)
        export_result = run_export(config_path=config_path)
    finally:
        train_csv.write_text(original_train, encoding="utf-8")

    metrics = _extract_gate_metrics(train_result)
    passed, failures = evaluate_gate(metrics, gate)
    if not passed:
        _restore_artifacts(cfg, backup_dir)

    report = {
        "status": "promoted" if passed else "rolled_back",
        "curated_rows": len(rows),
        "added_to_train": added,
        "gate_passed": passed,
        "gate_failures": failures,
        "metrics": metrics,
        "train_result": train_result,
        "export_result": export_result,
    }
    report_path = Path(paths["processed_dir"]) / "retrain_report.json"
    report_path.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="PALANG.IN Curated Feedback Retraining")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--db", type=Path, default=None)
    parser.add_argument("--epochs", type=int, default=None)
    parser.add_argument("--min-curated-rows", type=int, default=1)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    report = run_retrain(
        config_path=args.config,
        db_path=args.db,
        epochs=args.epochs,
        min_curated_rows=args.min_curated_rows,
        dry_run=args.dry_run,
    )
    print(json.dumps(report, indent=2, default=str))
    return 0 if report.get("status") in ("dry_run", "promoted", "insufficient_curated_rows") else 1


if __name__ == "__main__":
    raise SystemExit(main())

