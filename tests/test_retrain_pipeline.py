"""Tests for the offline curated-feedback retraining pipeline (Fase C)."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from scripts.retrain_from_curated import (
    build_curated_frame,
    evaluate_gate,
    load_curated_rows,
    merge_curated_into_train,
    run_retrain,
)
from src.dns_firewall.db import FirewallDB


def test_evaluate_gate_pass_and_fail() -> None:
    ok_metrics = {"fpr": 0.005, "pages_dev_f1": 0.995, "institutional_fp": 0}
    passed, failures = evaluate_gate(ok_metrics)
    assert passed is True
    assert failures == []

    bad_metrics = {"fpr": 0.02, "pages_dev_f1": 0.95, "institutional_fp": 2}
    passed_bad, failures_bad = evaluate_gate(bad_metrics)
    assert passed_bad is False
    assert len(failures_bad) == 3


def test_load_curated_rows_only_approved_usable(tmp_path: Path) -> None:
    db = FirewallDB(tmp_path / "curated.db")
    db.add_curated_feedback("slotgacor88.pages.dev", "judol_fn", risk_score=0.8)
    db.add_curated_feedback("safe-dev.pages.dev", "benign_fp", risk_score=0.9)
    db.add_curated_feedback("pending-only.com", "judol_fn", risk_score=0.7)
    db.add_curated_feedback("portal.pemda.go.id", "judol_fn", risk_score=0.95)

    db.review_curated_feedback("slotgacor88.pages.dev", approve=True, reviewer="Analis")
    db.review_curated_feedback("safe-dev.pages.dev", approve=True, reviewer="Analis")
    db.review_curated_feedback("portal.pemda.go.id", approve=True, reviewer="Analis")

    rows = load_curated_rows(tmp_path / "curated.db")
    domains = {r["domain"] for r in rows}
    assert "slotgacor88.pages.dev" in domains
    assert "safe-dev.pages.dev" in domains
    assert "pending-only.com" not in domains
    # Institutional guardrail rows are excluded from retraining labels.
    assert "portal.pemda.go.id" not in domains


def test_build_and_merge_curated_frame_dedupes(tmp_path: Path) -> None:
    rows = [
        {"domain": "slotgacor88.pages.dev", "feedback_label": "judol_fn"},
        {"domain": "safe-dev.pages.dev", "feedback_label": "benign_fp"},
    ]
    frame = build_curated_frame(rows)
    assert list(frame["label"]) == [1, 0]
    assert set(frame["stratum"]) == {"curated_pos", "curated_neg"}

    train_csv = tmp_path / "train.csv"
    pd.DataFrame(
        [
            {"fqdn": "slotgacor88.pages.dev", "label": 1, "group_key": "slotgacor88.pages.dev", "source_group": "raw", "stratum": "pos"},
            {"fqdn": "existing.com", "label": 0, "group_key": "existing.com", "source_group": "tranco", "stratum": "neg"},
        ]
    ).to_csv(train_csv, index=False)

    merged, added = merge_curated_into_train(train_csv, frame)
    assert added == 1
    assert len(merged) == 3
    assert "safe-dev.pages.dev" in set(merged["fqdn"])


def test_run_retrain_dry_run_and_insufficient(tmp_path: Path) -> None:
    db_path = tmp_path / "curated.db"
    db = FirewallDB(db_path)
    db.add_curated_feedback("slotgacor88.pages.dev", "judol_fn", risk_score=0.8)
    db.review_curated_feedback("slotgacor88.pages.dev", approve=True, reviewer="Analis")

    # Insufficient rows when threshold is higher than available.
    res_insufficient = run_retrain(db_path=db_path, min_curated_rows=5, dry_run=True)
    assert res_insufficient["status"] == "insufficient_curated_rows"

    # Dry run does not touch artifacts and reports merge counts.
    res_dry = run_retrain(db_path=db_path, min_curated_rows=1, dry_run=True)
    assert res_dry["status"] == "dry_run"
    assert res_dry["curated_rows"] == 1
    assert res_dry["added_to_train"] >= 0
