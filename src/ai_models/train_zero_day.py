"""Training pipeline for PALANG.IN Zero-Day Character-level 1D-CNN."""

from __future__ import annotations

import argparse
import json
import random
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.metrics import average_precision_score, roc_auc_score
from torch.utils.data import DataLoader, TensorDataset

from src.ai_models.char_cnn import (
    DEFAULT_ALPHABET,
    DEFAULT_MAX_LEN,
    CharCNN,
    CharCNNConfig,
    build_char_vocab,
    encode_batch,
    save_vocab,
)
from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings


def set_seed(seed: int) -> None:
    """Fix PRNG seeds for deterministic training."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def resolve_device(requested: str = "auto") -> torch.device:
    """Resolve PyTorch device safely with automatic CPU fallback."""
    if requested != "auto":
        return torch.device(requested)
    if torch.cuda.is_available():
        try:
            probe = torch.zeros(1, device="cuda") + 1
            _ = float(probe.item())
            return torch.device("cuda")
        except Exception:
            pass
    return torch.device("cpu")


def compute_classification_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> dict:
    """Compute binary classification metrics including FPR, FNR, ROC-AUC, and PR-AUC."""
    y_true = np.asarray(y_true, dtype=np.int64).ravel()
    y_prob = np.asarray(y_prob, dtype=np.float64).ravel()
    y_pred = (y_prob >= threshold).astype(np.int64)

    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))

    total = max(len(y_true), 1)
    support_pos = tp + fn
    support_neg = tn + fp

    accuracy = (tp + tn) / total
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / support_pos if support_pos > 0 else 0.0
    f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision + recall) > 0
        else 0.0
    )
    fpr = fp / support_neg if support_neg > 0 else 0.0
    fnr = fn / support_pos if support_pos > 0 else 0.0

    roc_auc: float | None = None
    pr_auc: float | None = None
    if support_pos > 0 and support_neg > 0:
        roc_auc = float(roc_auc_score(y_true, y_prob))
        pr_auc = float(average_precision_score(y_true, y_prob))

    return {
        "threshold": float(threshold),
        "accuracy": round(float(accuracy), 6),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1": round(float(f1), 6),
        "fpr": round(float(fpr), 6),
        "fnr": round(float(fnr), 6),
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "support_pos": int(support_pos),
        "support_neg": int(support_neg),
        "total": int(len(y_true)),
    }


def evaluate_subsets(
    df: pd.DataFrame,
    y_prob: np.ndarray,
    threshold: float = 0.5,
) -> dict:
    """Evaluate predictions across overall, pages.dev, non-pages.dev, and Tranco subsets."""
    y_true = df["label"].to_numpy(dtype=np.int64)
    probs = np.asarray(y_prob, dtype=np.float64).ravel()

    masks = {
        "overall": np.ones(len(df), dtype=bool),
        "pages_dev": (df["is_pages_dev"].to_numpy(dtype=np.int64) == 1),
        "non_pages_dev": (df["is_pages_dev"].to_numpy(dtype=np.int64) == 0),
        "tranco_only": (df["source_group"].astype(str).to_numpy() == "tranco"),
    }
    results: dict[str, dict] = {}
    for name, mask in masks.items():
        if int(mask.sum()) == 0:
            results[name] = {
                "threshold": float(threshold),
                "total": 0,
                "support_pos": 0,
                "support_neg": 0,
            }
        else:
            results[name] = compute_classification_metrics(
                y_true[mask], probs[mask], threshold=threshold
            )
    return results


def compute_stratum_sample_weights(
    train_df: pd.DataFrame,
    pages_dev_neg_weight_cap: float = 10.0,
    pages_dev_neg_boost: float = 1.1,
) -> tuple[np.ndarray, dict[str, float]]:
    """Balance class and pages.dev subgroup weights on the training split only."""
    labels = train_df["label"].to_numpy(dtype=np.int64)
    is_pd = train_df["is_pages_dev"].to_numpy(dtype=np.int64)

    n_non_pages_neg = int(np.sum((is_pd == 0) & (labels == 0)))
    n_non_pages_pos = int(np.sum((is_pd == 0) & (labels == 1)))
    n_pages_neg = int(np.sum((is_pd == 1) & (labels == 0)))
    n_pages_pos = int(np.sum((is_pd == 1) & (labels == 1)))

    w_non_pages_neg = 1.0
    w_non_pages_pos = (
        n_non_pages_neg / max(n_non_pages_pos, 1) if n_non_pages_neg > 0 else 1.0
    )
    w_pages_pos = 1.0
    w_pages_neg = (
        min(
            float(pages_dev_neg_weight_cap),
            (n_pages_pos / max(n_pages_neg, 1)) * float(pages_dev_neg_boost),
        )
        if n_pages_neg > 0
        else 1.0
    )

    weights = np.ones(len(train_df), dtype=np.float32)
    weights[(is_pd == 0) & (labels == 0)] = w_non_pages_neg
    weights[(is_pd == 0) & (labels == 1)] = w_non_pages_pos
    weights[(is_pd == 1) & (labels == 1)] = w_pages_pos
    weights[(is_pd == 1) & (labels == 0)] = w_pages_neg

    mean_w = float(weights.mean()) if len(weights) > 0 else 1.0
    if mean_w > 0:
        weights = (weights / mean_w).astype(np.float32)

    scale = 1.0 / mean_w if mean_w > 0 else 1.0
    weight_map = {
        "non_pages_neg": round(w_non_pages_neg * scale, 4),
        "non_pages_pos": round(w_non_pages_pos * scale, 4),
        "pages_pos": round(w_pages_pos * scale, 4),
        "pages_neg": round(w_pages_neg * scale, 4),
    }
    return weights, weight_map


def calibrate_threshold(
    val_df: pd.DataFrame,
    val_probs: np.ndarray,
    target_tranco_fpr: float = 0.015,
    target_pages_dev_fpr: float = 0.05,
) -> tuple[float, bool]:
    """Select probability threshold maximizing composite F1 under FPR targets."""
    best_constrained_thr = None
    best_constrained_score = -1.0
    best_unconstrained_thr = 0.50
    best_unconstrained_score = -1.0

    for thr in np.round(np.arange(0.10, 0.955, 0.01), 2):
        sub = evaluate_subsets(val_df, val_probs, threshold=float(thr))
        overall_f1 = sub["overall"].get("f1", 0.0)
        pages_f1 = sub["pages_dev"].get("f1", overall_f1)
        composite = 0.5 * overall_f1 + 0.5 * pages_f1

        if composite > best_unconstrained_score:
            best_unconstrained_score = composite
            best_unconstrained_thr = float(thr)

        tranco_ok = sub["tranco_only"].get("fpr", 0.0) <= target_tranco_fpr
        pages_ok = sub["pages_dev"].get("fpr", 0.0) <= target_pages_dev_fpr
        if tranco_ok and pages_ok and composite > best_constrained_score:
            best_constrained_score = composite
            best_constrained_thr = float(thr)

    if best_constrained_thr is not None:
        return best_constrained_thr, True
    return best_unconstrained_thr, False


@torch.inference_mode()
def predict_probabilities(
    model: nn.Module,
    x_tensor: torch.Tensor,
    device: torch.device,
    batch_size: int = 1024,
) -> np.ndarray:
    """Run batched inference with PyTorch model and return flat float32 probabilities."""
    model.eval()
    probs: list[np.ndarray] = []
    n = x_tensor.size(0)
    for start in range(0, n, batch_size):
        xb = x_tensor[start : start + batch_size].to(device, non_blocking=False)
        logits = model(xb).squeeze(1)
        probs.append(torch.sigmoid(logits).detach().cpu().numpy())
    return np.concatenate(probs, axis=0) if probs else np.empty((0,), dtype=np.float32)


def run_training(
    config_path: Path = DEFAULT_CONFIG_PATH,
    epochs: int | None = None,
    batch_size: int | None = None,
    learning_rate: float | None = None,
    device_name: str = "auto",
    max_train_samples: int | None = None,
) -> dict:
    """Train Character-level 1D-CNN, calibrate threshold, and save artifacts."""
    cfg = load_settings(config_path)
    paths = cfg["paths"]
    m_cfg = cfg["model"]
    t_cfg = cfg["training"]

    seed = int(t_cfg.get("seed", 42))
    set_seed(seed)
    device = resolve_device(device_name)

    alphabet = str(m_cfg.get("alphabet", DEFAULT_ALPHABET))
    max_len = int(m_cfg.get("max_len", DEFAULT_MAX_LEN))
    char_to_idx = build_char_vocab(alphabet)

    train_df = pd.read_csv(paths["train_csv"], dtype={"fqdn": str, "group_key": str, "source_group": str, "stratum": str})
    val_df = pd.read_csv(paths["val_csv"], dtype={"fqdn": str, "group_key": str, "source_group": str, "stratum": str})
    test_df = pd.read_csv(paths["test_csv"], dtype={"fqdn": str, "group_key": str, "source_group": str, "stratum": str})

    if max_train_samples is not None and max_train_samples < len(train_df):
        train_df = train_df.sample(n=max_train_samples, random_state=seed).reset_index(drop=True)

    train_weights, weight_map = compute_stratum_sample_weights(
        train_df,
        pages_dev_neg_weight_cap=float(t_cfg.get("pages_dev_neg_weight_cap", 10.0)),
        pages_dev_neg_boost=float(t_cfg.get("pages_dev_neg_boost", 1.1)),
    )

    x_train = torch.from_numpy(encode_batch(train_df["fqdn"].tolist(), max_len, char_to_idx))
    y_train = torch.from_numpy(train_df["label"].to_numpy(dtype=np.float32))
    w_train = torch.from_numpy(train_weights)

    x_val = torch.from_numpy(encode_batch(val_df["fqdn"].tolist(), max_len, char_to_idx))
    x_test = torch.from_numpy(encode_batch(test_df["fqdn"].tolist(), max_len, char_to_idx))

    n_epochs = int(epochs if epochs is not None else t_cfg.get("epochs", 15))
    bs = int(batch_size if batch_size is not None else t_cfg.get("batch_size", 512))
    lr = float(learning_rate if learning_rate is not None else t_cfg.get("learning_rate", 0.0015))
    wd = float(t_cfg.get("weight_decay", 1e-4))
    label_eps = float(t_cfg.get("label_smoothing", 0.01))
    grad_clip = float(t_cfg.get("grad_clip_norm", 1.0))
    patience = int(t_cfg.get("early_stopping_patience", 4))
    num_workers = int(t_cfg.get("num_workers", 0))

    train_loader = DataLoader(
        TensorDataset(x_train, y_train, w_train),
        batch_size=bs,
        shuffle=True,
        num_workers=num_workers,
    )

    model_cfg = CharCNNConfig.from_settings(cfg, vocab_size=len(char_to_idx))
    model = CharCNN(model_cfg).to(device)
    criterion = nn.BCEWithLogitsLoss(reduction="none")
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=wd)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(
        optimizer, T_max=max(n_epochs, 1), eta_min=lr * 0.05
    )

    pytorch_dir = Path(paths["pytorch_dir"])
    pytorch_dir.mkdir(parents=True, exist_ok=True)
    vocab_path = pytorch_dir / "char_vocab.json"
    save_vocab(vocab_path, alphabet=alphabet, max_len=max_len)

    ckpt_path = pytorch_dir / "char_cnn_best.pt"
    history: list[dict] = []
    best_score = -1.0
    best_epoch = 0
    best_state_dict: dict | None = None
    no_improve = 0

    t_start = time.perf_counter()
    for epoch in range(1, n_epochs + 1):
        model.train()
        running_loss = 0.0
        seen_samples = 0

        for xb, yb, wb in train_loader:
            xb = xb.to(device)
            yb = yb.to(device)
            wb = wb.to(device)

            if label_eps > 0.0:
                targets = yb * (1.0 - label_eps) + 0.5 * label_eps
            else:
                targets = yb

            optimizer.zero_grad(set_to_none=True)
            logits = model(xb).squeeze(1)
            loss = (criterion(logits, targets) * wb).mean()
            loss.backward()
            if grad_clip > 0:
                torch.nn.utils.clip_grad_norm_(model.parameters(), grad_clip)
            optimizer.step()

            batch_n = xb.size(0)
            running_loss += float(loss.item()) * batch_n
            seen_samples += batch_n

        scheduler.step()
        train_loss = running_loss / max(seen_samples, 1)

        val_probs = predict_probabilities(model, x_val, device=device)
        val_eval = evaluate_subsets(val_df, val_probs, threshold=0.50)
        overall_f1 = val_eval["overall"].get("f1", 0.0)
        pages_f1 = val_eval["pages_dev"].get("f1", overall_f1)
        composite_f1 = 0.5 * overall_f1 + 0.5 * pages_f1

        epoch_rec = {
            "epoch": epoch,
            "lr": round(float(optimizer.param_groups[0]["lr"]), 8),
            "train_loss": round(train_loss, 6),
            "val_overall_f1": round(overall_f1, 6),
            "val_overall_fpr": val_eval["overall"].get("fpr"),
            "val_pages_dev_f1": round(pages_f1, 6),
            "val_pages_dev_fpr": val_eval["pages_dev"].get("fpr"),
            "val_pages_dev_recall": val_eval["pages_dev"].get("recall"),
            "composite_f1": round(composite_f1, 6),
        }
        history.append(epoch_rec)
        print(
            f"[Epoch {epoch:02d}/{n_epochs:02d}] loss={train_loss:.4f} "
            f"val_f1={overall_f1:.4f} pages_f1={pages_f1:.4f} "
            f"pages_fpr={epoch_rec['val_pages_dev_fpr']} composite={composite_f1:.4f}"
        )

        if composite_f1 > best_score:
            best_score = composite_f1
            best_epoch = epoch
            best_state_dict = {
                k: v.detach().cpu().clone() for k, v in model.state_dict().items()
            }
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= patience:
                print(f"Early stopping triggered at epoch {epoch} (best epoch: {best_epoch}).")
                break

    elapsed_sec = time.perf_counter() - t_start
    if best_state_dict is not None:
        model.load_state_dict(best_state_dict)
    model.to(device)

    val_probs = predict_probabilities(model, x_val, device=device)
    test_probs = predict_probabilities(model, x_test, device=device)

    cal_threshold, met_fpr_targets = calibrate_threshold(
        val_df,
        val_probs,
        target_tranco_fpr=float(t_cfg.get("target_tranco_fpr", 0.015)),
        target_pages_dev_fpr=float(t_cfg.get("target_pages_dev_fpr", 0.05)),
    )

    ckpt_payload = {
        "state_dict": best_state_dict or model.state_dict(),
        "model_config": model_cfg.to_dict(),
        "alphabet": alphabet,
        "max_len": max_len,
        "best_epoch": best_epoch,
        "best_composite_f1": round(best_score, 6),
        "calibrated_threshold": float(cal_threshold),
        "calibrated_met_fpr_targets": bool(met_fpr_targets),
        "sample_weights_by_stratum": weight_map,
        "seed": seed,
    }
    torch.save(ckpt_payload, ckpt_path)

    history_path = pytorch_dir / "training_history.json"
    history_path.write_text(json.dumps(history, indent=2), encoding="utf-8")

    metrics_payload = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "device_used": str(device),
        "param_count": model.count_parameters(),
        "training_seconds": round(elapsed_sec, 2),
        "best_epoch": best_epoch,
        "best_composite_f1": round(best_score, 6),
        "default_threshold": 0.50,
        "calibrated_threshold": float(cal_threshold),
        "calibrated_met_fpr_targets": bool(met_fpr_targets),
        "sample_weights_by_stratum": weight_map,
        "val_at_default_0_50": evaluate_subsets(val_df, val_probs, threshold=0.50),
        "val_at_calibrated": evaluate_subsets(val_df, val_probs, threshold=cal_threshold),
        "test_at_default_0_50": evaluate_subsets(test_df, test_probs, threshold=0.50),
        "test_at_calibrated": evaluate_subsets(test_df, test_probs, threshold=cal_threshold),
        "artifacts": {
            "checkpoint": str(ckpt_path),
            "vocab": str(vocab_path),
            "history": str(history_path),
        },
    }
    metrics_path = pytorch_dir / "training_metrics.json"
    metrics_path.write_text(json.dumps(metrics_payload, indent=2), encoding="utf-8")
    return metrics_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Train PALANG.IN Zero-Day CharCNN.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--epochs", type=int, default=None)
    parser.add_argument("--batch-size", type=int, default=None)
    parser.add_argument("--lr", type=float, default=None)
    parser.add_argument("--device", type=str, default="auto")
    parser.add_argument("--max-train-samples", type=int, default=None)
    args = parser.parse_args()

    summary = run_training(
        config_path=args.config,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.lr,
        device_name=args.device,
        max_train_samples=args.max_train_samples,
    )
    print(json.dumps(summary["test_at_calibrated"], indent=2))


if __name__ == "__main__":
    main()
