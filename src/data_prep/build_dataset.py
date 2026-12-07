"""Build leakage-free train/val/test datasets for PALANG.IN Zero-Day Classifier."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from src.data_prep.fetch_negatives import (
    DEFAULT_CONFIG_PATH,
    is_suspicious_domain,
    is_unambiguous_gambling_or_adult,
    is_valid_hostname,
    load_settings,
    load_tranco_csv,
    normalize_domain,
)

CLOUD_SHARED_SUFFIXES: tuple[str, ...] = (
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "netlify.app",
    "vercel.app",
    "github.io",
    "gitlab.io",
    "blogspot.com",
    "wordpress.com",
    "web.app",
    "firebaseapp.com",
    "b-cdn.net",
    "kinsta.cloud",
    "azurewebsites.net",
    "herokuapp.com",
    "cloudfront.net",
    "onrender.com",
    "fly.dev",
    "railway.app",
    "deno.dev",
    "surge.sh",
    "glitch.me",
    "repl.co",
    "storage.googleapis.com",
    "amazonaws.com",
    "s3.amazonaws.com",
)

MULTI_PART_PUBLIC_SUFFIXES: tuple[str, ...] = (
    "co.id",
    "or.id",
    "ac.id",
    "go.id",
    "web.id",
    "my.id",
    "biz.id",
    "sch.id",
    "mil.id",
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "co.kr",
    "com.br",
    "com.sg",
    "com.my",
    "co.th",
    "com.vn",
    "com.ph",
    "co.tz",
    "co.in",
    "com.cn",
    "com.tw",
    "com.hk",
    "com.tr",
    "com.mx",
    "co.za",
    "co.nz",
    "eu.org",
    "it.com",
    "uk.com",
    "us.com",
    "eu.com",
)

ALL_GROUP_SUFFIXES: tuple[str, ...] = tuple(
    sorted(set(CLOUD_SHARED_SUFFIXES) | set(MULTI_PART_PUBLIC_SUFFIXES), key=len, reverse=True)
)

# Infrastructure/shorteners/major benign domains that occasionally appear via CTA hops
# in scraped positive datasets and must not be labeled malicious.
KNOWN_BENIGN_INFRA: frozenset[str] = frozenset(
    {
        "ln.run",
        "s.id",
        "wa.me",
        "t.co",
        "linktr.ee",
        "cutt.ly",
        "bit.ly",
        "bio.site",
        "linklist.bio",
        "mez.ink",
        "msha.ke",
        "joy.link",
        "magicly.bio",
        "telega.one",
        "gambleaware.org",
        "google.co.id",
        "google.com",
        "cloudflare.com",
        "pages.dev",
        "apkpure.com",
        "uptodown.com",
        "livechatinc.com",
        "kompas.com",
        "mothercare.co.id",
        "mi.co.id",
        "infobel.com",
        "hypestat.com",
    }
)


def _has_cloud_shared_suffix(fqdn: str) -> bool:
    return any(fqdn == suf or fqdn.endswith(f".{suf}") for suf in CLOUD_SHARED_SUFFIXES)


def extract_group_key(fqdn: str) -> str:
    """Compute leak-prevention group key for a normalized domain."""
    norm = normalize_domain(fqdn)
    if not norm:
        return ""
    if norm in CLOUD_SHARED_SUFFIXES or norm in MULTI_PART_PUBLIC_SUFFIXES:
        return norm

    for suffix in ALL_GROUP_SUFFIXES:
        dot_suffix = f".{suffix}"
        if norm.endswith(dot_suffix):
            prefix = norm[: -len(dot_suffix)]
            parent_label = prefix.rsplit(".", 1)[-1]
            return f"{parent_label}.{suffix}"

    labels = norm.split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return norm


def _compute_stratum(label: int, is_pages_dev: int) -> str:
    if is_pages_dev == 1 and label == 1:
        return "pages_pos"
    if is_pages_dev == 1 and label == 0:
        return "pages_neg"
    if is_pages_dev == 0 and label == 1:
        return "non_pages_pos"
    return "non_pages_neg"


def _assign_groups_by_stratum(
    df: pd.DataFrame,
    train_ratio: float,
    val_ratio: float,
    test_ratio: float,
    seed: int,
) -> dict[str, str]:
    """Deterministically assign each unique `group_key` per stratum into train/val/test."""
    total_ratio = train_ratio + val_ratio + test_ratio
    if abs(total_ratio - 1.0) > 1e-6:
        raise ValueError(f"Split ratios must sum to 1.0, got {total_ratio}")

    rng = np.random.default_rng(seed)
    group_to_split: dict[str, str] = {}

    for _, stratum_df in df.groupby("stratum", sort=True):
        group_counts = stratum_df.groupby("group_key", sort=True).size()
        groups = np.array(group_counts.index.tolist(), dtype=object)
        counts = group_counts.to_numpy(dtype=np.int64)

        perm = rng.permutation(len(groups))
        groups = groups[perm]
        counts = counts[perm]

        n_groups = len(groups)
        if n_groups == 1:
            group_to_split[str(groups[0])] = "train"
            continue
        if n_groups == 2:
            group_to_split[str(groups[0])] = "train"
            group_to_split[str(groups[1])] = "test"
            continue

        total_rows = int(counts.sum())
        cum = np.cumsum(counts)
        train_target = total_rows * train_ratio
        val_target = total_rows * (train_ratio + val_ratio)

        # Ensure at least 1 group in each of train, val, and test when n_groups >= 3.
        train_end = int(np.searchsorted(cum, train_target, side="right"))
        train_end = max(1, min(train_end, n_groups - 2))

        val_end = int(np.searchsorted(cum, val_target, side="right"))
        val_end = max(train_end + 1, min(val_end, n_groups - 1))

        for g in groups[:train_end]:
            group_to_split[str(g)] = "train"
        for g in groups[train_end:val_end]:
            group_to_split[str(g)] = "val"
        for g in groups[val_end:]:
            group_to_split[str(g)] = "test"

    return group_to_split


def verify_no_leakage(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
) -> dict[str, bool]:
    """Assert zero fqdn/group_key leakage across splits and between classes."""
    tr_f, va_f, te_f = set(train_df["fqdn"]), set(val_df["fqdn"]), set(test_df["fqdn"])
    tr_g, va_g, te_g = (
        set(train_df["group_key"]),
        set(val_df["group_key"]),
        set(test_df["group_key"]),
    )

    combined = pd.concat([train_df, val_df, test_df], ignore_index=True)
    pos_df = combined[combined["label"] == 1]
    neg_df = combined[combined["label"] == 0]

    checks = {
        "zero_fqdn_overlap_train_val": len(tr_f & va_f) == 0,
        "zero_fqdn_overlap_train_test": len(tr_f & te_f) == 0,
        "zero_fqdn_overlap_val_test": len(va_f & te_f) == 0,
        "zero_group_overlap_train_val": len(tr_g & va_g) == 0,
        "zero_group_overlap_train_test": len(tr_g & te_g) == 0,
        "zero_group_overlap_val_test": len(va_g & te_g) == 0,
        "zero_class_fqdn_conflict": len(set(pos_df["fqdn"]) & set(neg_df["fqdn"])) == 0,
        "zero_class_group_conflict": len(set(pos_df["group_key"]) & set(neg_df["group_key"])) == 0,
    }
    failed = [name for name, ok in checks.items() if not ok]
    if failed:
        raise AssertionError(f"Data leakage detected! Failed checks: {failed}")
    return checks


def build_datasets(
    domains_csv: Path,
    tranco_csv: Path,
    legitimate_pages_dev_csv: Path,
    processed_dir: Path,
    min_positive_score: int = 0,
    tranco_safe_rank_cutoff: int = 10_000,
    filter_tranco_gambling_keywords: bool = True,
    train_ratio: float = 0.70,
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    seed: int = 42,
) -> dict:
    """Merge positives & negatives without leakage and write train/val/test CSVs."""
    processed_dir.mkdir(parents=True, exist_ok=True)

    # 1. Load & clean Tranco first so safe_top_domains are available to filter noisy positives.
    tranco_raw = load_tranco_csv(tranco_csv)
    tranco_raw["fqdn"] = tranco_raw["domain"].astype(str).map(normalize_domain)
    tranco_raw = tranco_raw[tranco_raw["fqdn"].map(is_valid_hostname)].copy()
    tranco_raw["group_key"] = tranco_raw["fqdn"].map(extract_group_key)
    tranco_safe_df = tranco_raw[tranco_raw["rank"] <= tranco_safe_rank_cutoff]
    if filter_tranco_gambling_keywords:
        tranco_safe_df = tranco_safe_df[
            ~tranco_safe_df["fqdn"].map(lambda d: is_unambiguous_gambling_or_adult(d)[0])
        ]
    tranco_safe_domains = set(tranco_safe_df["fqdn"])

    # 2. Load & filter positives (domains.csv).
    pos_raw = pd.read_csv(
        domains_csv,
        usecols=["fqdn", "score"],
        dtype={"fqdn": str},
        low_memory=False,
    )
    pos_raw_count = int(len(pos_raw))
    pos_raw["score"] = pd.to_numeric(pos_raw["score"], errors="coerce").fillna(0)
    pos_raw = pos_raw[pos_raw["score"] >= min_positive_score].copy()
    pos_raw["fqdn"] = pos_raw["fqdn"].astype(str).map(normalize_domain)
    pos_raw = pos_raw[pos_raw["fqdn"].map(is_valid_hostname)].copy()
    pos_raw["group_key"] = pos_raw["fqdn"].map(extract_group_key)

    def _is_noisy_positive(row: pd.Series) -> bool:
        fq = row["fqdn"]
        gk = row["group_key"]
        if fq in KNOWN_BENIGN_INFRA or fq in tranco_safe_domains:
            return True
        if not _has_cloud_shared_suffix(fq):
            if gk in KNOWN_BENIGN_INFRA or gk in tranco_safe_domains:
                return True
        return False

    noisy_mask = pos_raw.apply(_is_noisy_positive, axis=1)
    dropped_noisy_positives = int(noisy_mask.sum())
    pos_clean = pos_raw[~noisy_mask].copy()
    pos_clean = (
        pos_clean.sort_values("score", ascending=False, kind="mergesort")
        .drop_duplicates(subset=["fqdn"], keep="first")
        .copy()
    )
    pos_clean["label"] = 1
    pos_clean["is_pages_dev"] = pos_clean["fqdn"].str.endswith(".pages.dev").astype(int)
    pos_clean["source_group"] = "judol_domains"

    pos_fqdns = set(pos_clean["fqdn"])
    pos_groups = set(pos_clean["group_key"])

    # 3. Filter Tranco negatives against positives & lower-rank gambling leaks.
    tranco_raw_count = int(len(tranco_raw))
    tranco_conflict_mask = tranco_raw["fqdn"].isin(pos_fqdns) | tranco_raw["group_key"].isin(
        pos_groups
    )
    dropped_tranco_overlap = int(tranco_conflict_mask.sum())
    tranco_clean = tranco_raw[~tranco_conflict_mask].copy()

    dropped_tranco_keywords = 0
    if filter_tranco_gambling_keywords:
        top_rank_mask = tranco_clean["rank"] <= tranco_safe_rank_cutoff
        lower_rank_mask = tranco_clean["rank"] > tranco_safe_rank_cutoff
        kw_mask = pd.Series(False, index=tranco_clean.index)
        kw_mask.loc[top_rank_mask] = tranco_clean.loc[top_rank_mask, "fqdn"].map(
            lambda d: is_unambiguous_gambling_or_adult(d)[0]
        )
        kw_mask.loc[lower_rank_mask] = tranco_clean.loc[lower_rank_mask, "fqdn"].map(
            lambda d: is_suspicious_domain(d, strict=False)[0]
            or is_unambiguous_gambling_or_adult(d)[0]
        )
        dropped_tranco_keywords = int(kw_mask.sum())
        tranco_clean = tranco_clean[~kw_mask].copy()

    tranco_clean = tranco_clean.drop_duplicates(subset=["fqdn"], keep="first").copy()
    tranco_clean["label"] = 0
    tranco_clean["is_pages_dev"] = tranco_clean["fqdn"].str.endswith(".pages.dev").astype(int)
    tranco_clean["source_group"] = "tranco"

    # 4. Load & filter legitimate pages.dev negatives.
    pages_raw = pd.read_csv(legitimate_pages_dev_csv, dtype=str, low_memory=False)
    pages_raw_count = int(len(pages_raw))
    pages_raw["fqdn"] = pages_raw["domain"].astype(str).map(normalize_domain)
    pages_raw = pages_raw[
        pages_raw["fqdn"].map(is_valid_hostname)
        & pages_raw["fqdn"].str.endswith(".pages.dev")
        & (pages_raw["fqdn"] != "pages.dev")
    ].copy()
    pages_raw["group_key"] = pages_raw["fqdn"].map(extract_group_key)

    pages_conflict = pages_raw["fqdn"].isin(pos_fqdns) | pages_raw["group_key"].isin(pos_groups)
    pages_suspicious = pages_raw["fqdn"].map(lambda d: is_suspicious_domain(d, strict=False)[0])
    dropped_pages_conflict = int(pages_conflict.sum())
    dropped_pages_suspicious = int((~pages_conflict & pages_suspicious).sum())
    pages_clean = pages_raw[~(pages_conflict | pages_suspicious)].copy()
    pages_clean = pages_clean.drop_duplicates(subset=["fqdn"], keep="first").copy()
    pages_clean["label"] = 0
    pages_clean["is_pages_dev"] = 1
    pages_clean["source_group"] = "legitimate_pages_dev"

    # Combine negatives (give legitimate_pages_dev precedence over Tranco on identical fqdn).
    neg_cols = ["fqdn", "label", "is_pages_dev", "group_key", "source_group"]
    neg_combined = pd.concat(
        [pages_clean[neg_cols], tranco_clean[neg_cols]],
        ignore_index=True,
    ).drop_duplicates(subset=["fqdn"], keep="first")

    all_df = pd.concat([pos_clean[neg_cols], neg_combined[neg_cols]], ignore_index=True)
    all_df["stratum"] = [
        _compute_stratum(lbl, pd_flag)
        for lbl, pd_flag in zip(all_df["label"].tolist(), all_df["is_pages_dev"].tolist())
    ]

    # 5. Deterministic stratified group split.
    group_to_split = _assign_groups_by_stratum(
        all_df,
        train_ratio=train_ratio,
        val_ratio=val_ratio,
        test_ratio=test_ratio,
        seed=seed,
    )
    all_df["split"] = all_df["group_key"].map(group_to_split)

    out_cols = ["fqdn", "label", "is_pages_dev", "group_key", "source_group", "stratum"]
    train_df = (
        all_df[all_df["split"] == "train"][out_cols]
        .sample(frac=1.0, random_state=seed)
        .reset_index(drop=True)
    )
    val_df = (
        all_df[all_df["split"] == "val"][out_cols]
        .sample(frac=1.0, random_state=seed)
        .reset_index(drop=True)
    )
    test_df = (
        all_df[all_df["split"] == "test"][out_cols]
        .sample(frac=1.0, random_state=seed)
        .reset_index(drop=True)
    )
    test_pages_dev_df = test_df[test_df["is_pages_dev"] == 1].reset_index(drop=True)

    leakage_checks = verify_no_leakage(train_df, val_df, test_df)

    train_csv = processed_dir / "train.csv"
    val_csv = processed_dir / "val.csv"
    test_csv = processed_dir / "test.csv"
    test_pages_csv = processed_dir / "test_pages_dev.csv"
    summary_json = processed_dir / "dataset_summary.json"

    train_df.to_csv(train_csv, index=False)
    val_df.to_csv(val_csv, index=False)
    test_df.to_csv(test_csv, index=False)
    test_pages_dev_df.to_csv(test_pages_csv, index=False)

    def _split_stats(split_df: pd.DataFrame) -> dict:
        return {
            "total": int(len(split_df)),
            "positive": int((split_df["label"] == 1).sum()),
            "negative": int((split_df["label"] == 0).sum()),
            "unique_groups": int(split_df["group_key"].nunique()),
            "strata": {k: int(v) for k, v in split_df["stratum"].value_counts().items()},
            "sources": {k: int(v) for k, v in split_df["source_group"].value_counts().items()},
        }

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "seed": seed,
        "ratios": {"train": train_ratio, "val": val_ratio, "test": test_ratio},
        "cleaning": {
            "domains_raw_rows": pos_raw_count,
            "dropped_noisy_positives": dropped_noisy_positives,
            "positives_kept": int(len(pos_clean)),
            "tranco_valid_rows": tranco_raw_count,
            "dropped_tranco_overlap": dropped_tranco_overlap,
            "dropped_tranco_keywords": dropped_tranco_keywords,
            "tranco_kept": int(len(tranco_clean)),
            "pages_dev_raw_rows": pages_raw_count,
            "dropped_pages_dev_overlap": dropped_pages_conflict,
            "dropped_pages_dev_suspicious": dropped_pages_suspicious,
            "pages_dev_neg_kept": int(len(pages_clean)),
        },
        "total_dataset_rows": int(len(all_df)),
        "splits": {
            "train": _split_stats(train_df),
            "val": _split_stats(val_df),
            "test": _split_stats(test_df),
            "test_pages_dev": _split_stats(test_pages_dev_df),
        },
        "leakage_checks": leakage_checks,
        "outputs": {
            "train_csv": str(train_csv),
            "val_csv": str(val_csv),
            "test_csv": str(test_csv),
            "test_pages_dev_csv": str(test_pages_csv),
        },
    }
    summary_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def run_build_dataset(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    """Run dataset build using parameters from `config/settings.yaml`."""
    cfg = load_settings(config_path)
    paths = cfg["paths"]
    dp_cfg = cfg["data_prep"]
    return build_datasets(
        domains_csv=Path(paths["domains_csv"]),
        tranco_csv=Path(paths["tranco_csv"]),
        legitimate_pages_dev_csv=Path(paths["legitimate_pages_dev_csv"]),
        processed_dir=Path(paths["processed_dir"]),
        min_positive_score=int(dp_cfg.get("min_positive_score", 0)),
        tranco_safe_rank_cutoff=int(dp_cfg.get("tranco_safe_rank_cutoff", 10_000)),
        filter_tranco_gambling_keywords=bool(
            dp_cfg.get("filter_tranco_gambling_keywords", True)
        ),
        train_ratio=float(dp_cfg.get("train_ratio", 0.70)),
        val_ratio=float(dp_cfg.get("val_ratio", 0.15)),
        test_ratio=float(dp_cfg.get("test_ratio", 0.15)),
        seed=int(dp_cfg.get("seed", 42)),
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Build leakage-free train/val/test datasets for PALANG.IN."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    args = parser.parse_args()
    summary = run_build_dataset(config_path=args.config)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
