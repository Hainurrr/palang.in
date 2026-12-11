"""Standalone external zero-day evaluation for PALANG.IN on Dorkly-Database snapshots.

Evaluates generalization of the existing Intel OpenVINO INT8 (CharCNN) model on an
external dataset folder (`data/external/dorkly/`) without retraining, without modifying
model weights or thresholds (`0.89` / `0.97`), and without touching `dns_server.py`.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.data_prep.fetch_negatives import (  # noqa: E402
    DEFAULT_CONFIG_PATH,
    is_valid_hostname,
    load_settings,
    normalize_domain,
)
from src.dns_firewall.classifier_client import DomainClassifierClient  # noqa: E402

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset({".csv", ".json", ".jsonl", ".txt"})
SKIP_FILE_STEMS: frozenset[str] = frozenset(
    {
        "snapshot",
        "rejected",
        "candidate_domains",
        "candidates",
        "metadata",
        "readme",
    }
)
DOMAIN_KEYS: tuple[str, ...] = (
    "domain",
    "fqdn",
    "host",
    "hostname",
    "url",
    "site",
    "apex_domain",
)
VERDICT_KEYS: tuple[str, ...] = ("verdict", "label", "status", "is_judol")
POSITIVE_VERDICT_VALUES: frozenset[str] = frozenset(
    {"judol", "gambling", "malicious", "positive", "1", "true", "yes"}
)
MULTI_PART_SUFFIXES: tuple[str, ...] = tuple(
    sorted(
        {
            "pages.dev",
            "go.id",
            "ac.id",
            "mil.id",
            "sch.id",
            "co.id",
            "my.id",
            "web.id",
            "or.id",
            "biz.id",
            "net.id",
            "desa.id",
            "ponpes.id",
            "com.au",
            "co.uk",
            "org.uk",
            "com.br",
            "com.sg",
            "com.my",
            "com.tw",
            "com.vn",
            "com.ph",
            "co.jp",
            "co.th",
            "com.tr",
            "com.mx",
            "com.hk",
            "com.cn",
            "workers.dev",
            "vercel.app",
            "netlify.app",
            "web.app",
            "firebaseapp.com",
            "github.io",
            "blogspot.com",
            "wordpress.com",
            "jimdofree.com",
        },
        key=lambda s: (len(s.split(".")), len(s)),
        reverse=True,
    )
)
SCORE_BINS: tuple[tuple[str, float, float, bool], ...] = (
    ("[0.00, 0.10)", 0.00, 0.10, False),
    ("[0.10, 0.30)", 0.10, 0.30, False),
    ("[0.30, 0.50)", 0.30, 0.50, False),
    ("[0.50, 0.70)", 0.50, 0.70, False),
    ("[0.70, 0.89)", 0.70, 0.89, False),
    ("[0.89, 0.97)", 0.89, 0.97, False),
    ("[0.97, 1.00]", 0.97, 1.00, True),
)
_SPLIT_TOKEN_RE = re.compile(r"[\s,;]+")


def clean_and_normalize_domain(raw: Any) -> str:
    """Normalize a raw domain/URL string and validate RFC-like hostname syntax."""
    if not isinstance(raw, str):
        return ""
    cleaned = raw.strip().strip("\"'<>(),; \t\r\n")
    if not cleaned:
        return ""
    norm = normalize_domain(cleaned)
    if not is_valid_hostname(norm):
        return ""
    return norm


def extract_suffix(domain: str) -> str:
    """Extract multi-part public/platform suffix (e.g. pages.dev, go.id) or 1-level TLD."""
    if not domain or "." not in domain:
        return ""
    for suf in MULTI_PART_SUFFIXES:
        if domain.endswith(f".{suf}"):
            return suf
    return domain.rsplit(".", 1)[-1]


def _extract_domain_from_mapping(row: dict[str, Any]) -> str:
    lower_map = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    for key in DOMAIN_KEYS:
        val = lower_map.get(key)
        if isinstance(val, str) and val.strip():
            return val
    return ""


def _evaluate_record_verdict(row: dict[str, Any]) -> bool:
    """Return True if record has positive verdict or carries no verdict/label column."""
    lower_map = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    has_verdict_col = any(k in lower_map for k in VERDICT_KEYS)
    if not has_verdict_col:
        return True
    for key in VERDICT_KEYS:
        if key not in lower_map:
            continue
        raw_val = lower_map[key]
        if isinstance(raw_val, bool):
            return bool(raw_val)
        val_str = str(raw_val or "").strip().lower()
        if val_str in POSITIVE_VERDICT_VALUES:
            return True
    return False


def _extract_meta_from_mapping(row: dict[str, Any]) -> dict[str, Any]:
    lower_map = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
    meta: dict[str, Any] = {}
    score_val = lower_map.get("score")
    if score_val is None and isinstance(lower_map.get("lexical"), dict):
        score_val = lower_map["lexical"].get("score")
    if score_val not in (None, ""):
        try:
            meta["dorkly_score"] = round(float(score_val), 4)
        except (TypeError, ValueError):
            pass
    status_val = lower_map.get("http_status")
    if status_val not in (None, ""):
        try:
            meta["http_status"] = int(status_val)
        except (TypeError, ValueError):
            pass
    title_val = lower_map.get("title")
    if not title_val and isinstance(lower_map.get("site"), dict):
        title_val = lower_map["site"].get("title")
    if isinstance(title_val, str) and title_val.strip():
        meta["dorkly_title"] = " ".join(title_val.split())[:80]
    return meta


def _iter_csv_records(path: Path) -> Iterable[tuple[str, bool, dict[str, Any]]]:
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        sample_reader = csv.reader(fh)
        header = next(sample_reader, None)
        if not header:
            return
        fh.seek(0)
        if (
            len(header) == 1
            and header[0].strip().lower() not in DOMAIN_KEYS
            and clean_and_normalize_domain(header[0])
        ):
            for row in csv.reader(fh):
                if row:
                    yield row[0], True, {}
            return

        dict_reader = csv.DictReader(fh)
        for row in dict_reader:
            if not row:
                continue
            raw_dom = _extract_domain_from_mapping(row)
            if not raw_dom and dict_reader.fieldnames:
                first_col = dict_reader.fieldnames[0]
                raw_dom = str(row.get(first_col, "") or "")
            is_pos = _evaluate_record_verdict(row)
            meta = _extract_meta_from_mapping(row) if is_pos else {}
            yield raw_dom, is_pos, meta


def _iter_txt_records(path: Path) -> Iterable[tuple[str, bool, dict[str, Any]]]:
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            stripped = stripped.split("#", 1)[0].strip()
            if not stripped:
                continue
            token = _SPLIT_TOKEN_RE.split(stripped, maxsplit=1)[0]
            yield token, True, {}


def _iter_jsonl_records(path: Path) -> Iterable[tuple[str, bool, dict[str, Any]]]:
    with path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            obj = json.loads(stripped)
            if isinstance(obj, str):
                yield obj, True, {}
            elif isinstance(obj, dict):
                is_pos = _evaluate_record_verdict(obj)
                yield (
                    _extract_domain_from_mapping(obj),
                    is_pos,
                    _extract_meta_from_mapping(obj) if is_pos else {},
                )


def _iter_json_records(path: Path) -> Iterable[tuple[str, bool, dict[str, Any]]]:
    payload = json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    items: list[Any]
    if isinstance(payload, list):
        items = payload
    elif isinstance(payload, dict):
        items = []
        for container_key in ("domains", "items", "records", "data", "results"):
            cand = payload.get(container_key)
            if isinstance(cand, list):
                items = cand
                break
    else:
        return

    for obj in items:
        if isinstance(obj, str):
            yield obj, True, {}
        elif isinstance(obj, dict):
            is_pos = _evaluate_record_verdict(obj)
            yield (
                _extract_domain_from_mapping(obj),
                is_pos,
                _extract_meta_from_mapping(obj) if is_pos else {},
            )


def _select_dorkly_source_files(dorkly_dir: Path) -> list[Path]:
    """Select preferred positive dataset files without double-counting redundant dumps."""
    for preferred in ("summary.csv", "judol_domains.txt", "domains.index.json"):
        cand = dorkly_dir / preferred
        if cand.is_file():
            return [cand]

    selected: list[Path] = []
    for entry in sorted(dorkly_dir.iterdir(), key=lambda p: p.name.lower()):
        if not entry.is_file():
            continue
        if entry.suffix.lower() not in SUPPORTED_EXTENSIONS:
            continue
        if entry.stem.lower() in SKIP_FILE_STEMS:
            continue
        selected.append(entry)
    return selected


def load_dorkly_domains(dorkly_dir: str | Path) -> dict[str, Any]:
    """Load, filter, normalize, and deduplicate confirmed judol domains from Dorkly files."""
    base_dir = Path(dorkly_dir)
    if not base_dir.exists() or not base_dir.is_dir():
        return {
            "status": "empty",
            "message": f"Direktori dataset eksternal tidak ditemukan: {base_dir}",
            "dorkly_dir": str(base_dir),
            "domains": [],
            "metadata_by_domain": {},
            "source_files": [],
            "snapshot_metadata": {},
            "raw_records": 0,
            "filtered_out_non_judol": 0,
            "invalid_entries": 0,
            "duplicate_entries": 0,
            "unique_valid_domains": 0,
        }

    snapshot_metadata: dict[str, Any] = {}
    snap_path = base_dir / "snapshot.json"
    if snap_path.is_file():
        try:
            snap_raw = json.loads(snap_path.read_text(encoding="utf-8", errors="replace"))
            if isinstance(snap_raw, dict):
                snapshot_metadata = {
                    k: snap_raw[k]
                    for k in ("schema_version", "generated_at", "totals", "counts")
                    if k in snap_raw
                }
        except Exception:
            snapshot_metadata = {}

    source_files = _select_dorkly_source_files(base_dir)
    if not source_files:
        return {
            "status": "empty",
            "message": (
                f"Tidak ada file dataset yang didukung (.csv/.json/.jsonl/.txt) di {base_dir}."
            ),
            "dorkly_dir": str(base_dir),
            "domains": [],
            "metadata_by_domain": {},
            "source_files": [],
            "snapshot_metadata": snapshot_metadata,
            "raw_records": 0,
            "filtered_out_non_judol": 0,
            "invalid_entries": 0,
            "duplicate_entries": 0,
            "unique_valid_domains": 0,
        }

    raw_records = 0
    filtered_out_non_judol = 0
    invalid_entries = 0
    duplicate_entries = 0
    seen_domains: set[str] = set()
    metadata_by_domain: dict[str, dict[str, Any]] = {}

    for src in source_files:
        ext = src.suffix.lower()
        if ext == ".csv":
            iterator = _iter_csv_records(src)
        elif ext == ".txt":
            iterator = _iter_txt_records(src)
        elif ext == ".jsonl":
            iterator = _iter_jsonl_records(src)
        elif ext == ".json":
            iterator = _iter_json_records(src)
        else:  # pragma: no cover
            continue

        for raw_dom, is_positive, meta in iterator:
            raw_records += 1
            if not is_positive:
                filtered_out_non_judol += 1
                continue
            norm = clean_and_normalize_domain(raw_dom)
            if not norm:
                invalid_entries += 1
                continue
            if norm in seen_domains:
                duplicate_entries += 1
                if meta and norm not in metadata_by_domain:
                    metadata_by_domain[norm] = meta
                continue
            seen_domains.add(norm)
            if meta:
                metadata_by_domain[norm] = meta

    domains = sorted(seen_domains)
    if not domains:
        return {
            "status": "empty",
            "message": (
                f"File ditemukan ({[f.name for f in source_files]}), "
                "namun tidak ada domain valid yang berhasil diekstrak."
            ),
            "dorkly_dir": str(base_dir),
            "domains": [],
            "metadata_by_domain": {},
            "source_files": [f.name for f in source_files],
            "snapshot_metadata": snapshot_metadata,
            "raw_records": raw_records,
            "filtered_out_non_judol": filtered_out_non_judol,
            "invalid_entries": invalid_entries,
            "duplicate_entries": duplicate_entries,
            "unique_valid_domains": 0,
        }

    return {
        "status": "ok",
        "message": f"Loaded {len(domains):,} unique valid domains.",
        "dorkly_dir": str(base_dir),
        "domains": domains,
        "metadata_by_domain": metadata_by_domain,
        "source_files": [f.name for f in source_files],
        "snapshot_metadata": snapshot_metadata,
        "raw_records": raw_records,
        "filtered_out_non_judol": filtered_out_non_judol,
        "invalid_entries": invalid_entries,
        "duplicate_entries": duplicate_entries,
        "unique_valid_domains": len(domains),
    }


def _read_domain_column_from_csv(path: Path) -> set[str]:
    out: set[str] = set()
    if not path.is_file():
        return out
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        fieldnames = reader.fieldnames or []
        target_col = None
        for cand in ("fqdn", "domain", "apex_domain"):
            if cand in fieldnames:
                target_col = cand
                break
        if target_col is None and fieldnames:
            target_col = fieldnames[0]
        if target_col is None:
            return out
        for row in reader:
            raw = row.get(target_col, "")
            norm = normalize_domain(str(raw))
            if norm:
                out.add(norm)
    return out


def _resolve_under_root(project_root: Path, path_like: str | Path) -> Path:
    p = Path(path_like)
    if p.is_absolute():
        return p
    return project_root / p


def load_local_reference_domains(
    project_root: str | Path = PROJECT_ROOT,
    cfg: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Load local train/val/test/raw domain sets for strict zero-day overlap checks."""
    root = Path(project_root)
    paths = (cfg or {}).get("paths", {})
    mapping = {
        "train": _resolve_under_root(root, paths.get("train_csv", "data/processed/train.csv")),
        "val": _resolve_under_root(root, paths.get("val_csv", "data/processed/val.csv")),
        "test": _resolve_under_root(root, paths.get("test_csv", "data/processed/test.csv")),
        "raw_domains": _resolve_under_root(root, paths.get("domains_csv", "data/raw/domains.csv")),
    }

    loaded: dict[str, set[str]] = {}
    loaded_sources: list[str] = []
    for key, fpath in mapping.items():
        domains = _read_domain_column_from_csv(fpath)
        loaded[key] = domains
        if fpath.is_file():
            try:
                loaded_sources.append(str(fpath.relative_to(root)).replace("\\", "/"))
            except ValueError:
                loaded_sources.append(str(fpath))

    train_val = loaded["train"] | loaded["val"]
    all_local = train_val | loaded["test"] | loaded["raw_domains"]
    return {
        "train": loaded["train"],
        "val": loaded["val"],
        "test": loaded["test"],
        "raw_domains": loaded["raw_domains"],
        "train_val": train_val,
        "all_local": all_local,
        "loaded_sources": loaded_sources,
    }


def classify_fn_pattern(
    domain: str,
    risk_score: float,
    threshold: float,
    suffix: str,
    is_protected_suffix: bool,
    whitelisted: bool,
) -> str:
    """Assign an analytical drift bucket to a missed (false-negative) gambling domain."""
    if whitelisted:
        return "whitelisted_seed"
    if is_protected_suffix:
        return "protected_suffix_defaced"
    if risk_score >= max(0.0, float(threshold) - 0.14):
        return "near_threshold_borderline"

    if suffix and domain.endswith(f".{suffix}"):
        prefix = domain[: -(len(suffix) + 1)]
    else:
        prefix = domain.split(".", 1)[0]
    sld = prefix.rsplit(".", 1)[-1] if "." in prefix else prefix
    sld_alnum = sld.replace("-", "")

    if sld_alnum.isdigit():
        return "numeric_only_sld"
    if len(sld) <= 6:
        return "short_label_sld"
    if "-" in prefix:
        return "hyphenated_stealth"
    return "clean_brand_or_generic_stealth"


def _compute_detection_stats(records: list[dict[str, Any]]) -> dict[str, Any]:
    total = len(records)
    detected = sum(1 for r in records if r["blocked"])
    whitelisted = sum(1 for r in records if r["whitelisted"])
    missed = total - detected
    recall = (detected / total) if total > 0 else 0.0
    return {
        "total": total,
        "detected_blocked": detected,
        "missed_allowed": missed,
        "whitelisted": whitelisted,
        "detection_rate_recall": round(recall, 6),
        "detection_rate_pct": round(recall * 100.0, 4),
    }


def _compute_score_distribution(scores: list[float]) -> dict[str, Any]:
    total = len(scores)
    bins_out: list[dict[str, Any]] = []
    for label, lo, hi, inclusive_hi in SCORE_BINS:
        if inclusive_hi:
            cnt = sum(1 for s in scores if lo <= s <= hi)
        else:
            cnt = sum(1 for s in scores if lo <= s < hi)
        bins_out.append(
            {
                "range": label,
                "count": cnt,
                "pct": round((cnt / total) * 100.0, 4) if total > 0 else 0.0,
            }
        )

    if total > 0:
        arr = np.asarray(scores, dtype=np.float64)
        quantiles = {
            "min": round(float(np.min(arr)), 6),
            "p10": round(float(np.percentile(arr, 10)), 6),
            "p25": round(float(np.percentile(arr, 25)), 6),
            "p50": round(float(np.percentile(arr, 50)), 6),
            "p75": round(float(np.percentile(arr, 75)), 6),
            "p90": round(float(np.percentile(arr, 90)), 6),
            "max": round(float(np.max(arr)), 6),
            "mean": round(float(np.mean(arr)), 6),
        }
    else:
        quantiles = {
            k: 0.0 for k in ("min", "p10", "p25", "p50", "p75", "p90", "max", "mean")
        }
    return {"bins": bins_out, "quantiles": quantiles}


def _select_diverse_fn_samples(
    false_negatives: list[dict[str, Any]],
    limit: int = 10,
) -> list[dict[str, Any]]:
    if limit <= 0 or not false_negatives:
        return []

    unseen_fns = [fn for fn in false_negatives if fn["is_strict_unseen"]]
    primary_pool = unseen_fns if len(unseen_fns) >= limit else false_negatives

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in primary_pool:
        grouped[item["pattern_category"]].append(item)

    for cat in grouped:
        if cat == "near_threshold_borderline":
            grouped[cat].sort(key=lambda x: (-x["risk_score"], x["domain"]))
        else:
            grouped[cat].sort(key=lambda x: (x["risk_score"], x["domain"]))

    ordered_cats = sorted(grouped.keys())
    selected: list[dict[str, Any]] = []
    seen_doms: set[str] = set()
    idx = 0

    while len(selected) < limit:
        added_this_round = False
        for cat in ordered_cats:
            bucket = grouped[cat]
            if idx < len(bucket):
                cand = bucket[idx]
                if cand["domain"] not in seen_doms:
                    selected.append(cand)
                    seen_doms.add(cand["domain"])
                    added_this_round = True
                    if len(selected) >= limit:
                        break
        if not added_this_round:
            break
        idx += 1

    return selected


def evaluate_domains(
    domains: list[str],
    classifier: DomainClassifierClient,
    local_refs: dict[str, Any] | None = None,
    metadata_by_domain: dict[str, dict[str, Any]] | None = None,
    fn_sample_limit: int = 10,
    warmup: bool = True,
) -> dict[str, Any]:
    """Run OpenVINO INT8 inference on normalized domains and aggregate hold-out metrics."""
    refs = local_refs or {}
    train_set: set[str] = set(refs.get("train", ()))
    train_val_set: set[str] = set(refs.get("train_val", train_set | set(refs.get("val", ()))))
    all_local_set: set[str] = set(
        refs.get(
            "all_local",
            train_val_set | set(refs.get("test", ())) | set(refs.get("raw_domains", ())),
        )
    )
    loaded_local_sources: list[str] = list(refs.get("loaded_sources", []))
    meta_map = metadata_by_domain or {}
    protected_set = set(getattr(classifier, "protected_suffixes", ()))

    if warmup and domains:
        for sample_dom in domains[: min(10, len(domains))]:
            classifier.classify(sample_dom)
        classifier.cache.clear()

    t_wall_start = time.perf_counter()
    records: list[dict[str, Any]] = []
    inferred_latencies_ms: list[float] = []
    suffix_records: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for dom in domains:
        res = classifier.classify(dom)
        suf = extract_suffix(dom)
        is_prot = suf in protected_set
        is_strict_unseen = dom not in all_local_set
        is_unseen_train_val = dom not in train_val_set
        is_inferred = (not res.cache_hit) and res.reason not in (
            "local_domain",
            "whitelist",
            "whitelist_suffix",
        )
        if is_inferred:
            inferred_latencies_ms.append(float(res.inference_ms))

        rec = {
            "domain": dom,
            "suffix": suf,
            "action": res.action,
            "blocked": bool(res.blocked),
            "whitelisted": bool(res.whitelisted),
            "risk_score": float(res.risk_score),
            "threshold": float(res.threshold),
            "reason": res.reason,
            "is_pages_dev": bool(res.is_pages_dev),
            "is_protected_suffix": is_prot,
            "is_strict_unseen": is_strict_unseen,
            "is_unseen_train_val": is_unseen_train_val,
        }
        records.append(rec)
        suffix_records[suf].append(rec)

    wall_clock_sec = time.perf_counter() - t_wall_start

    total = len(records)
    overlap_train = sum(1 for r in records if r["domain"] in train_set)
    overlap_train_val = sum(1 for r in records if r["domain"] in train_val_set)
    overlap_all = sum(1 for r in records if r["domain"] in all_local_set)
    strict_unseen_records = [r for r in records if r["is_strict_unseen"]]
    unseen_train_val_records = [r for r in records if r["is_unseen_train_val"]]

    dataset_counts = {
        "total_unique_valid": total,
        "overlap_train_count": overlap_train,
        "overlap_train_val_count": overlap_train_val,
        "overlap_all_local_count": overlap_all,
        "overlap_all_local_pct": round((overlap_all / total) * 100.0, 4) if total > 0 else 0.0,
        "strict_unseen_count": len(strict_unseen_records),
        "strict_unseen_pct": (
            round((len(strict_unseen_records) / total) * 100.0, 4) if total > 0 else 0.0
        ),
        "loaded_local_sources": loaded_local_sources,
    }

    overall_metrics = _compute_detection_stats(records)
    strict_unseen_metrics = _compute_detection_stats(strict_unseen_records)
    strict_unseen_metrics["unseen_vs_train_val_metrics"] = _compute_detection_stats(
        unseen_train_val_records
    )

    # Protected suffix metrics (.go.id, .ac.id, .mil.id, .sch.id)
    prot_records = [r for r in records if r["is_protected_suffix"]]
    prot_by_suffix: dict[str, dict[str, Any]] = {}
    for s in sorted(protected_set):
        s_recs = [r for r in prot_records if r["suffix"] == s]
        if s_recs:
            prot_by_suffix[s] = _compute_detection_stats(s_recs)
    protected_suffix_metrics = _compute_detection_stats(prot_records)
    protected_suffix_metrics.update(
        {
            "protected_suffixes": sorted(protected_set),
            "threshold": classifier.protected_suffix_threshold,
            "by_suffix": prot_by_suffix,
        }
    )

    # *.pages.dev metrics
    pd_records = [r for r in records if r["is_pages_dev"]]
    pd_unseen_records = [r for r in pd_records if r["is_strict_unseen"]]
    pages_dev_metrics = _compute_detection_stats(pd_records)
    pages_dev_metrics.update(
        {
            "strict_unseen_total": len(pd_unseen_records),
            "strict_unseen_detected": sum(1 for r in pd_unseen_records if r["blocked"]),
            "strict_unseen_detection_rate_pct": _compute_detection_stats(pd_unseen_records)[
                "detection_rate_pct"
            ],
        }
    )

    # Top 10 suffix breakdown (+ pages.dev if present outside top 10)
    def _build_suffix_row(suf_name: str, recs: list[dict[str, Any]], extra_outside: bool = False) -> dict[str, Any]:
        ov = _compute_detection_stats(recs)
        unseen_recs = [r for r in recs if r["is_strict_unseen"]]
        un = _compute_detection_stats(unseen_recs)
        row = {
            "suffix": suf_name,
            "total": ov["total"],
            "detected_blocked": ov["detected_blocked"],
            "detection_rate_pct": ov["detection_rate_pct"],
            "strict_unseen_total": un["total"],
            "strict_unseen_detected": un["detected_blocked"],
            "strict_unseen_detection_rate_pct": un["detection_rate_pct"],
        }
        if extra_outside:
            row["included_outside_top_10"] = True
        return row

    sorted_suffixes = sorted(
        suffix_records.items(),
        key=lambda kv: (-len(kv[1]), kv[0]),
    )
    top_10_items = sorted_suffixes[:10]
    top_suffix_breakdown = [_build_suffix_row(suf, recs) for suf, recs in top_10_items]
    top_10_names = {suf for suf, _ in top_10_items}
    if "pages.dev" in suffix_records and "pages.dev" not in top_10_names:
        top_suffix_breakdown.append(
            _build_suffix_row("pages.dev", suffix_records["pages.dev"], extra_outside=True)
        )

    # Latency stats over non-cached, non-whitelisted OpenVINO inferences
    if inferred_latencies_ms:
        lat_arr = np.asarray(inferred_latencies_ms, dtype=np.float64)
        total_infer_sec = float(np.sum(lat_arr)) / 1000.0
        latency_ms = {
            "inferred_count": len(inferred_latencies_ms),
            "mean_ms": round(float(np.mean(lat_arr)), 4),
            "p50_ms": round(float(np.percentile(lat_arr, 50)), 4),
            "p95_ms": round(float(np.percentile(lat_arr, 95)), 4),
            "p99_ms": round(float(np.percentile(lat_arr, 99)), 4),
            "min_ms": round(float(np.min(lat_arr)), 4),
            "max_ms": round(float(np.max(lat_arr)), 4),
            "total_inference_sec": round(total_infer_sec, 4),
            "throughput_domains_per_sec": (
                round(len(inferred_latencies_ms) / total_infer_sec, 2)
                if total_infer_sec > 0
                else 0.0
            ),
            "wall_clock_eval_sec": round(wall_clock_sec, 4),
        }
    else:
        latency_ms = {
            "inferred_count": 0,
            "mean_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "min_ms": 0.0,
            "max_ms": 0.0,
            "total_inference_sec": 0.0,
            "throughput_domains_per_sec": 0.0,
            "wall_clock_eval_sec": round(wall_clock_sec, 4),
        }

    # Risk score distribution (overall + strict unseen)
    overall_scores = [r["risk_score"] for r in records]
    unseen_scores = [r["risk_score"] for r in strict_unseen_records]
    risk_score_distribution = {
        "overall": _compute_score_distribution(overall_scores),
        "strict_unseen": _compute_score_distribution(unseen_scores),
    }

    # False negative analysis (for Chapter 8-9 drift study)
    false_negatives: list[dict[str, Any]] = []
    overall_pattern_counts: Counter[str] = Counter()
    unseen_pattern_counts: Counter[str] = Counter()

    for r in records:
        if r["blocked"]:
            continue
        pattern = classify_fn_pattern(
            domain=r["domain"],
            risk_score=r["risk_score"],
            threshold=r["threshold"],
            suffix=r["suffix"],
            is_protected_suffix=r["is_protected_suffix"],
            whitelisted=r["whitelisted"],
        )
        overall_pattern_counts[pattern] += 1
        if r["is_strict_unseen"]:
            unseen_pattern_counts[pattern] += 1

        entry: dict[str, Any] = {
            "domain": r["domain"],
            "suffix": r["suffix"],
            "risk_score": round(r["risk_score"], 6),
            "threshold": r["threshold"],
            "action": r["action"],
            "reason": r["reason"],
            "pattern_category": pattern,
            "is_strict_unseen": r["is_strict_unseen"],
        }
        dom_meta = meta_map.get(r["domain"])
        if dom_meta:
            if "dorkly_score" in dom_meta:
                entry["dorkly_score"] = dom_meta["dorkly_score"]
            if "dorkly_title" in dom_meta:
                entry["dorkly_title"] = dom_meta["dorkly_title"]
        false_negatives.append(entry)

    sample_false_negatives = _select_diverse_fn_samples(false_negatives, limit=fn_sample_limit)
    false_negative_analysis = {
        "total_false_negatives": len(false_negatives),
        "strict_unseen_false_negatives": sum(
            1 for fn in false_negatives if fn["is_strict_unseen"]
        ),
        "fn_pattern_breakdown": dict(overall_pattern_counts.most_common()),
        "strict_unseen_fn_pattern_breakdown": dict(unseen_pattern_counts.most_common()),
        "sample_false_negatives": sample_false_negatives,
    }

    return {
        "dataset_counts": dataset_counts,
        "overall_metrics": overall_metrics,
        "strict_unseen_metrics": strict_unseen_metrics,
        "protected_suffix_metrics": protected_suffix_metrics,
        "pages_dev_metrics": pages_dev_metrics,
        "top_suffix_breakdown": top_suffix_breakdown,
        "latency_ms": latency_ms,
        "risk_score_distribution": risk_score_distribution,
        "false_negative_analysis": false_negative_analysis,
    }


def run_external_evaluation(
    dorkly_dir: str | Path = Path("data/external/dorkly"),
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    output_json: str | Path = Path("data/processed/dorkly_external_eval.json"),
    project_root: str | Path | None = None,
    classifier: DomainClassifierClient | None = None,
    local_refs: dict[str, Any] | None = None,
    warmup: bool = True,
    fn_sample_limit: int = 10,
) -> dict[str, Any]:
    """Execute end-to-end external hold-out evaluation and persist aggregate JSON report."""
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    resolved_dorkly = _resolve_under_root(root, dorkly_dir)
    resolved_cfg = _resolve_under_root(root, config_path)
    resolved_output = _resolve_under_root(root, output_json)

    loaded = load_dorkly_domains(resolved_dorkly)
    if loaded["status"] != "ok" or not loaded["domains"]:
        return {
            "status": "empty",
            "message": loaded["message"],
            "dorkly_dir": str(resolved_dorkly),
            "source_files": loaded.get("source_files", []),
        }

    cfg = load_settings(resolved_cfg) if resolved_cfg.is_file() else {}
    if local_refs is None:
        local_refs = load_local_reference_domains(project_root=root, cfg=cfg)

    if classifier is None:
        classifier = DomainClassifierClient.from_config(
            config_path=resolved_cfg,
            db=None,
            cache_max_size=1,
            cache_ttl_sec=0.0,
        )

    eval_res = evaluate_domains(
        domains=loaded["domains"],
        classifier=classifier,
        local_refs=local_refs,
        metadata_by_domain=loaded.get("metadata_by_domain"),
        fn_sample_limit=fn_sample_limit,
        warmup=warmup,
    )

    payload: dict[str, Any] = {
        "schema_version": 1,
        "status": "ok",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "evaluation_mode": "external_holdout_zero_day_no_retrain",
        "model_config": {
            "backend": classifier.backend,
            "device": classifier.device,
            "normal_threshold": classifier.threshold,
            "protected_suffixes": list(classifier.protected_suffixes),
            "protected_suffix_threshold": classifier.protected_suffix_threshold,
            "static_whitelist_count": len(getattr(classifier, "_wl_exact", set())),
        },
        "dorkly_ingestion": {
            "dorkly_dir": str(resolved_dorkly),
            "source_files": loaded["source_files"],
            "raw_records": loaded["raw_records"],
            "filtered_out_non_judol": loaded["filtered_out_non_judol"],
            "invalid_entries": loaded["invalid_entries"],
            "duplicate_entries": loaded["duplicate_entries"],
            "unique_valid_domains": loaded["unique_valid_domains"],
            "snapshot_metadata": loaded.get("snapshot_metadata", {}),
        },
        **eval_res,
        "output_json": str(resolved_output),
    }

    resolved_output.parent.mkdir(parents=True, exist_ok=True)
    resolved_output.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return payload


def format_terminal_summary(report: dict[str, Any]) -> str:
    """Format a concise human-readable terminal report without emojis."""
    if report.get("status") != "ok":
        return (
            "[INFO] Evaluasi eksternal Dorkly dilewati: "
            f"{report.get('message', 'Folder kosong atau tidak ditemukan.')}"
        )

    ing = report["dorkly_ingestion"]
    cnt = report["dataset_counts"]
    ov = report["overall_metrics"]
    un = report["strict_unseen_metrics"]
    uv = un.get("unseen_vs_train_val_metrics", {})
    prot = report["protected_suffix_metrics"]
    pd_m = report["pages_dev_metrics"]
    lat = report["latency_ms"]
    dist_ov = report["risk_score_distribution"]["overall"]
    fn_info = report["false_negative_analysis"]
    mc = report["model_config"]

    lines: list[str] = [
        "======================================================================",
        "PALANG.IN - External Hold-Out / Zero-Day Evaluation (Dorkly Snapshot)",
        "======================================================================",
        f"Backend          : {mc['backend']} ({mc['device']}) | Normal >= {mc['normal_threshold']:.2f} | Protected >= {mc['protected_suffix_threshold']}",
        f"Sumber Data      : {', '.join(ing['source_files'])}",
        (
            f"Ingesti Dorkly   : {ing['raw_records']:,} records -> "
            f"{ing['unique_valid_domains']:,} domain unik valid "
            f"(skip non-judol={ing['filtered_out_non_judol']:,}, invalid={ing['invalid_entries']:,}, dup={ing['duplicate_entries']:,})"
        ),
        (
            f"Irisan Lokal     : overlap train={cnt['overlap_train_count']:,} | "
            f"overlap all_local={cnt['overlap_all_local_count']:,} ({cnt['overlap_all_local_pct']:.2f}%) | "
            f"strict unseen={cnt['strict_unseen_count']:,} ({cnt['strict_unseen_pct']:.2f}%)"
        ),
        "----------------------------------------------------------------------",
        (
            f"1. Overall Detection Rate (Recall) : {ov['detection_rate_pct']:.2f}% "
            f"({ov['detected_blocked']:,}/{ov['total']:,} blocked; missed={ov['missed_allowed']:,}; whitelisted={ov['whitelisted']:,})"
        ),
        (
            f"2. Strict Unseen (Zero-Day) Recall : {un['detection_rate_pct']:.2f}% "
            f"({un['detected_blocked']:,}/{un['total']:,} blocked)"
        ),
        (
            f"   Unseen vs Train+Val Recall      : {uv.get('detection_rate_pct', 0.0):.2f}% "
            f"({uv.get('detected_blocked', 0):,}/{uv.get('total', 0):,} blocked)"
        ),
        (
            f"3. Protected Suffixes (.go.id/dll) : {prot['detection_rate_pct']:.2f}% "
            f"({prot['detected_blocked']:,}/{prot['total']:,} @ thr {prot['threshold']})"
        ),
        (
            f"4. Subset *.pages.dev              : {pd_m['total']:,} domain "
            f"({pd_m['detection_rate_pct']:.2f}% detected)"
        ),
        (
            f"5. Latensi Inferensi OpenVINO INT8 : mean={lat['mean_ms']:.4f} ms | "
            f"p50={lat['p50_ms']:.4f} ms | p95={lat['p95_ms']:.4f} ms | "
            f"throughput={lat['throughput_domains_per_sec']:,.1f} dom/s"
        ),
        "----------------------------------------------------------------------",
        "Top TLD / Suffix Breakdown:",
    ]

    for row in report["top_suffix_breakdown"]:
        tag = " [pages.dev]" if row.get("included_outside_top_10") else ""
        lines.append(
            f"  .{row['suffix']:<14} total={row['total']:>6,} | "
            f"recall={row['detection_rate_pct']:>6.2f}% ({row['detected_blocked']:>5,}/{row['total']:<5,}) | "
            f"unseen_recall={row['strict_unseen_detection_rate_pct']:>6.2f}%{tag}"
        )

    lines.append("----------------------------------------------------------------------")
    lines.append("Distribusi Skor Risiko (Overall):")
    q = dist_ov["quantiles"]
    lines.append(
        f"  Quantiles: min={q['min']:.4f} | p25={q['p25']:.4f} | p50={q['p50']:.4f} | "
        f"p75={q['p75']:.4f} | p90={q['p90']:.4f} | max={q['max']:.4f} | mean={q['mean']:.4f}"
    )
    for b in dist_ov["bins"]:
        lines.append(f"  {b['range']:<13} : {b['count']:>6,} ({b['pct']:>6.2f}%)")

    lines.append("----------------------------------------------------------------------")
    lines.append(
        f"Analisis False Negative ({fn_info['total_false_negatives']:,} total, "
        f"{fn_info['strict_unseen_false_negatives']:,} strict unseen):"
    )
    for pat, cnt_val in fn_info["fn_pattern_breakdown"].items():
        lines.append(f"  - {pat:<32} : {cnt_val:,}")
    lines.append("10 Contoh Pola Domain Lolos (False Negative):")
    for idx_fn, fn in enumerate(fn_info["sample_false_negatives"], start=1):
        lines.append(
            f"  {idx_fn:>2}. {fn['domain']:<34} | score={fn['risk_score']:.4f} "
            f"(thr={fn['threshold']:.2f}) | {fn['pattern_category']}"
        )

    lines.append("----------------------------------------------------------------------")
    lines.append(f"Laporan agregat disimpan ke: {report['output_json']}")
    lines.append("======================================================================")
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="PALANG.IN External Hold-Out Evaluation on Dorkly-Database Snapshot"
    )
    parser.add_argument(
        "--dorkly-dir",
        type=Path,
        default=Path("data/external/dorkly"),
        help="Path to Dorkly snapshot directory (default: data/external/dorkly).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=DEFAULT_CONFIG_PATH,
        help="Path to PALANG.IN settings YAML (default: config/settings.yaml).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/dorkly_external_eval.json"),
        help="Output aggregate JSON path (default: data/processed/dorkly_external_eval.json).",
    )
    parser.add_argument(
        "--no-warmup",
        action="store_true",
        help="Disable warmup inference calls before measuring latency.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    report = run_external_evaluation(
        dorkly_dir=args.dorkly_dir,
        config_path=args.config,
        output_json=args.output,
        warmup=not args.no_warmup,
    )
    print(format_terminal_summary(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
