"""Top-K Chokepoint Mapper for PALANG.IN (tracker_id, livechat_id, non-CF IP, pages.dev)."""

from __future__ import annotations

import argparse
import ipaddress
import json
import math
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import networkx as nx
import pandas as pd

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings
from src.graph_intel.graph_denoiser import (
    DEFAULT_CORE_PIVOT_TYPES,
    DEFAULT_EXPLICIT_POISONED_PIVOTS,
    DEFAULT_EXTENDED_POISONED_PIVOTS,
    denoise_indicators_df,
)

# Official Cloudflare IPv4 & IPv6 published ranges.
CLOUDFLARE_IPV4_CIDRS: tuple[str, ...] = (
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
)
CLOUDFLARE_IPV6_CIDRS: tuple[str, ...] = (
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
)

_CF_V4_NETS = tuple(ipaddress.ip_network(c) for c in CLOUDFLARE_IPV4_CIDRS)
_CF_V6_NETS = tuple(ipaddress.ip_network(c) for c in CLOUDFLARE_IPV6_CIDRS)

DEFAULT_CLOUDFLARE_ASNS: frozenset[str] = frozenset({"as13335", "as209242"})

ACTIONABILITY_WEIGHTS: dict[str, float] = {
    "tracker_id": 14.0,
    "livechat_id": 14.0,
    "non_cloudflare_ip": 15.0,
    "pages_dev_cluster": 15.0,
}


def is_cloudflare_cidr(ip_str: str) -> bool:
    """Return True if IP address falls inside official Cloudflare IPv4/IPv6 ranges."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    nets = _CF_V4_NETS if ip_obj.version == 4 else _CF_V6_NETS
    return any(ip_obj in net for net in nets)


def is_global_public_ip(ip_str: str) -> bool:
    """Return True for valid publicly routable global IP addresses."""
    try:
        ip_obj = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    return bool(ip_obj.is_global)


def build_ip_asn_map(
    indicators_df: pd.DataFrame,
    cf_asns: Iterable[str] = DEFAULT_CLOUDFLARE_ASNS,
) -> dict[str, dict]:
    """Associate each observed IP address with its dominant ASN via shared domain rows."""
    cf_set = {str(a).strip().lower() for a in cf_asns}
    itype_col = (
        "indicator_type_norm"
        if "indicator_type_norm" in indicators_df.columns
        else "indicator_type"
    )
    fqdn_col = "fqdn_norm" if "fqdn_norm" in indicators_df.columns else "fqdn"
    val_col = "val_norm" if "val_norm" in indicators_df.columns else "indicator_value"

    asn_rows = indicators_df[
        indicators_df[itype_col].astype(str).str.lower() == "asn"
    ][[fqdn_col, val_col]].copy()
    asn_rows[fqdn_col] = asn_rows[fqdn_col].astype(str).str.strip().str.lower()
    asn_rows[val_col] = asn_rows[val_col].astype(str).str.strip().str.lower()

    dom_to_asn: dict[str, str] = {}
    for dom, asn_val in zip(asn_rows[fqdn_col].tolist(), asn_rows[val_col].tolist()):
        if asn_val and dom not in dom_to_asn:
            dom_to_asn[dom] = asn_val

    ip_rows = indicators_df[
        indicators_df[itype_col].astype(str).str.lower() == "ip"
    ][[fqdn_col, val_col]].drop_duplicates()
    ip_rows[fqdn_col] = ip_rows[fqdn_col].astype(str).str.strip().str.lower()
    ip_rows[val_col] = ip_rows[val_col].astype(str).str.strip().str.lower()

    ip_asn_counters: dict[str, Counter] = {}
    for dom, ip_val in zip(ip_rows[fqdn_col].tolist(), ip_rows[val_col].tolist()):
        asn_val = dom_to_asn.get(dom)
        if asn_val:
            ip_asn_counters.setdefault(ip_val, Counter())[asn_val] += 1

    out: dict[str, dict] = {}
    for ip_val, cnt in ip_asn_counters.items():
        total_obs = sum(cnt.values())
        primary_asn = cnt.most_common(1)[0][0]
        cf_obs = sum(v for k, v in cnt.items() if k in cf_set)
        out[ip_val] = {
            "primary_asn": primary_asn,
            "asn_counts": dict(cnt.most_common(5)),
            "cf_asn_ratio": round(cf_obs / total_obs, 4) if total_obs > 0 else 0.0,
            "total_asn_obs": int(total_obs),
        }
    return out


def is_cloudflare_ip(
    ip_str: str,
    ip_asn_info: dict | None = None,
    cf_asns: Iterable[str] = DEFAULT_CLOUDFLARE_ASNS,
) -> bool:
    """Detect Cloudflare edge, BYOIP, or Spectrum IPs via CIDR or dominant ASN."""
    if is_cloudflare_cidr(ip_str):
        return True
    if ip_asn_info:
        cf_set = {str(a).strip().lower() for a in cf_asns}
        if str(ip_asn_info.get("primary_asn", "")).lower() in cf_set:
            return True
        if float(ip_asn_info.get("cf_asn_ratio", 0.0)) >= 0.5:
            return True
    return False


def compute_impact_score(
    domain_count: int,
    max_domain_count: int,
    category: str,
    unique_syndicates: int,
    avg_score: float,
) -> float:
    """Compute transparent 0-100 impact score prioritizing reach, syndicates, and risk."""
    scale_part = (
        (math.log1p(max(0, domain_count)) / math.log1p(max(1, max_domain_count))) * 65.0
    )
    action_part = ACTIONABILITY_WEIGHTS.get(category, 12.0)
    syn_part = (min(max(0, unique_syndicates), 20) / 20.0) * 10.0
    risk_part = (max(0.0, min(100.0, float(avg_score))) / 100.0) * 10.0
    return round(min(100.0, scale_part + action_part + syn_part + risk_part), 2)


def _rank_indicator_category(
    sub_df: pd.DataFrame,
    category: str,
    dom_meta_map: dict[str, dict],
    top_k: int,
    extra_fn=None,
) -> tuple[list[dict], int, int]:
    """Rank unique indicator values by unique affected domains."""
    if sub_df.empty:
        return [], 0, 0

    pairs = sub_df[["val_norm", "fqdn_norm"]].drop_duplicates()
    grouped = pairs.groupby("val_norm")["fqdn_norm"].apply(list)
    counts = grouped.map(len).sort_values(ascending=False)
    total_unique_values = int(len(counts))
    total_unique_domains = int(pairs["fqdn_norm"].nunique())
    max_cnt = int(counts.iloc[0]) if not counts.empty else 1

    ranked: list[dict] = []
    cum_domains: set[str] = set()

    for rank_idx, (val, dom_list) in enumerate(
        zip(counts.head(top_k).index.tolist(), grouped.loc[counts.head(top_k).index].tolist()),
        start=1,
    ):
        dom_sorted = sorted(dom_list)
        cum_domains.update(dom_sorted)
        cnt = len(dom_sorted)
        pd_cnt = sum(1 for d in dom_sorted if d.endswith(".pages.dev"))
        scores = [dom_meta_map[d]["score"] for d in dom_sorted if d in dom_meta_map]
        syns = {
            dom_meta_map[d]["syndicate_code"]
            for d in dom_sorted
            if d in dom_meta_map and dom_meta_map[d]["syndicate_code"]
        }
        avg_sc = round(sum(scores) / len(scores), 2) if scores else 0.0
        extra = extra_fn(val, dom_sorted) if extra_fn is not None else {}

        rec = {
            "rank": rank_idx,
            "category": category,
            "chokepoint_value": str(val),
            "domain_count": int(cnt),
            "pages_dev_count": int(pd_cnt),
            "pages_dev_pct": round((pd_cnt / cnt) * 100.0, 2) if cnt > 0 else 0.0,
            "unique_syndicates": int(len(syns)),
            "avg_risk_score": avg_sc,
            "impact_score": compute_impact_score(
                cnt, max_cnt, category, len(syns), avg_sc
            ),
            "cumulative_domain_count": int(len(cum_domains)),
            "cumulative_coverage_pct": round(
                (len(cum_domains) / total_unique_domains) * 100.0, 2
            )
            if total_unique_domains > 0
            else 0.0,
            "primary_asn": str(extra.get("primary_asn", "")),
            "primary_pivot_type": str(extra.get("primary_pivot_type", category)),
            "primary_pivot_value": str(extra.get("primary_pivot_value", val)),
            "sample_domains": dom_sorted[:8],
        }
        ranked.append(rec)

    return ranked, total_unique_values, total_unique_domains


def _rank_pages_dev_clusters(
    clean_core_df: pd.DataFrame,
    dom_meta_map: dict[str, dict],
    top_k: int,
) -> tuple[list[dict], int, int]:
    """Build denoised `.pages.dev` cluster rankings via core identity pivots."""
    pd_edges = clean_core_df[
        clean_core_df["fqdn_norm"].str.endswith(".pages.dev")
    ][["fqdn_norm", "indicator_type_norm", "val_norm"]].drop_duplicates()

    if pd_edges.empty:
        return [], 0, 0

    graph = nx.Graph()
    dom_col = "dom:" + pd_edges["fqdn_norm"]
    piv_col = "piv:" + pd_edges["indicator_type_norm"] + ":" + pd_edges["val_norm"]
    dom_nodes = set(dom_col.tolist())
    graph.add_nodes_from(dom_nodes, bipartite=0)
    graph.add_nodes_from(set(piv_col.tolist()), bipartite=1)
    graph.add_edges_from(zip(dom_col.tolist(), piv_col.tolist()))

    # Also lookup trackers per domain from clean_core_df
    tr_rows = pd_edges[pd_edges["indicator_type_norm"] == "tracker_id"]
    dom_to_trackers: dict[str, list[str]] = {}
    for d, v in zip(tr_rows["fqdn_norm"].tolist(), tr_rows["val_norm"].tolist()):
        dom_to_trackers.setdefault(d, []).append(v)

    clusters_raw: list[tuple[int, set[str], set[str]]] = []
    for comp in nx.connected_components(graph):
        c_doms = comp & dom_nodes
        if len(c_doms) >= 2:
            clusters_raw.append((len(c_doms), c_doms, comp - c_doms))

    clusters_raw.sort(key=lambda item: item[0], reverse=True)
    total_clusters = len(clusters_raw)
    total_clustered_domains = sum(sz for sz, _, _ in clusters_raw)
    max_cnt = clusters_raw[0][0] if clusters_raw else 1

    ranked: list[dict] = []
    cum_cnt = 0
    for rank_idx, (sz, c_doms, c_pivs) in enumerate(clusters_raw[:top_k], start=1):
        dom_sorted = sorted(d[4:] for d in c_doms)
        cum_cnt += sz
        primary_piv = max(c_pivs, key=lambda p: graph.degree(p)) if c_pivs else "piv:unknown:none"
        _, ptype, pval = primary_piv.split(":", 2)

        scores = [dom_meta_map[d]["score"] for d in dom_sorted if d in dom_meta_map]
        syns = {
            dom_meta_map[d]["syndicate_code"]
            for d in dom_sorted
            if d in dom_meta_map and dom_meta_map[d]["syndicate_code"]
        }
        avg_sc = round(sum(scores) / len(scores), 2) if scores else 0.0
        trackers = sorted(
            {t for d in dom_sorted for t in dom_to_trackers.get(d, [])}
        )[:5]

        cluster_id = f"PD-CLU-{rank_idx:04d}"
        ranked.append(
            {
                "rank": rank_idx,
                "category": "pages_dev_cluster",
                "chokepoint_value": f"{cluster_id} ({ptype}:{pval})",
                "cluster_id": cluster_id,
                "domain_count": int(sz),
                "pages_dev_count": int(sz),
                "pages_dev_pct": 100.0,
                "unique_syndicates": int(len(syns)),
                "avg_risk_score": avg_sc,
                "impact_score": compute_impact_score(
                    sz, max_cnt, "pages_dev_cluster", len(syns), avg_sc
                ),
                "cumulative_domain_count": int(cum_cnt),
                "cumulative_coverage_pct": round(
                    (cum_cnt / total_clustered_domains) * 100.0, 2
                )
                if total_clustered_domains > 0
                else 0.0,
                "primary_asn": "",
                "primary_pivot_type": ptype,
                "primary_pivot_value": pval,
                "top_trackers": trackers,
                "sample_domains": dom_sorted[:8],
                "cluster_domains": dom_sorted,
            }
        )

    return ranked, total_clusters, total_clustered_domains


def map_chokepoints_from_frames(
    domains_df: pd.DataFrame,
    indicators_df: pd.DataFrame,
    top_k: int = 100,
    explicit_pivots: Iterable[str] = DEFAULT_EXPLICIT_POISONED_PIVOTS,
    extended_pivots: Iterable[str] = DEFAULT_EXTENDED_POISONED_PIVOTS,
    min_verification_len: int = 12,
    cf_asns: Iterable[str] = DEFAULT_CLOUDFLARE_ASNS,
    core_pivot_types: Iterable[str] = DEFAULT_CORE_PIVOT_TYPES,
) -> tuple[dict, pd.DataFrame]:
    """Compute denoised Top-K chokepoints across trackers, livechats, non-CF IPs, and pages.dev."""
    dom_work = domains_df.copy()
    dom_work["fqdn_norm"] = dom_work["fqdn"].astype(str).str.strip().str.lower().str.rstrip(".")
    dom_work["score"] = pd.to_numeric(dom_work["score"], errors="coerce").fillna(0.0)
    dom_meta_map: dict[str, dict] = {}
    for fq, sc, syn_c in zip(
        dom_work["fqdn_norm"].tolist(),
        dom_work["score"].tolist(),
        dom_work.get("syndicate_code", pd.Series("", index=dom_work.index))
        .fillna("")
        .astype(str)
        .tolist(),
    ):
        dom_meta_map[fq] = {"score": float(sc), "syndicate_code": syn_c}

    clean_ind, removed_ind = denoise_indicators_df(
        indicators_df,
        explicit_pivots=explicit_pivots,
        extended_pivots=extended_pivots,
        min_verification_len=min_verification_len,
        mode="extended",
    )

    # 1. Top-K tracker_id
    tr_df = clean_ind[clean_ind["indicator_type_norm"] == "tracker_id"]
    top_trackers, unique_trackers, tracked_domains = _rank_indicator_category(
        tr_df, "tracker_id", dom_meta_map, top_k
    )
    top_k_tracker_cov_doms = (
        top_trackers[-1]["cumulative_domain_count"] if top_trackers else 0
    )
    top_k_tracker_cov_pct = (
        top_trackers[-1]["cumulative_coverage_pct"] if top_trackers else 0.0
    )

    # 2. Top-K livechat_id
    lc_df = clean_ind[clean_ind["indicator_type_norm"] == "livechat_id"]
    top_livechats, unique_livechats, livechat_domains = _rank_indicator_category(
        lc_df, "livechat_id", dom_meta_map, top_k
    )

    # 3. Top-K non_cloudflare_ip (excluding CF CIDRs, dominant CF ASNs, and non-global IPs)
    ip_asn_map = build_ip_asn_map(clean_ind, cf_asns=cf_asns)
    ip_df = clean_ind[clean_ind["indicator_type_norm"] == "ip"].copy()
    cf_set = {str(a).strip().lower() for a in cf_asns}

    unique_ips = ip_df["val_norm"].unique().tolist()
    ip_keep_set: set[str] = set()
    cf_excluded_ips = 0
    for ip_val in unique_ips:
        if not is_global_public_ip(ip_val):
            continue
        if is_cloudflare_ip(ip_val, ip_asn_map.get(ip_val), cf_asns=cf_set):
            cf_excluded_ips += 1
            continue
        ip_keep_set.add(ip_val)

    non_cf_ip_df = ip_df[ip_df["val_norm"].isin(ip_keep_set)]
    top_non_cf_ips, unique_non_cf_ips, non_cf_ip_domains = _rank_indicator_category(
        non_cf_ip_df,
        "non_cloudflare_ip",
        dom_meta_map,
        top_k,
        extra_fn=lambda ip_val, _doms: {
            "primary_asn": ip_asn_map.get(ip_val, {}).get("primary_asn", ""),
            "primary_pivot_type": "ip",
            "primary_pivot_value": ip_val,
        },
    )

    # 4. Top-K pages.dev clusters using denoised core identity pivots
    core_df = clean_ind[clean_ind["indicator_type_norm"].isin(list(core_pivot_types))]
    top_pd_clusters, pd_multi_clusters, pd_clustered_doms = _rank_pages_dev_clusters(
        core_df, dom_meta_map, top_k
    )

    # Unified Top-K Overall ranked by impact_score & domain_count
    all_candidates = top_trackers + top_livechats + top_non_cf_ips + top_pd_clusters
    all_candidates.sort(
        key=lambda r: (r["impact_score"], r["domain_count"]), reverse=True
    )
    top_overall: list[dict] = []
    for idx, item in enumerate(all_candidates[:top_k], start=1):
        copy_item = dict(item)
        copy_item["overall_rank"] = idx
        top_overall.append(copy_item)

    # Ecosystem KPIs
    total_doms = int(dom_work["fqdn_norm"].nunique())
    total_pd_doms = int(
        dom_work[dom_work["fqdn_norm"].str.endswith(".pages.dev")]["fqdn_norm"].nunique()
    )
    cf_asn_doms = set(
        clean_ind[
            (clean_ind["indicator_type_norm"] == "asn")
            & (clean_ind["val_norm"].isin(cf_set))
        ]["fqdn_norm"].tolist()
    )
    cf_cidr_doms = set(
        ip_df[~ip_df["val_norm"].isin(ip_keep_set)]["fqdn_norm"].tolist()
    )
    cf_total_doms = len((cf_asn_doms | cf_cidr_doms) & set(dom_meta_map.keys()))

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "top_k": int(top_k),
        "kpis": {
            "total_domains": total_doms,
            "total_pages_dev_domains": total_pd_doms,
            "pages_dev_share_pct": round((total_pd_doms / total_doms) * 100.0, 2)
            if total_doms > 0
            else 0.0,
            "cloudflare_domains": cf_total_doms,
            "cloudflare_domain_share_pct": round(
                (cf_total_doms / total_doms) * 100.0, 2
            )
            if total_doms > 0
            else 0.0,
            "denoised_edges_kept": int(len(clean_ind)),
            "poisoned_edges_removed": int(len(removed_ind)),
            "tracked_domains_count": tracked_domains,
            "unique_tracker_ids": unique_trackers,
            "top_k_tracker_coverage_domains": top_k_tracker_cov_doms,
            "top_k_tracker_coverage_pct": top_k_tracker_cov_pct,
            "unique_livechat_ids": unique_livechats,
            "livechat_domains_count": livechat_domains,
            "unique_non_cf_ips": unique_non_cf_ips,
            "non_cf_ip_domains_count": non_cf_ip_domains,
            "cloudflare_ips_excluded": cf_excluded_ips,
            "pages_dev_multi_domain_clusters": pd_multi_clusters,
            "pages_dev_clustered_domains": pd_clustered_doms,
        },
        "top_overall": top_overall,
        "categories": {
            "tracker_id": top_trackers,
            "livechat_id": top_livechats,
            "non_cloudflare_ip": top_non_cf_ips,
            "pages_dev_cluster": [
                {k: v for k, v in item.items() if k != "cluster_domains"}
                for item in top_pd_clusters
            ],
        },
        "pages_dev_cluster_members": {
            item["cluster_id"]: item["cluster_domains"] for item in top_pd_clusters
        },
    }

    csv_rows: list[dict] = []
    for cat_name, items in summary["categories"].items():
        for item in items:
            csv_rows.append(
                {
                    "rank": item["rank"],
                    "category": cat_name,
                    "chokepoint_value": item["chokepoint_value"],
                    "domain_count": item["domain_count"],
                    "pages_dev_count": item["pages_dev_count"],
                    "pages_dev_pct": item["pages_dev_pct"],
                    "unique_syndicates": item["unique_syndicates"],
                    "avg_risk_score": item["avg_risk_score"],
                    "impact_score": item["impact_score"],
                    "cumulative_domain_count": item["cumulative_domain_count"],
                    "cumulative_coverage_pct": item["cumulative_coverage_pct"],
                    "primary_asn": item["primary_asn"],
                    "primary_pivot_type": item["primary_pivot_type"],
                    "primary_pivot_value": item["primary_pivot_value"],
                    "cluster_id": item.get("cluster_id", ""),
                    "sample_domains": ";".join(item.get("sample_domains", [])),
                }
            )
    csv_df = pd.DataFrame(csv_rows)
    return summary, csv_df


def run_chokepoint_mapping(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    """Load raw PALANG.IN datasets, rank Top-K chokepoints, and persist JSON/CSV outputs."""
    cfg = load_settings(config_path)
    paths = cfg.get("paths", {})
    gi_cfg = cfg.get("graph_intel", {})

    domains_df = pd.read_csv(
        paths["domains_csv"],
        usecols=["fqdn", "syndicate_code", "score"],
        dtype={"fqdn": str, "syndicate_code": str},
        low_memory=False,
    )
    indicators_df = pd.read_csv(paths["indicators_csv"], low_memory=False)

    summary, csv_df = map_chokepoints_from_frames(
        domains_df=domains_df,
        indicators_df=indicators_df,
        top_k=int(gi_cfg.get("top_k_chokepoints", 100)),
        explicit_pivots=gi_cfg.get("poisoned_pivots", DEFAULT_EXPLICIT_POISONED_PIVOTS),
        extended_pivots=gi_cfg.get(
            "extended_poisoned_pivots", DEFAULT_EXTENDED_POISONED_PIVOTS
        ),
        min_verification_len=int(gi_cfg.get("min_verification_token_len", 12)),
        cf_asns=gi_cfg.get("cloudflare_asns", DEFAULT_CLOUDFLARE_ASNS),
        core_pivot_types=gi_cfg.get(
            "core_identity_pivot_types", DEFAULT_CORE_PIVOT_TYPES
        ),
    )

    json_path = Path(paths.get("chokepoints_json", "data/processed/chokepoints_summary.json"))
    csv_path = Path(paths.get("chokepoints_csv", "data/processed/top_chokepoints.csv"))
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    csv_df.to_csv(csv_path, index=False)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Rank Top 100 Chokepoints from denoised PALANG.IN indicator graph."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    args = parser.parse_args()

    summary = run_chokepoint_mapping(config_path=args.config)
    print(
        json.dumps(
            {
                "kpis": summary["kpis"],
                "top_3_tracker_id": summary["categories"]["tracker_id"][:3],
                "top_3_livechat_id": summary["categories"]["livechat_id"][:3],
                "top_3_non_cloudflare_ip": summary["categories"]["non_cloudflare_ip"][:3],
                "top_3_pages_dev_cluster": summary["categories"]["pages_dev_cluster"][:3],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
