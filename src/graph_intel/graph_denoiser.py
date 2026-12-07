"""Graph-Denoising engine for PALANG.IN to prevent poisoned-pivot super-cluster collapse."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import networkx as nx
import pandas as pd

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings

DEFAULT_EXPLICIT_POISONED_PIVOTS: tuple[str, ...] = (
    "ln.run",
    "#",
    "your-verification-code",
    "gambleaware.org",
)

DEFAULT_EXTENDED_POISONED_PIVOTS: tuple[str, ...] = (
    "your_google_verification_code",
    "your-google-site-verification-code",
    "verification-code",
    "google-site-verification",
    "gamcare.org.uk",
    "egba.eu",
    "begambleaware.org",
    "gamblingtherapy.org",
    "gamstop.co.uk",
    "google.co.id",
    "google.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "twitter.com",
    "x.com",
    "wa.me",
    "api.whatsapp.com",
    "whatsapp.com",
    "t.me",
    "telegram.me",
    "t.co",
    "bit.ly",
    "tinyurl.com",
    "cutt.ly",
    "s.id",
    "linktr.ee",
    "shorturl.at",
    "rebrand.ly",
    "rb.gy",
    "is.gd",
    "ow.ly",
    "bio.link",
    "bio.site",
    "heylink.me",
    "linklist.bio",
    "mez.ink",
    "msha.ke",
    "joy.link",
    "direct.lc.chat",
    "livechatinc.com",
    "tawk.to",
    "cloudflare.com",
    "w3.org",
    "schema.org",
    "apple.com",
    "play.google.com",
)

DEFAULT_CORE_PIVOT_TYPES: tuple[str, ...] = (
    "tracker_id",
    "livechat_id",
    "google_site_verification",
    "cert_san_hash",
    "amp_target_host",
)

HOST_INDICATOR_TYPES: frozenset[str] = frozenset({"cta_target_host", "amp_target_host"})
NON_NETWORK_INDICATOR_TYPES: frozenset[str] = frozenset(
    {
        "tracker_id",
        "livechat_id",
        "google_site_verification",
        "cert_san_hash",
        "amp_target_host",
        "cta_target_host",
        "favicon_mmh3",
    }
)

_PLACEHOLDER_VERIF_RE = re.compile(
    r"^(?:your[_-]?|placeholder|example|test|none|null|xxx|todo|changeme|insert)"
)


def _strip_host_string(raw: str) -> str:
    text = raw.strip().lower()
    if not text:
        return ""
    if "://" in text:
        text = text.split("://", 1)[1]
    elif text.startswith("//"):
        text = text[2:]
    for sep in ("/", "?", "#"):
        if sep in text:
            text = text.split(sep, 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.count(":") == 1:
        host_part, port_part = text.rsplit(":", 1)
        if port_part.isdigit():
            text = host_part
    while text.startswith("*."):
        text = text[2:]
    text = text.strip(". \t\r\n")
    if not text:
        return ""
    labels = text.split(".")
    if labels[0] == "www" and len(labels) >= 3:
        text = ".".join(labels[1:])
    return text


def normalize_indicator_value(indicator_type: str, raw_value: str) -> str:
    """Normalize an indicator value (stripping scheme and `www.` on host indicators)."""
    if not isinstance(raw_value, str):
        raw_value = "" if pd.isna(raw_value) else str(raw_value)
    text = raw_value.strip().lower()
    if not text:
        return ""
    if str(indicator_type).strip().lower() in HOST_INDICATOR_TYPES:
        return _strip_host_string(text)
    return text


def _build_normalized_pivot_set(pivots: Iterable[str]) -> set[str]:
    out: set[str] = set()
    for p in pivots:
        s = str(p).strip().lower()
        if not s:
            continue
        out.add(s)
        stripped = _strip_host_string(s)
        if stripped:
            out.add(stripped)
    return out


def classify_poisoned_pivot(
    indicator_type: str,
    raw_value: str,
    explicit_pivots: Iterable[str] = DEFAULT_EXPLICIT_POISONED_PIVOTS,
    extended_pivots: Iterable[str] = DEFAULT_EXTENDED_POISONED_PIVOTS,
    min_verification_len: int = 12,
) -> tuple[bool, str, str]:
    """Classify whether an indicator edge is a poisoned/generic pivot."""
    itype = str(indicator_type or "").strip().lower()
    raw_norm = ("" if pd.isna(raw_value) else str(raw_value)).strip().lower()
    val_norm = normalize_indicator_value(itype, raw_norm)

    if not raw_norm or not val_norm:
        return True, "placeholder", "empty_value"

    explicit_set = _build_normalized_pivot_set(explicit_pivots)
    if raw_norm in explicit_set or val_norm in explicit_set:
        matched = val_norm if val_norm in explicit_set else raw_norm
        return True, "explicit", matched
    if itype == "google_site_verification" and "#" in explicit_set and raw_norm.startswith("#"):
        return True, "explicit", "#"

    extended_set = _build_normalized_pivot_set(extended_pivots)
    if raw_norm in extended_set or val_norm in extended_set:
        matched = val_norm if val_norm in extended_set else raw_norm
        return True, "extended", matched

    if itype == "google_site_verification":
        if len(raw_norm) < int(min_verification_len):
            return True, "placeholder", "short_verification_token"
        if _PLACEHOLDER_VERIF_RE.match(raw_norm):
            return True, "placeholder", "placeholder_verification_token"

    return False, "", ""


def _prepare_indicator_columns(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    out["fqdn_norm"] = out["fqdn"].astype(str).str.strip().str.lower().str.rstrip(".")
    out["indicator_type_norm"] = out["indicator_type"].astype(str).str.strip().str.lower()
    raw_vals = out["indicator_value"].fillna("").astype(str).str.strip().str.lower()
    out["val_raw_norm"] = raw_vals

    # Vectorize host stripping only on host-type rows for high throughput on 500k rows.
    is_host = out["indicator_type_norm"].isin(HOST_INDICATOR_TYPES)
    val_norm = raw_vals.copy()
    if bool(is_host.any()):
        host_series = raw_vals[is_host].map(_strip_host_string)
        val_norm.loc[is_host] = host_series
    out["val_norm"] = val_norm
    return out


def denoise_indicators_df(
    indicators_df: pd.DataFrame,
    explicit_pivots: Iterable[str] = DEFAULT_EXPLICIT_POISONED_PIVOTS,
    extended_pivots: Iterable[str] = DEFAULT_EXTENDED_POISONED_PIVOTS,
    min_verification_len: int = 12,
    mode: str = "extended",
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Filter poisoned pivots from an indicators DataFrame, returning `(cleaned, removed)`."""
    if indicators_df.empty:
        empty = indicators_df.copy()
        empty["poison_tier"] = pd.Series(dtype=str)
        empty["poison_rule"] = pd.Series(dtype=str)
        return empty.copy(), empty.copy()

    work = _prepare_indicator_columns(indicators_df)
    unique_pairs = work[["indicator_type_norm", "val_raw_norm", "val_norm"]].drop_duplicates()

    explicit_list = tuple(explicit_pivots)
    extended_list = tuple(extended_pivots) if mode == "extended" else ()

    pair_lookup: dict[tuple[str, str], tuple[bool, str, str]] = {}
    for itype, rval in zip(
        unique_pairs["indicator_type_norm"].tolist(),
        unique_pairs["val_raw_norm"].tolist(),
    ):
        pair_lookup[(itype, rval)] = classify_poisoned_pivot(
            itype,
            rval,
            explicit_pivots=explicit_list,
            extended_pivots=extended_list,
            min_verification_len=min_verification_len if mode == "extended" else 0,
        )

    flags = [
        pair_lookup[(itype, rval)]
        for itype, rval in zip(
            work["indicator_type_norm"].tolist(),
            work["val_raw_norm"].tolist(),
        )
    ]
    is_poison = pd.Series([f[0] for f in flags], index=work.index, dtype=bool)
    work["poison_tier"] = [f[1] for f in flags]
    work["poison_rule"] = [f[2] for f in flags]

    removed_df = work[is_poison].copy().reset_index(drop=True)
    cleaned_df = work[~is_poison].copy().reset_index(drop=True)
    return cleaned_df, removed_df


def build_bipartite_graph(edges_df: pd.DataFrame) -> tuple[nx.Graph, set[str]]:
    """Build bipartite domain-to-pivot NetworkX graph avoiding node ID collisions."""
    graph = nx.Graph()
    if edges_df.empty:
        return graph, set()

    fqdn_col = "fqdn_norm" if "fqdn_norm" in edges_df.columns else "fqdn"
    itype_col = (
        "indicator_type_norm"
        if "indicator_type_norm" in edges_df.columns
        else "indicator_type"
    )
    val_col = "val_norm" if "val_norm" in edges_df.columns else "indicator_value"

    pairs = edges_df[[fqdn_col, itype_col, val_col]].drop_duplicates()
    dom_nodes_col = "dom:" + pairs[fqdn_col].astype(str)
    piv_nodes_col = "piv:" + pairs[itype_col].astype(str) + ":" + pairs[val_col].astype(str)

    dom_set = set(dom_nodes_col.tolist())
    graph.add_nodes_from(dom_set, bipartite=0)
    graph.add_nodes_from(set(piv_nodes_col.tolist()), bipartite=1)
    graph.add_edges_from(zip(dom_nodes_col.tolist(), piv_nodes_col.tolist()))
    return graph, dom_set


def compute_stage_metrics(
    edges_df: pd.DataFrame,
    universe_domains: set[str] | None = None,
    extract_top_clusters: int = 0,
    domains_meta: pd.DataFrame | None = None,
) -> tuple[dict, list[dict]]:
    """Compute cluster collapse/fragmentation metrics and optionally extract top clusters."""
    graph, dom_nodes = build_bipartite_graph(edges_df)
    edge_count = int(graph.number_of_edges())
    pivot_count = int(graph.number_of_nodes() - len(dom_nodes))

    components = list(nx.connected_components(graph)) if graph.number_of_nodes() > 0 else []
    comp_infos: list[tuple[int, set[str], set[str]]] = []
    for comp in components:
        c_doms = comp & dom_nodes
        if not c_doms:
            continue
        c_pivs = comp - c_doms
        comp_infos.append((len(c_doms), c_doms, c_pivs))

    comp_infos.sort(key=lambda item: item[0], reverse=True)
    dom_sizes = [sz for sz, _, _ in comp_infos]

    domain_count = len(dom_nodes)
    cluster_count = len(dom_sizes)
    multi_domain_clusters = sum(1 for sz in dom_sizes if sz >= 2)
    singleton_count = sum(1 for sz in dom_sizes if sz == 1)
    largest_size = dom_sizes[0] if dom_sizes else 0
    largest_share = (
        round((largest_size / domain_count) * 100.0, 2) if domain_count > 0 else 0.0
    )
    hhi = (
        round(sum((sz / domain_count) ** 2 for sz in dom_sizes), 6)
        if domain_count > 0
        else 0.0
    )
    isolated_domains = (
        max(0, len(universe_domains) - domain_count)
        if universe_domains is not None
        else 0
    )

    metrics = {
        "domain_nodes": int(domain_count),
        "pivot_nodes": int(pivot_count),
        "edge_count": int(edge_count),
        "cluster_count": int(cluster_count),
        "multi_domain_cluster_count": int(multi_domain_clusters),
        "singleton_count": int(singleton_count),
        "largest_cluster_size": int(largest_size),
        "largest_cluster_share_pct": float(largest_share),
        "top_10_cluster_sizes": [int(x) for x in dom_sizes[:10]],
        "hhi_concentration": float(hhi),
        "isolated_domains": int(isolated_domains),
    }

    clusters_out: list[dict] = []
    if extract_top_clusters > 0 and comp_infos:
        syn_map: dict[str, str] = {}
        if domains_meta is not None and not domains_meta.empty:
            syn_map = dict(
                zip(
                    domains_meta["fqdn"].astype(str).str.strip().str.lower(),
                    domains_meta["syndicate_code"].fillna("").astype(str),
                )
            )

        for idx, (sz, c_doms, c_pivs) in enumerate(comp_infos[:extract_top_clusters], start=1):
            raw_doms = sorted(d[4:] for d in c_doms)
            pages_cnt = sum(1 for d in raw_doms if d.endswith(".pages.dev"))
            primary_piv = max(c_pivs, key=lambda p: graph.degree(p)) if c_pivs else "piv:unknown:none"
            _, ptype, pval = primary_piv.split(":", 2)

            trackers = sorted(
                (p.split(":", 2)[2] for p in c_pivs if p.startswith("piv:tracker_id:")),
                key=lambda v: graph.degree(f"piv:tracker_id:{v}"),
                reverse=True,
            )[:5]
            livechats = sorted(
                (p.split(":", 2)[2] for p in c_pivs if p.startswith("piv:livechat_id:")),
                key=lambda v: graph.degree(f"piv:livechat_id:{v}"),
                reverse=True,
            )[:5]
            syn_codes = sorted({syn_map.get(d, "") for d in raw_doms if syn_map.get(d, "")})[:5]

            clusters_out.append(
                {
                    "cluster_id": f"CLU-{idx:04d}",
                    "domain_count": int(sz),
                    "pages_dev_count": int(pages_cnt),
                    "pages_dev_pct": round((pages_cnt / sz) * 100.0, 2) if sz > 0 else 0.0,
                    "pivot_count": int(len(c_pivs)),
                    "primary_pivot_type": ptype,
                    "primary_pivot_value": pval,
                    "top_trackers": trackers,
                    "top_livechats": livechats,
                    "syndicate_codes": syn_codes,
                    "sample_domains": raw_doms[:10],
                }
            )

    return metrics, clusters_out


def extract_bridge_demo_subgraph(
    strong_df: pd.DataFrame,
    bridge_value: str = "ln.run",
    max_domains_per_group: int = 6,
    max_groups: int = 4,
) -> dict:
    """Extract a real poisoned-pivot bridge subgraph illustrating collapse vs separation."""
    work = (
        strong_df
        if "val_norm" in strong_df.columns
        else _prepare_indicator_columns(strong_df)
    )
    bridge_norm = _strip_host_string(bridge_value) or bridge_value.strip().lower()
    bridge_rows = work[
        (work["val_norm"] == bridge_norm) | (work["val_raw_norm"] == bridge_norm)
    ]
    if bridge_rows.empty:
        return {
            "bridge_pivot": bridge_norm,
            "bridge_total_domains": 0,
            "nodes": [],
            "edges_before": [],
            "edges_after": [],
        }

    bridge_doms = sorted(bridge_rows["fqdn_norm"].unique().tolist())
    bridge_itype = str(bridge_rows["indicator_type_norm"].mode().iloc[0])
    bridge_node_id = f"piv:{bridge_itype}:{bridge_norm}"

    # Look at secondary identity pivots among domains attached to this bridge node.
    sec = work[
        work["fqdn_norm"].isin(set(bridge_doms))
        & work["indicator_type_norm"].isin(["tracker_id", "amp_target_host", "favicon_mmh3", "cert_san_hash"])
        & (work["val_norm"] != bridge_norm)
    ].copy()
    sec["piv_id"] = "piv:" + sec["indicator_type_norm"] + ":" + sec["val_norm"]

    chosen_groups: list[tuple[str, list[str]]] = []
    used_doms: set[str] = set()
    piv_counts = sec.groupby("piv_id")["fqdn_norm"].nunique().sort_values(ascending=False)
    for piv_id in piv_counts.index.tolist():
        cand_doms = [
            d
            for d in sorted(sec[sec["piv_id"] == piv_id]["fqdn_norm"].unique().tolist())
            if d not in used_doms
        ]
        if len(cand_doms) < 2:
            continue
        selected = cand_doms[:max_domains_per_group]
        chosen_groups.append((str(piv_id), selected))
        used_doms.update(selected)
        if len(chosen_groups) >= max_groups:
            break

    nodes: list[dict] = [
        {
            "id": bridge_node_id,
            "label": f"{bridge_itype}:{bridge_norm}",
            "kind": "poisoned_pivot",
            "group": "poisoned",
            "is_poisoned": True,
        }
    ]
    edges_before: list[tuple[str, str]] = []
    edges_after: list[tuple[str, str]] = []

    for g_idx, (piv_id, dom_list) in enumerate(chosen_groups, start=1):
        group_name = f"Cluster-{g_idx}"
        _, pt, pv = piv_id.split(":", 2)
        nodes.append(
            {
                "id": piv_id,
                "label": f"{pt}:{pv}",
                "kind": "clean_pivot",
                "group": group_name,
                "is_poisoned": False,
            }
        )
        for dom in dom_list:
            dom_id = f"dom:{dom}"
            nodes.append(
                {
                    "id": dom_id,
                    "label": dom,
                    "kind": "domain",
                    "group": group_name,
                    "is_poisoned": False,
                }
            )
            edges_before.append((dom_id, bridge_node_id))
            edges_before.append((dom_id, piv_id))
            edges_after.append((dom_id, piv_id))

    return {
        "bridge_pivot": bridge_norm,
        "bridge_type": bridge_itype,
        "bridge_total_domains": int(len(bridge_doms)),
        "groups_sampled": len(chosen_groups),
        "nodes": nodes,
        "edges_before": edges_before,
        "edges_after": edges_after,
    }


def run_graph_denoising(config_path: Path = DEFAULT_CONFIG_PATH) -> dict:
    """Run multi-stage graph denoising on PALANG.IN raw syndicate/indicator CSVs."""
    cfg = load_settings(config_path)
    paths = cfg.get("paths", {})
    gi_cfg = cfg.get("graph_intel", {})

    explicit_pivots = list(gi_cfg.get("poisoned_pivots", DEFAULT_EXPLICIT_POISONED_PIVOTS))
    extended_pivots = list(
        gi_cfg.get("extended_poisoned_pivots", DEFAULT_EXTENDED_POISONED_PIVOTS)
    )
    min_verif_len = int(gi_cfg.get("min_verification_token_len", 12))
    core_types = list(gi_cfg.get("core_identity_pivot_types", DEFAULT_CORE_PIVOT_TYPES))

    domains_df = pd.read_csv(
        paths["domains_csv"],
        usecols=["fqdn", "syndicate_code", "score"],
        dtype={"fqdn": str, "syndicate_code": str},
        low_memory=False,
    )
    syndicates_df = pd.read_csv(paths["syndicates_csv"], low_memory=False)
    ind_raw = pd.read_csv(paths["indicators_csv"], low_memory=False)

    ind_prep = _prepare_indicator_columns(ind_raw)
    non_net_all = ind_prep[
        ind_prep["indicator_type_norm"].isin(NON_NETWORK_INDICATOR_TYPES)
    ].copy()
    strong_mask = (
        ind_prep["is_strong_pivot"].astype(str).str.strip().str.lower() == "true"
    )
    strong_all = ind_prep[strong_mask].copy()
    universe_strong_doms = set(strong_all["fqdn_norm"].tolist())

    # Stage 1 & 2: Raw before denoising
    m_raw_all, _ = compute_stage_metrics(non_net_all)
    m_raw_strong, _ = compute_stage_metrics(strong_all, universe_domains=universe_strong_doms)

    # Stage 3: Explicit 4 poisoned pivots removed from strong pivots
    clean_explicit, removed_explicit = denoise_indicators_df(
        strong_all,
        explicit_pivots=explicit_pivots,
        extended_pivots=(),
        min_verification_len=0,
        mode="explicit",
    )
    m_explicit, _ = compute_stage_metrics(
        clean_explicit, universe_domains=universe_strong_doms
    )

    # Stage 4: Extended poisoned pivots + short/placeholder verification tokens removed
    clean_extended, removed_extended = denoise_indicators_df(
        strong_all,
        explicit_pivots=explicit_pivots,
        extended_pivots=extended_pivots,
        min_verification_len=min_verif_len,
        mode="extended",
    )
    m_extended, _ = compute_stage_metrics(
        clean_extended, universe_domains=universe_strong_doms
    )

    # Stage 5: High-precision core identity pivots (removes white-label favicons & generic CTA)
    clean_core = clean_extended[
        clean_extended["indicator_type_norm"].isin(core_types)
    ].copy()
    m_core, top_core_clusters = compute_stage_metrics(
        clean_core,
        universe_domains=universe_strong_doms,
        extract_top_clusters=200,
        domains_meta=domains_df,
    )

    # Audit explicit + top extended poisoned pivots across BOTH all rows and strong rows.
    _, removed_all_rows = denoise_indicators_df(
        ind_prep,
        explicit_pivots=explicit_pivots,
        extended_pivots=extended_pivots,
        min_verification_len=min_verif_len,
        mode="extended",
    )
    poison_audit: list[dict] = []
    for piv in explicit_pivots:
        p_norm = _strip_host_string(piv) or piv.strip().lower()
        sub_all = removed_all_rows[
            (removed_all_rows["poison_rule"] == p_norm)
            | (removed_all_rows["val_norm"] == p_norm)
            | (removed_all_rows["val_raw_norm"] == p_norm)
        ]
        sub_strong = removed_extended[
            (removed_extended["poison_rule"] == p_norm)
            | (removed_extended["val_norm"] == p_norm)
            | (removed_extended["val_raw_norm"] == p_norm)
        ]
        poison_audit.append(
            {
                "pivot": piv,
                "tier": "explicit",
                "indicator_types": sorted(sub_all["indicator_type_norm"].unique().tolist()),
                "all_rows_removed": int(len(sub_all)),
                "strong_rows_removed": int(len(sub_strong)),
                "unique_domains_affected": int(sub_all["fqdn_norm"].nunique()),
            }
        )

    top_ext_rules = (
        removed_extended[removed_extended["poison_tier"].isin(["extended", "placeholder"])]
        .groupby(["poison_tier", "poison_rule"])["fqdn_norm"]
        .agg(strong_rows="size", unique_domains="nunique")
        .sort_values("unique_domains", ascending=False)
        .head(15)
    )
    for (tier, rule), row in top_ext_rules.iterrows():
        poison_audit.append(
            {
                "pivot": str(rule),
                "tier": str(tier),
                "indicator_types": sorted(
                    removed_extended[removed_extended["poison_rule"] == rule][
                        "indicator_type_norm"
                    ]
                    .unique()
                    .tolist()
                ),
                "all_rows_removed": int(
                    (removed_all_rows["poison_rule"] == rule).sum()
                ),
                "strong_rows_removed": int(row["strong_rows"]),
                "unique_domains_affected": int(row["unique_domains"]),
            }
        )

    lcc_raw = m_raw_strong["largest_cluster_size"]
    deltas = {
        "lcc_reduction_explicit_4": int(lcc_raw - m_explicit["largest_cluster_size"]),
        "lcc_reduction_extended": int(lcc_raw - m_extended["largest_cluster_size"]),
        "lcc_reduction_core": int(lcc_raw - m_core["largest_cluster_size"]),
        "lcc_reduction_core_pct": round(
            ((lcc_raw - m_core["largest_cluster_size"]) / lcc_raw) * 100.0, 2
        )
        if lcc_raw > 0
        else 0.0,
        "clusters_gained_explicit_4": int(
            m_explicit["cluster_count"] - m_raw_strong["cluster_count"]
        ),
        "clusters_gained_extended": int(
            m_extended["cluster_count"] - m_raw_strong["cluster_count"]
        ),
        "clusters_gained_core": int(
            m_core["cluster_count"] - m_raw_strong["cluster_count"]
        ),
        "removed_explicit_strong_edges": int(len(removed_explicit)),
        "removed_extended_strong_edges": int(len(removed_extended)),
        "removed_extended_all_edges": int(len(removed_all_rows)),
    }

    bridge_demo = extract_bridge_demo_subgraph(strong_all, bridge_value="ln.run")
    if bridge_demo["bridge_total_domains"] == 0:
        bridge_demo = extract_bridge_demo_subgraph(strong_all, bridge_value="gambleaware.org")

    raw_syn_top10 = [
        {
            "syndicate_id": int(r["syndicate_id"]),
            "syndicate_code": str(r["syndicate_code"]),
            "primary_pivot_type": str(r["primary_pivot_type"]),
            "primary_pivot_value": str(r["primary_pivot_value"]),
            "domain_count": int(r["domain_count"]),
        }
        for _, r in syndicates_df.head(10).iterrows()
    ]

    summary = {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "explicit_poisoned_pivots": explicit_pivots,
        "core_identity_pivot_types": core_types,
        "total_domains_csv": int(len(domains_df)),
        "total_syndicates_csv": int(len(syndicates_df)),
        "total_indicator_rows": int(len(ind_raw)),
        "stages": {
            "raw_all_non_net": m_raw_all,
            "raw_strong_pivots": m_raw_strong,
            "denoised_explicit_4": m_explicit,
            "denoised_extended": m_extended,
            "high_precision_core": m_core,
        },
        "deltas": deltas,
        "poisoned_pivot_audit": poison_audit,
        "raw_syndicates_top10": raw_syn_top10,
        "top_core_clusters": top_core_clusters[:25],
        "bridge_demo_subgraph": bridge_demo,
    }

    summary_path = Path(
        paths.get("graph_denoising_json", "data/processed/graph_denoising_summary.json")
    )
    clusters_csv_path = Path(
        paths.get("denoised_clusters_csv", "data/processed/denoised_clusters.csv")
    )
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    clusters_df = pd.DataFrame(
        [
            {
                "cluster_id": c["cluster_id"],
                "domain_count": c["domain_count"],
                "pages_dev_count": c["pages_dev_count"],
                "pages_dev_pct": c["pages_dev_pct"],
                "pivot_count": c["pivot_count"],
                "primary_pivot_type": c["primary_pivot_type"],
                "primary_pivot_value": c["primary_pivot_value"],
                "top_trackers": ";".join(c["top_trackers"]),
                "top_livechats": ";".join(c["top_livechats"]),
                "syndicate_codes": ";".join(c["syndicate_codes"]),
                "sample_domains": ";".join(c["sample_domains"]),
            }
            for c in top_core_clusters
        ]
    )
    clusters_df.to_csv(clusters_csv_path, index=False)
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run PALANG.IN Graph-Denoising against poisoned syndicate pivots."
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    args = parser.parse_args()

    summary = run_graph_denoising(config_path=args.config)
    print(
        json.dumps(
            {
                "stages": summary["stages"],
                "deltas": summary["deltas"],
                "poisoned_pivot_audit": summary["poisoned_pivot_audit"][:6],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
