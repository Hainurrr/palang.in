"""Unit and integration tests for PALANG.IN Fase 3 Graph-Denoising & Chokepoint Mapper."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from src.dashboard.app import compute_denoising_highlights
from src.graph_intel.chokepoint_mapper import (
    build_ip_asn_map,
    is_cloudflare_cidr,
    is_cloudflare_ip,
    is_global_public_ip,
    map_chokepoints_from_frames,
)
from src.graph_intel.graph_denoiser import (
    classify_poisoned_pivot,
    compute_stage_metrics,
    denoise_indicators_df,
    normalize_indicator_value,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_normalize_and_classify_poisoned_pivots() -> None:
    assert normalize_indicator_value("cta_target_host", "https://www.GambleAware.org/help") == "gambleaware.org"
    assert normalize_indicator_value("cta_target_host", "https://LN.RUN/abc") == "ln.run"
    assert normalize_indicator_value("tracker_id", " GTM-KL7BC3L ") == "gtm-kl7bc3l"

    assert classify_poisoned_pivot("cta_target_host", "www.gambleaware.org") == (
        True,
        "explicit",
        "gambleaware.org",
    )
    assert classify_poisoned_pivot("cta_target_host", "ln.run") == (
        True,
        "explicit",
        "ln.run",
    )
    assert classify_poisoned_pivot("google_site_verification", "#") == (
        True,
        "explicit",
        "#",
    )
    assert classify_poisoned_pivot("google_site_verification", "your-verification-code") == (
        True,
        "explicit",
        "your-verification-code",
    )
    assert classify_poisoned_pivot("google_site_verification", "abc123") == (
        True,
        "placeholder",
        "short_verification_token",
    )
    assert classify_poisoned_pivot("tracker_id", "gtm-kl7bc3l") == (False, "", "")


def test_synthetic_supercluster_collapse_prevented() -> None:
    rows: list[dict] = []
    # 4 distinct 5-domain syndicates artificially glued together by the 4 explicit poisoned pivots.
    for grp in range(1, 5):
        for i in range(1, 6):
            dom = f"judol-g{grp}-d{i}.pages.dev"
            rows.append(
                {
                    "fqdn": dom,
                    "indicator_type": "tracker_id",
                    "indicator_value": f"gtm-grp{grp}",
                    "is_strong_pivot": True,
                }
            )
            rows.append(
                {
                    "fqdn": dom,
                    "indicator_type": "cta_target_host",
                    "indicator_value": "ln.run" if grp % 2 == 0 else "www.gambleaware.org",
                    "is_strong_pivot": True,
                }
            )
            rows.append(
                {
                    "fqdn": dom,
                    "indicator_type": "google_site_verification",
                    "indicator_value": "#" if grp <= 2 else "your-verification-code",
                    "is_strong_pivot": True,
                }
            )
        # Bridge across groups 2 and 3 too so all 4 collapse into 1 super-cluster before denoising
        if grp == 2:
            rows.append(
                {
                    "fqdn": "judol-g2-d1.pages.dev",
                    "indicator_type": "cta_target_host",
                    "indicator_value": "www.gambleaware.org",
                    "is_strong_pivot": True,
                }
            )
            rows.append(
                {
                    "fqdn": "judol-g2-d2.pages.dev",
                    "indicator_type": "google_site_verification",
                    "indicator_value": "your-verification-code",
                    "is_strong_pivot": True,
                }
            )

    raw_df = pd.DataFrame(rows)
    raw_df["fqdn_norm"] = raw_df["fqdn"]
    raw_df["indicator_type_norm"] = raw_df["indicator_type"]
    raw_df["val_norm"] = [
        normalize_indicator_value(t, v)
        for t, v in zip(raw_df["indicator_type"], raw_df["indicator_value"])
    ]

    before_metrics, _ = compute_stage_metrics(raw_df)
    assert before_metrics["cluster_count"] == 1
    assert before_metrics["largest_cluster_size"] == 20

    cleaned_df, removed_df = denoise_indicators_df(raw_df, mode="explicit")
    after_metrics, _ = compute_stage_metrics(cleaned_df)
    assert len(removed_df) == 42
    assert after_metrics["cluster_count"] == 4
    assert after_metrics["largest_cluster_size"] == 5
    assert not cleaned_df["val_norm"].isin({"ln.run", "#", "your-verification-code", "gambleaware.org"}).any()


def test_cloudflare_ip_filtering_and_asn_fallback() -> None:
    assert is_cloudflare_cidr("104.21.16.1") is True
    assert is_cloudflare_cidr("172.66.47.150") is True
    assert is_cloudflare_cidr("2606:4700:3030::1") is True
    assert is_cloudflare_cidr("209.74.68.3") is False
    assert is_global_public_ip("192.168.1.1") is False
    assert is_global_public_ip("209.74.68.3") is True
    assert is_global_public_ip("not-an-ip") is False

    ind = pd.DataFrame(
        [
            {"fqdn": "a.com", "indicator_type": "ip", "indicator_value": "207.89.22.11"},
            {"fqdn": "a.com", "indicator_type": "asn", "indicator_value": "as13335"},
            {"fqdn": "b.com", "indicator_type": "ip", "indicator_value": "45.194.53.52"},
            {"fqdn": "b.com", "indicator_type": "asn", "indicator_value": "as209242"},
            {"fqdn": "c.com", "indicator_type": "ip", "indicator_value": "209.74.68.3"},
            {"fqdn": "c.com", "indicator_type": "asn", "indicator_value": "as22612"},
        ]
    )
    asn_map = build_ip_asn_map(ind)
    assert is_cloudflare_ip("207.89.22.11", asn_map.get("207.89.22.11")) is True
    assert is_cloudflare_ip("45.194.53.52", asn_map.get("45.194.53.52")) is True
    assert is_cloudflare_ip("209.74.68.3", asn_map.get("209.74.68.3")) is False


def test_synthetic_map_chokepoints_from_frames() -> None:
    domains_df = pd.DataFrame(
        [
            {"fqdn": "alpha1.pages.dev", "syndicate_code": "SYN-1", "score": 100},
            {"fqdn": "alpha2.pages.dev", "syndicate_code": "SYN-1", "score": 98},
            {"fqdn": "alpha3.pages.dev", "syndicate_code": "SYN-2", "score": 95},
            {"fqdn": "beta1.com", "syndicate_code": "SYN-2", "score": 90},
        ]
    )
    indicators_df = pd.DataFrame(
        [
            {"fqdn": "alpha1.pages.dev", "indicator_type": "tracker_id", "indicator_value": "g-trk1", "is_strong_pivot": True},
            {"fqdn": "alpha2.pages.dev", "indicator_type": "tracker_id", "indicator_value": "g-trk1", "is_strong_pivot": True},
            {"fqdn": "alpha3.pages.dev", "indicator_type": "tracker_id", "indicator_value": "g-trk1", "is_strong_pivot": True},
            {"fqdn": "alpha1.pages.dev", "indicator_type": "livechat_id", "indicator_value": "lc_1001", "is_strong_pivot": True},
            {"fqdn": "beta1.com", "indicator_type": "livechat_id", "indicator_value": "lc_1001", "is_strong_pivot": True},
            {"fqdn": "alpha1.pages.dev", "indicator_type": "ip", "indicator_value": "104.21.16.1", "is_strong_pivot": False},
            {"fqdn": "alpha1.pages.dev", "indicator_type": "asn", "indicator_value": "as13335", "is_strong_pivot": False},
            {"fqdn": "beta1.com", "indicator_type": "ip", "indicator_value": "209.74.68.3", "is_strong_pivot": False},
            {"fqdn": "beta1.com", "indicator_type": "asn", "indicator_value": "as22612", "is_strong_pivot": False},
            {"fqdn": "alpha1.pages.dev", "indicator_type": "cta_target_host", "indicator_value": "ln.run", "is_strong_pivot": True},
        ]
    )
    summary, csv_df = map_chokepoints_from_frames(domains_df, indicators_df, top_k=10)
    cats = summary["categories"]
    assert cats["tracker_id"][0]["chokepoint_value"] == "g-trk1"
    assert cats["tracker_id"][0]["domain_count"] == 3
    assert cats["tracker_id"][0]["cumulative_coverage_pct"] == 100.0
    assert cats["livechat_id"][0]["chokepoint_value"] == "lc_1001"
    assert [r["chokepoint_value"] for r in cats["non_cloudflare_ip"]] == ["209.74.68.3"]
    assert cats["pages_dev_cluster"][0]["domain_count"] == 3
    assert not csv_df.empty


def test_real_graph_intel_outputs_and_dashboard_helpers() -> None:
    gd_path = PROJECT_ROOT / "data/processed/graph_denoising_summary.json"
    cp_path = PROJECT_ROOT / "data/processed/chokepoints_summary.json"
    cp_csv_path = PROJECT_ROOT / "data/processed/top_chokepoints.csv"
    clu_csv_path = PROJECT_ROOT / "data/processed/denoised_clusters.csv"

    for p in (gd_path, cp_path, cp_csv_path, clu_csv_path):
        assert p.exists(), f"Missing Fase 3 output artifact: {p}"

    gd = json.loads(gd_path.read_text(encoding="utf-8"))
    cp = json.loads(cp_path.read_text(encoding="utf-8"))

    # All 4 explicit poisoned pivots audited and removed
    audit_map = {item["pivot"]: item for item in gd["poisoned_pivot_audit"]}
    for piv in ("ln.run", "#", "your-verification-code", "gambleaware.org"):
        assert piv in audit_map
        assert audit_map[piv]["all_rows_removed"] > 0

    stages = gd["stages"]
    assert (
        stages["raw_strong_pivots"]["largest_cluster_size"]
        > stages["denoised_explicit_4"]["largest_cluster_size"]
        >= stages["denoised_extended"]["largest_cluster_size"]
        > stages["high_precision_core"]["largest_cluster_size"]
    )
    assert stages["high_precision_core"]["cluster_count"] > stages["raw_strong_pivots"]["cluster_count"]

    # Top 100 tracker coverage ~55.7%
    kpis = cp["kpis"]
    assert kpis["top_k_tracker_coverage_pct"] > 50.0
    assert len(cp["categories"]["tracker_id"]) == 100
    assert len(cp["categories"]["livechat_id"]) == 100
    assert len(cp["categories"]["non_cloudflare_ip"]) == 100
    assert len(cp["categories"]["pages_dev_cluster"]) == 100

    # Non-Cloudflare IP list must have zero Cloudflare CIDRs or CF ASNs
    for item in cp["categories"]["non_cloudflare_ip"]:
        ip_val = item["chokepoint_value"]
        assert is_global_public_ip(ip_val)
        assert not is_cloudflare_cidr(ip_val)
        assert item["primary_asn"] not in {"as13335", "as209242"}

    hl = compute_denoising_highlights(gd, cp)
    assert hl["lcc_reduction_core_pct"] > 70.0
    assert hl["top_k_tracker_coverage_pct"] > 50.0
