"""Unit and integration tests for PALANG.IN Fase 1 data preparation."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
import yaml

import src.data_prep.fetch_negatives as fetch_neg_mod
from src.data_prep.build_dataset import (
    build_datasets,
    extract_group_key,
    verify_no_leakage,
)
from src.data_prep.fetch_negatives import (
    canonicalize_pages_dev,
    clean_and_filter_pages_dev,
    is_suspicious_domain,
    is_unambiguous_gambling_or_adult,
    is_valid_hostname,
    load_tranco_csv,
    normalize_domain,
    run_fetch_negatives,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_normalize_domain_cases() -> None:
    assert normalize_domain("https://www.TokoBudi.id/") == "tokobudi.id"
    assert normalize_domain("http://TOKOBUDI.id:8080/path?a=1#top") == "tokobudi.id"
    assert normalize_domain("https://www.rtp.tokobudi.id/Slot") == "rtp.tokobudi.id"
    assert normalize_domain("*.example.pages.dev.") == "example.pages.dev"
    assert normalize_domain("www.com") == "www.com"
    assert normalize_domain("user:pass@sub.domain.org:443/abc") == "sub.domain.org"


def test_is_valid_hostname() -> None:
    assert is_valid_hostname("google.com")
    assert is_valid_hostname("vite-docs.pages.dev")
    assert is_valid_hostname("xn--bcher-kva.example")
    assert not is_valid_hostname("192.168.1.1")
    assert not is_valid_hostname("2001:db8::1")
    assert not is_valid_hostname("localhost")
    assert not is_valid_hostname("bad_host.com")
    assert not is_valid_hostname("-leading.com")
    assert not is_valid_hostname("a" * 64 + ".com")
    assert not is_valid_hostname("domain.123")


def test_canonicalize_pages_dev() -> None:
    assert canonicalize_pages_dev("https://a1b2c3d4.my-project.pages.dev/docs") == "my-project.pages.dev"
    assert canonicalize_pages_dev("docs.my-project.pages.dev") == "docs.my-project.pages.dev"
    assert canonicalize_pages_dev("pages.dev") is None
    assert canonicalize_pages_dev("example.com") is None


def test_extract_group_key() -> None:
    assert extract_group_key("sub.example.com") == "example.com"
    assert extract_group_key("shop.toko.co.id") == "toko.co.id"
    assert extract_group_key("ecaa019e.ceo-servertogel.pages.dev") == "ceo-servertogel.pages.dev"
    assert extract_group_key("promo-slotgacor.b-cdn.net") == "promo-slotgacor.b-cdn.net"
    assert extract_group_key("b-cdn.net") == "b-cdn.net"


def test_is_suspicious_domain_judol_vs_benign_traps() -> None:
    malicious = [
        "slotgacor88.pages.dev",
        "login-briototo.pages.dev",
        "betifycasino24-com-95d6f1.pages.dev",
        "alexistogel-club.com",
        "link-alternatif-zeus88.pages.dev",
    ]
    for dom in malicious:
        flag, _ = is_suspicious_domain(dom, strict=False)
        assert flag, f"Expected suspicious domain to be flagged: {dom}"

    benign_traps = [
        "tailwind.pages.dev",
        "alphabet.pages.dev",
        "sloth-ui.pages.dev",
        "totoro-gallery.pages.dev",
        "windows-tools.pages.dev",
        "vite-docs.pages.dev",
        "better-auth.pages.dev",
        "bethesda-mods.pages.dev",
        "timeslot.pages.dev",
        "prototype-kit.pages.dev",
    ]
    for dom in benign_traps:
        flag_base, reason_base = is_suspicious_domain(dom, strict=False)
        flag_strict, reason_strict = is_suspicious_domain(dom, strict=True)
        assert not flag_base, f"Benign trap falsely flagged (base): {dom} ({reason_base})"
        assert not flag_strict, f"Benign trap falsely flagged (strict): {dom} ({reason_strict})"


def test_clean_and_filter_pages_dev() -> None:
    candidates = [
        ("deadbeef.clean-docs.pages.dev", "github_api"),
        ("clean-docs.pages.dev", "crux_top_lists"),
        ("slotgacor88.pages.dev", "github_api"),
        ("known-bad.pages.dev", "hackernews"),
        ("pages.dev", "github_api"),
        ("invalid_host.pages.dev", "github_api"),
        ("my-portfolio-com-a1b2c3.pages.dev", "crux_top_lists"),
        ("astro-starter.pages.dev", "npm_registry"),
    ]
    kept, stats = clean_and_filter_pages_dev(
        candidates,
        pos_fqdns={"known-bad.pages.dev"},
        pos_pages_projects={"known-bad.pages.dev"},
    )
    kept_dict = dict(kept)
    assert set(kept_dict.keys()) == {"clean-docs.pages.dev", "astro-starter.pages.dev"}
    # Higher-priority github_api provenance wins over crux_top_lists
    assert kept_dict["clean-docs.pages.dev"] == "github_api"
    assert stats["dropped_positive_overlap"] == 1
    assert stats["dropped_duplicate"] == 1


def test_build_datasets_synthetic_no_leakage(tmp_path: Path) -> None:
    domains_csv = tmp_path / "domains.csv"
    tranco_csv = tmp_path / "tranco_top100k.csv"
    pages_csv = tmp_path / "legitimate_pages_dev.csv"
    out_dir = tmp_path / "processed"

    pos_rows = [
        {"fqdn": "google.co.id", "score": 100},  # noisy positive in Tranco <= 10k
        {"fqdn": "wa.me", "score": 100},  # known benign infra
        {"fqdn": "promo-slotgacor.b-cdn.net", "score": 95},  # cloud sublabel positive
    ]
    for i in range(12):
        pos_rows.append({"fqdn": f"slotgacor{i}.com", "score": 90})
        pos_rows.append({"fqdn": f"sub.slotgacor{i}.com", "score": 88})  # shared group_key
        pos_rows.append({"fqdn": f"togel{i}.pages.dev", "score": 95})
    pd.DataFrame(pos_rows).to_csv(domains_csv, index=False)

    tranco_rows = [
        (1, "google.com"),
        (100, "google.co.id"),
        (200, "wa.me"),
        (500, "b-cdn.net"),  # must stay negative despite promo-slotgacor.b-cdn.net
        (20000, "slotgacor0.com"),  # overlaps pos -> drop
        (25000, "judol-leak-togel99.com"),  # lower rank suspicious keyword -> drop
    ]
    for i in range(15):
        tranco_rows.append((1000 + i, f"clean-site-{i}.org"))
    pd.DataFrame(tranco_rows).to_csv(tranco_csv, index=False, header=False)

    pages_rows = [
        {"domain": "togel0.pages.dev", "source": "github_api", "collected_at": "2026-12-07T00:00:00Z"},
        {"domain": "badslot.pages.dev", "source": "github_api", "collected_at": "2026-12-07T00:00:00Z"},
    ]
    for i in range(12):
        pages_rows.append(
            {
                "domain": f"clean-project-{i}.pages.dev",
                "source": "github_api",
                "collected_at": "2026-12-07T00:00:00Z",
            }
        )
    pd.DataFrame(pages_rows).to_csv(pages_csv, index=False)

    summary = build_datasets(
        domains_csv=domains_csv,
        tranco_csv=tranco_csv,
        legitimate_pages_dev_csv=pages_csv,
        processed_dir=out_dir,
        tranco_safe_rank_cutoff=10_000,
        seed=42,
    )
    assert all(summary["leakage_checks"].values())

    train_df = pd.read_csv(out_dir / "train.csv")
    val_df = pd.read_csv(out_dir / "val.csv")
    test_df = pd.read_csv(out_dir / "test.csv")
    test_pd_df = pd.read_csv(out_dir / "test_pages_dev.csv")

    verify_no_leakage(train_df, val_df, test_df)
    all_df = pd.concat([train_df, val_df, test_df], ignore_index=True)

    # b-cdn.net stays negative; promo-slotgacor.b-cdn.net stays positive; google.co.id stays negative
    row_map = dict(zip(all_df["fqdn"], all_df["label"]))
    assert row_map["b-cdn.net"] == 0
    assert row_map["promo-slotgacor.b-cdn.net"] == 1
    assert row_map["google.co.id"] == 0
    assert "judol-leak-togel99.com" not in row_map
    assert "badslot.pages.dev" not in row_map
    assert len(test_pd_df) == int((test_df["is_pages_dev"] == 1).sum())


def test_unambiguous_gambling_and_seo_spam_filters() -> None:
    flagged_tranco = [
        "bet365.com",
        "bet88.ph",
        "takbet.com",
        "okbet.com",
        "pornhub.com",
        "kingbokep.tv",
        "jugabet-apuesta.cl",
    ]
    for dom in flagged_tranco:
        flag, _ = is_unambiguous_gambling_or_adult(dom)
        assert flag, f"Expected unambiguous gambling/adult hit: {dom}"

    preserved_tranco = [
        "qq.com",
        "jp.net",
        "goo-net.com",
        "nitori-net.jp",
        "klikbca.com",
        "alphabet.com",
        "better.com",
        "bethesda.net",
    ]
    for dom in preserved_tranco:
        flag, reason = is_unambiguous_gambling_or_adult(dom)
        assert not flag, f"Benign domain falsely flagged by unambiguous filter: {dom} ({reason})"

    for seo_spam in (
        "affordable-auto-insurance-agency-akron.pages.dev",
        "low-cost-car-insurance-llc.pages.dev",
    ):
        flag, reason = is_suspicious_domain(seo_spam, strict=False)
        assert flag and reason == "seo_spam_insurance"


def test_fetch_negatives_preserves_existing_file_on_network_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    domains_csv = tmp_path / "domains.csv"
    tranco_csv = tmp_path / "tranco_top100k.csv"
    backup_csv = tmp_path / "tranco_top1m.csv"
    pages_csv = tmp_path / "legitimate_pages_dev.csv"
    summary_json = tmp_path / "fetch_summary.json"
    cfg_yaml = tmp_path / "settings.yaml"

    pd.DataFrame([{"fqdn": "slotgacor88.com", "score": 100}]).to_csv(domains_csv, index=False)
    pd.DataFrame([(1, "google.com"), (2, "cloudflare.com")]).to_csv(
        tranco_csv, index=False, header=False
    )
    original_content = (
        "domain,source,collected_at\n"
        "existing-docs.pages.dev,github_api,2026-12-07T00:00:00Z\n"
    )
    pages_csv.write_text(original_content, encoding="utf-8")

    cfg_yaml.write_text(
        yaml.safe_dump(
            {
                "paths": {
                    "domains_csv": str(domains_csv),
                    "tranco_csv": str(tranco_csv),
                    "tranco_backup_csv": str(backup_csv),
                    "legitimate_pages_dev_csv": str(pages_csv),
                    "fetch_summary_json": str(summary_json),
                },
                "data_prep": {
                    "tranco_url": "https://example.invalid/tranco.zip",
                    "tranco_top_n": 100,
                    "tranco_safe_rank_cutoff": 10,
                    "min_pages_dev_count": 500,
                    "target_pages_dev_count": 1000,
                    "request_timeout_sec": 5,
                },
            }
        ),
        encoding="utf-8",
    )

    for fn_name in (
        "collect_hackernews_pages_dev",
        "collect_github_pages_dev",
        "collect_npm_pages_dev",
        "collect_crates_pages_dev",
        "collect_wikidata_pages_dev",
        "collect_crux_pages_dev",
        "collect_wayback_pages_dev",
    ):
        monkeypatch.setattr(fetch_neg_mod, fn_name, lambda *a, **kw: ([], "simulated network error"))

    summary = run_fetch_negatives(config_path=cfg_yaml, offline=False)
    assert summary["preserved_existing_file"] is True
    assert pages_csv.read_text(encoding="utf-8") == original_content


def test_real_generated_datasets_integrity() -> None:
    tranco_csv = PROJECT_ROOT / "data/raw/tranco_top100k.csv"
    pages_csv = PROJECT_ROOT / "data/raw/legitimate_pages_dev.csv"
    domains_csv = PROJECT_ROOT / "data/raw/domains.csv"
    processed_dir = PROJECT_ROOT / "data/processed"

    for required in (
        tranco_csv,
        pages_csv,
        processed_dir / "train.csv",
        processed_dir / "val.csv",
        processed_dir / "test.csv",
        processed_dir / "test_pages_dev.csv",
        processed_dir / "dataset_summary.json",
    ):
        assert required.exists(), f"Missing generated artifact: {required}"

    tranco_df = load_tranco_csv(tranco_csv)
    assert len(tranco_df) == 100_000
    tranco_doms = set(tranco_df["domain"].astype(str).str.lower())
    assert len(tranco_doms) == 100_000
    assert "qq.com" in tranco_doms
    for bad in ("bet365.com", "bet88.ph", "pornhub.com"):
        assert bad not in tranco_doms

    pages_df = pd.read_csv(pages_csv, dtype=str)
    assert len(pages_df) >= 500
    assert pages_df["domain"].nunique() == len(pages_df)
    assert pages_df["domain"].str.endswith(".pages.dev").all()
    assert not (pages_df["domain"] == "pages.dev").any()
    assert not pages_df["domain"].str.contains("insurance", case=False).any()

    raw_pos = set(
        pd.read_csv(domains_csv, usecols=["fqdn"], dtype=str)["fqdn"]
        .dropna()
        .map(normalize_domain)
    )
    assert len(set(pages_df["domain"]) & raw_pos) == 0
    for dom in pages_df["domain"].tolist():
        susp, reason = is_suspicious_domain(dom, strict=False)
        assert not susp, f"Suspicious domain leaked into legitimate_pages_dev.csv: {dom} ({reason})"

    train_df = pd.read_csv(processed_dir / "train.csv")
    val_df = pd.read_csv(processed_dir / "val.csv")
    test_df = pd.read_csv(processed_dir / "test.csv")
    test_pd_df = pd.read_csv(processed_dir / "test_pages_dev.csv")

    checks = verify_no_leakage(train_df, val_df, test_df)
    assert all(checks.values())
    assert len(test_pd_df) == int((test_df["is_pages_dev"] == 1).sum())
    assert (test_pd_df["label"] == 1).sum() > 0
    assert (test_pd_df["label"] == 0).sum() > 0

    summary = json.loads((processed_dir / "dataset_summary.json").read_text(encoding="utf-8"))
    assert all(summary["leakage_checks"].values())
