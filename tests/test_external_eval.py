"""Synthetic unit tests for PALANG.IN external Dorkly hold-out evaluation."""

from __future__ import annotations

import json
from pathlib import Path

from scripts.eval_external_dorkly import (
    clean_and_normalize_domain,
    extract_suffix,
    load_dorkly_domains,
    load_local_reference_domains,
    main,
    run_external_evaluation,
)
from src.dns_firewall.classifier_client import DomainClassifierClient


def test_clean_normalize_and_multi_format_dorkly_loading(tmp_path: Path) -> None:
    assert clean_and_normalize_domain("  'HTTPS://WWW.SlotGacor88.Pages.Dev:8443/amp?ref=1#top', ") == "slotgacor88.pages.dev"
    assert clean_and_normalize_domain("http://JUDOL-MAXWIN.COM/promo") == "judol-maxwin.com"
    assert clean_and_normalize_domain("192.168.1.50") == ""
    assert clean_and_normalize_domain("localhost") == ""
    assert clean_and_normalize_domain("not_a_domain") == ""
    assert clean_and_normalize_domain("") == ""

    assert extract_suffix("alpha.pages.dev") == "pages.dev"
    assert extract_suffix("portal.kemkes.go.id") == "go.id"
    assert extract_suffix("slot88.xyz") == "xyz"

    dorkly_dir = tmp_path / "dorkly"
    dorkly_dir.mkdir()

    # Noise/metadata files that must be excluded automatically
    (dorkly_dir / "snapshot.json").write_text('{"domains": ["ignored-snap.com"]}', encoding="utf-8")
    (dorkly_dir / "rejected.json").write_text('[{"domain": "ignored-rej.com", "verdict": "non_judol"}]', encoding="utf-8")
    (dorkly_dir / "candidate_domains.txt").write_text("ignored-cand.com\n", encoding="utf-8")

    # Multi-format confirmed inputs (.csv, .json, .jsonl, .txt)
    (dorkly_dir / "extra_domains.txt").write_text(
        "# header comment\n"
        "  https://www.AlphaSlot.XYZ/login  \n"
        "127.0.0.1\n"
        "alphaslot.xyz\n",
        encoding="utf-8",
    )
    (dorkly_dir / "batch.csv").write_text(
        "domain,verdict,score,title\n"
        "https://betwin99.top:8080/play,judol,0.82,BetWin Portal\n"
        "clean-news.org,non_judol,0.12,Daily News\n"
        "dead-site.net,dead,0.00,\n",
        encoding="utf-8",
    )
    (dorkly_dir / "records.json").write_text(
        json.dumps(
            {
                "items": [
                    {"fqdn": "pages-gacor.pages.dev", "verdict": "judol"},
                    {"fqdn": "benign-blog.org", "verdict": "non_judol"},
                ]
            }
        ),
        encoding="utf-8",
    )
    (dorkly_dir / "stream.jsonl").write_text(
        json.dumps({"url": "http://www.toto88live.site/daftar"}) + "\n"
        + json.dumps("alphaslot.xyz") + "\n",
        encoding="utf-8",
    )

    loaded = load_dorkly_domains(dorkly_dir)
    assert loaded["status"] == "ok"
    assert loaded["domains"] == [
        "alphaslot.xyz",
        "betwin99.top",
        "pages-gacor.pages.dev",
        "toto88live.site",
    ]
    assert loaded["filtered_out_non_judol"] == 3
    assert loaded["invalid_entries"] == 1
    assert loaded["duplicate_entries"] == 2
    assert loaded["metadata_by_domain"]["betwin99.top"]["dorkly_score"] == 0.82
    assert loaded["metadata_by_domain"]["betwin99.top"]["dorkly_title"] == "BetWin Portal"


def test_external_eval_metrics_overlap_thresholds_and_aggregate_json(tmp_path: Path) -> None:
    local_root = tmp_path / "repo"
    (local_root / "data" / "processed").mkdir(parents=True)
    (local_root / "data" / "raw").mkdir(parents=True)
    (local_root / "data" / "processed" / "train.csv").write_text(
        "fqdn,label\nseen-slot.com,1\n", encoding="utf-8"
    )
    (local_root / "data" / "processed" / "val.csv").write_text(
        "fqdn,label\nseen-val.pages.dev,1\n", encoding="utf-8"
    )

    dorkly_dir = tmp_path / "dorkly_sample"
    dorkly_dir.mkdir()
    sample_domains = [
        "seen-slot.com",            # overlap train -> score 0.95 (BLOCKED)
        "seen-val.pages.dev",       # overlap val -> score 0.92 (BLOCKED)
        "unseen-pd1.pages.dev",     # unseen pages.dev -> score 0.94 (BLOCKED)
        "unseen-pd2.pages.dev",     # unseen pages.dev -> score 0.40 (MISSED)
        "unseen-gacor.xyz",         # unseen -> score 0.99 (BLOCKED)
        "000123.xyz",               # unseen numeric FN -> score 0.15 (MISSED)
        "ab12.top",                 # unseen short FN -> score 0.25 (MISSED)
        "near-miss-win.site",       # unseen borderline FN -> score 0.84 (MISSED)
        "clean-portal-indo.org",    # unseen hyphenated FN -> score 0.35 (MISSED)
        "sub1.kemkes.go.id",        # unseen .go.id -> score 0.94 (< 0.97 -> MISSED)
        "sub2.kampus.ac.id",        # unseen .ac.id -> score 0.98 (>= 0.97 -> BLOCKED)
        "brandclean01.com",         # unseen generic stealth -> score 0.55 (MISSED)
        "brandclean02.com",         # unseen generic stealth -> score 0.56 (MISSED)
        "brandclean03.com",         # unseen generic stealth -> score 0.57 (MISSED)
        "brandclean04.com",         # unseen generic stealth -> score 0.58 (MISSED)
        "brandclean05.com",         # unseen generic stealth -> score 0.59 (MISSED)
        "brandclean06.com",         # unseen generic stealth -> score 0.60 (MISSED)
    ]
    (dorkly_dir / "judol_domains.txt").write_text(
        "\n".join(sample_domains) + "\n", encoding="utf-8"
    )

    scores = {
        "seen-slot.com": 0.95,
        "seen-val.pages.dev": 0.92,
        "unseen-pd1.pages.dev": 0.94,
        "unseen-pd2.pages.dev": 0.40,
        "unseen-gacor.xyz": 0.99,
        "000123.xyz": 0.15,
        "ab12.top": 0.25,
        "near-miss-win.site": 0.84,
        "clean-portal-indo.org": 0.35,
        "sub1.kemkes.go.id": 0.94,
        "sub2.kampus.ac.id": 0.98,
        "brandclean01.com": 0.55,
        "brandclean02.com": 0.56,
        "brandclean03.com": 0.57,
        "brandclean04.com": 0.58,
        "brandclean05.com": 0.59,
        "brandclean06.com": 0.60,
    }
    mock_clf = DomainClassifierClient(
        score_fn=lambda d: scores[d],
        threshold=0.89,
        backend="openvino_int8",
        cache_max_size=1,
        cache_ttl_sec=0.0,
        protected_suffixes=["go.id", "ac.id", "mil.id", "sch.id"],
        protected_suffix_threshold=0.97,
    )

    local_refs = load_local_reference_domains(project_root=local_root)
    out_json = tmp_path / "processed" / "dorkly_external_eval.json"
    report = run_external_evaluation(
        dorkly_dir=dorkly_dir,
        output_json=out_json,
        project_root=local_root,
        classifier=mock_clf,
        local_refs=local_refs,
        warmup=True,
        fn_sample_limit=10,
    )

    assert report["status"] == "ok"
    assert report["dataset_counts"]["total_unique_valid"] == 17
    assert report["dataset_counts"]["overlap_train_count"] == 1
    assert report["dataset_counts"]["overlap_all_local_count"] == 2
    assert report["dataset_counts"]["strict_unseen_count"] == 15

    # Blocked overall: seen-slot.com, seen-val.pages.dev, unseen-pd1.pages.dev, unseen-gacor.xyz, sub2.kampus.ac.id => 5/17
    assert report["overall_metrics"]["detected_blocked"] == 5
    assert report["overall_metrics"]["missed_allowed"] == 12
    assert abs(report["overall_metrics"]["detection_rate_recall"] - (5 / 17)) < 1e-5

    # Blocked strict unseen: unseen-pd1.pages.dev, unseen-gacor.xyz, sub2.kampus.ac.id => 3/15
    assert report["strict_unseen_metrics"]["total"] == 15
    assert report["strict_unseen_metrics"]["detected_blocked"] == 3
    assert abs(report["strict_unseen_metrics"]["detection_rate_recall"] - 0.2) < 1e-5

    # Protected suffix guardrail (0.97): sub1.kemkes.go.id (0.94) allowed, sub2.kampus.ac.id (0.98) blocked
    prot = report["protected_suffix_metrics"]
    assert prot["threshold"] == 0.97
    assert prot["total"] == 2
    assert prot["detected_blocked"] == 1
    assert prot["missed_allowed"] == 1

    # pages.dev metrics
    assert report["pages_dev_metrics"]["total"] == 3
    assert report["pages_dev_metrics"]["detected_blocked"] == 2
    assert report["pages_dev_metrics"]["strict_unseen_total"] == 2
    assert report["pages_dev_metrics"]["strict_unseen_detected"] == 1

    # Distribution bins sum to total
    bins = report["risk_score_distribution"]["overall"]["bins"]
    assert sum(b["count"] for b in bins) == 17

    # Diverse FN samples capped cleanly at 10, no raw domain dump stored in JSON
    fn_info = report["false_negative_analysis"]
    assert fn_info["total_false_negatives"] == 12
    assert len(fn_info["sample_false_negatives"]) == 10
    fn_cats = {item["pattern_category"] for item in fn_info["sample_false_negatives"]}
    assert "protected_suffix_defaced" in fn_cats
    assert "numeric_only_sld" in fn_cats
    assert "near_threshold_borderline" in fn_cats

    assert out_json.is_file()
    persisted = json.loads(out_json.read_text(encoding="utf-8"))
    assert "domains" not in persisted
    assert persisted["overall_metrics"]["detected_blocked"] == 5


def test_external_eval_empty_or_missing_dir_exits_cleanly(tmp_path: Path, capsys) -> None:
    missing_dir = tmp_path / "does_not_exist"
    out_missing = tmp_path / "out_missing.json"
    rc1 = main(["--dorkly-dir", str(missing_dir), "--output", str(out_missing)])
    assert rc1 == 0
    assert not out_missing.exists()

    empty_dir = tmp_path / "empty_dorkly"
    empty_dir.mkdir()
    (empty_dir / "snapshot.json").write_text('{"totals": {"judol": 0}}', encoding="utf-8")
    out_empty = tmp_path / "out_empty.json"
    rc2 = main(["--dorkly-dir", str(empty_dir), "--output", str(out_empty)])
    assert rc2 == 0
    assert not out_empty.exists()

    captured = capsys.readouterr().out
    assert "Evaluasi eksternal Dorkly dilewati" in captured
