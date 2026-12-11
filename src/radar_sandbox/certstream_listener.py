"""Real-time CertStream SSL certificate radar and deterministic offline replay.

Monitors certificate transparency updates (`certificate_update`), normalizes SAN/CN
hostnames (stripping wildcards and deduplicating in a bounded LRU window), scores
newly observed domains with PALANG.IN's OpenVINO INT8 CharCNN classifier, and queues
suspicious domains (including `*.pages.dev` watchlist items) for Playwright sandbox
and visual embedding inspection.

Python 3.14 compatibility: uses `certstream` if installed, falling back natively to
`websocket-client` (`websocket.WebSocketApp`), plus deterministic offline replay from
held-out test splits when no live stream or network is desired.
"""

from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import random
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings, normalize_domain
from src.dns_firewall.classifier_client import DomainClassifierClient

DEFAULT_CERTSTREAM_URL = "wss://certstream.calidog.io/"


def check_certstream_transports() -> dict[str, Any]:
    """Inspect available WebSocket/CertStream transports in the active Python runtime."""
    certstream_installed = importlib.util.find_spec("certstream") is not None
    ws_client_installed = importlib.util.find_spec("websocket") is not None
    websockets_installed = importlib.util.find_spec("websockets") is not None

    if certstream_installed:
        preferred = "certstream"
    elif ws_client_installed:
        preferred = "websocket-client"
    else:
        preferred = "offline_replay"

    return {
        "python_version": sys.version.split()[0],
        "certstream_installed": certstream_installed,
        "websocket_client_installed": ws_client_installed,
        "websockets_installed": websockets_installed,
        "preferred_transport": preferred,
    }


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def clean_cert_domain(raw: str) -> str:
    """Normalize a CertStream SAN/CN string and strip leading wildcard `*.` prefixes."""
    if not raw or not isinstance(raw, str):
        return ""
    candidate = raw.strip().lower().rstrip(".")
    while candidate.startswith("*."):
        candidate = candidate[2:].lstrip(".")
    if not candidate or "*" in candidate:
        return ""
    if any(ch in candidate for ch in ("/", ":", " ", "\t", "\r", "\n", "@")):
        return ""
    norm = normalize_domain(candidate)
    if not norm or "." not in norm or _is_ip_literal(norm):
        return ""
    return norm


def _extract_issuer_label(data: dict[str, Any]) -> str:
    leaf = data.get("leaf_cert") or {}
    issuer_obj = leaf.get("issuer")
    if isinstance(issuer_obj, dict):
        label = issuer_obj.get("O") or issuer_obj.get("CN") or issuer_obj.get("C")
        if label:
            return str(label).strip()
    chain = data.get("chain") or []
    if isinstance(chain, list) and chain:
        first = chain[0] or {}
        if isinstance(first, dict):
            subj = first.get("subject") or {}
            if isinstance(subj, dict):
                label = subj.get("O") or subj.get("CN")
                if label:
                    return str(label).strip()
    return "Unknown CA"


def extract_domains_from_message(
    message: dict[str, Any],
) -> tuple[list[str], dict[str, Any]]:
    """Parse a CertStream message into unique normalized domains and certificate metadata."""
    if not isinstance(message, dict):
        return [], {}
    if message.get("message_type") != "certificate_update":
        return [], {}

    data = message.get("data")
    if not isinstance(data, dict):
        return [], {}
    leaf = data.get("leaf_cert")
    if not isinstance(leaf, dict):
        return [], {}

    raw_candidates: list[str] = []
    all_domains = leaf.get("all_domains")
    if isinstance(all_domains, list):
        raw_candidates.extend(str(x) for x in all_domains if x is not None)

    subject = leaf.get("subject")
    if isinstance(subject, dict) and subject.get("CN"):
        raw_candidates.append(str(subject["CN"]))

    seen_local: set[str] = set()
    unique_domains: list[str] = []
    raw_by_domain: dict[str, str] = {}
    wildcard_domains: set[str] = set()

    for raw in raw_candidates:
        raw_str = str(raw).strip()
        is_wild = raw_str.startswith("*.")
        norm = clean_cert_domain(raw_str)
        if not norm:
            continue
        if is_wild:
            wildcard_domains.add(norm)
        if norm not in seen_local:
            seen_local.add(norm)
            unique_domains.append(norm)
            raw_by_domain[norm] = raw_str

    cert_meta = {
        "cert_index": data.get("cert_index"),
        "issuer": _extract_issuer_label(data),
        "not_before": leaf.get("not_before"),
        "seen_timestamp": data.get("seen"),
        "source_name": str((data.get("source") or {}).get("name", "") or ""),
        "raw_by_domain": raw_by_domain,
        "wildcard_domains": sorted(wildcard_domains),
    }
    return unique_domains, cert_meta


@dataclass(frozen=True)
class CertStreamDomainEvent:
    """Scored certificate domain event produced by `CertStreamRadar`."""

    timestamp_utc: str
    cert_index: Any
    issuer: str
    raw_domain: str
    domain: str
    is_wildcard: bool
    is_pages_dev: bool
    action: str
    blocked: bool
    risk_score: float
    threshold: float
    whitelisted: bool
    whitelist_match: str | None
    cache_hit: bool
    reason: str
    inference_ms: float
    backend: str
    queue_for_sandbox: bool
    queue_reason: str
    source_mode: str
    ground_truth_label: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class CertStreamRadar:
    """Stateful CertStream certificate analyzer with sliding-window deduplication."""

    def __init__(
        self,
        classifier: DomainClassifierClient,
        seen_max_size: int = 20000,
        sandbox_queue_pages_dev_min_score: float = 0.50,
        sandbox_queue_near_threshold_min_score: float = 0.70,
        source_mode: str = "replay",
    ) -> None:
        self.classifier = classifier
        self.seen_max_size = max(10, int(seen_max_size))
        self.sandbox_queue_pages_dev_min_score = float(sandbox_queue_pages_dev_min_score)
        self.sandbox_queue_near_threshold_min_score = float(sandbox_queue_near_threshold_min_score)
        self.source_mode = str(source_mode)

        self._seen: OrderedDict[str, float] = OrderedDict()
        self.certificates_processed = 0
        self.heartbeats_skipped = 0
        self.domains_raw_seen = 0
        self.duplicates_skipped = 0
        self.events: list[CertStreamDomainEvent] = []

    def _mark_seen_if_new(self, domain: str) -> bool:
        if domain in self._seen:
            self._seen.move_to_end(domain)
            return False
        self._seen[domain] = time.time()
        while len(self._seen) > self.seen_max_size:
            self._seen.popitem(last=False)
        return True

    def process_message(
        self,
        message: dict[str, Any],
        ground_truth_map: dict[str, int] | None = None,
    ) -> list[CertStreamDomainEvent]:
        """Process one CertStream message and return newly scored domain events."""
        if not isinstance(message, dict):
            return []
        if message.get("message_type") == "heartbeat":
            self.heartbeats_skipped += 1
            return []

        domains, meta = extract_domains_from_message(message)
        if not domains and message.get("message_type") != "certificate_update":
            return []

        self.certificates_processed += 1
        raw_map: dict[str, str] = meta.get("raw_by_domain", {})
        wildcard_set = set(meta.get("wildcard_domains", []))

        new_events: list[CertStreamDomainEvent] = []
        now_utc = datetime.now(timezone.utc).isoformat(timespec="seconds")

        for dom in domains:
            self.domains_raw_seen += 1
            if not self._mark_seen_if_new(dom):
                self.duplicates_skipped += 1
                continue

            res = self.classifier.classify(dom)
            queue_for_sandbox = False
            queue_reason = "none"
            if res.blocked:
                queue_for_sandbox = True
                queue_reason = "risk_ge_threshold"
            elif (
                res.is_pages_dev
                and not res.whitelisted
                and res.risk_score >= self.sandbox_queue_pages_dev_min_score
            ):
                queue_for_sandbox = True
                queue_reason = "pages_dev_stealth_watch"
            elif (
                not res.whitelisted
                and res.risk_score >= self.sandbox_queue_near_threshold_min_score
            ):
                queue_for_sandbox = True
                queue_reason = "near_threshold_escalation"

            gt_val: int | None = None
            if ground_truth_map is not None and dom in ground_truth_map:
                gt_val = int(ground_truth_map[dom])

            evt = CertStreamDomainEvent(
                timestamp_utc=now_utc,
                cert_index=meta.get("cert_index"),
                issuer=str(meta.get("issuer", "Unknown CA")),
                raw_domain=raw_map.get(dom, dom),
                domain=dom,
                is_wildcard=(dom in wildcard_set),
                is_pages_dev=bool(res.is_pages_dev),
                action=res.action,
                blocked=bool(res.blocked),
                risk_score=round(float(res.risk_score), 6),
                threshold=round(float(res.threshold), 4),
                whitelisted=bool(res.whitelisted),
                whitelist_match=res.whitelist_match,
                cache_hit=bool(res.cache_hit),
                reason=res.reason,
                inference_ms=round(float(res.inference_ms), 4),
                backend=res.backend,
                queue_for_sandbox=queue_for_sandbox,
                queue_reason=queue_reason,
                source_mode=self.source_mode,
                ground_truth_label=gt_val,
            )
            self.events.append(evt)
            new_events.append(evt)

        return new_events

    def build_summary(
        self,
        certstream_url: str = "",
        connection_error: str | None = None,
    ) -> dict[str, Any]:
        """Build a JSON-serializable summary of scanned certificates and queued targets."""
        event_dicts = [e.to_dict() for e in self.events]
        total = len(event_dicts)
        blocked_count = sum(1 for e in event_dicts if e["action"] == "BLOCKED")
        wl_count = sum(1 for e in event_dicts if e["action"] == "WHITELISTED")
        allowed_count = sum(1 for e in event_dicts if e["action"] == "ALLOWED")
        pages_dev_total = sum(1 for e in event_dicts if e["is_pages_dev"])
        pages_dev_blocked = sum(1 for e in event_dicts if e["is_pages_dev"] and e["blocked"])
        queued = [e for e in event_dicts if e["queue_for_sandbox"]]
        queued.sort(key=lambda item: (-item["risk_score"], item["domain"]))

        latencies = [float(e["inference_ms"]) for e in event_dicts if e["inference_ms"] > 0]
        mean_ms = round(float(np.mean(latencies)), 4) if latencies else 0.0
        p95_ms = round(float(np.percentile(latencies, 95)), 4) if latencies else 0.0

        stats: dict[str, Any] = {
            "certificates_processed": self.certificates_processed,
            "heartbeats_skipped": self.heartbeats_skipped,
            "domains_raw_seen": self.domains_raw_seen,
            "domains_unique_scored": total,
            "duplicates_skipped": self.duplicates_skipped,
            "blocked_count": blocked_count,
            "allowed_count": allowed_count,
            "whitelisted_count": wl_count,
            "pages_dev_total": pages_dev_total,
            "pages_dev_blocked": pages_dev_blocked,
            "queued_for_sandbox_count": len(queued),
            "mean_inference_ms": mean_ms,
            "p95_inference_ms": p95_ms,
        }

        labeled = [e for e in event_dicts if e.get("ground_truth_label") is not None]
        if labeled:
            tp = sum(1 for e in labeled if e["ground_truth_label"] == 1 and e["blocked"])
            fn = sum(1 for e in labeled if e["ground_truth_label"] == 1 and not e["blocked"])
            fp = sum(1 for e in labeled if e["ground_truth_label"] == 0 and e["blocked"])
            tn = sum(1 for e in labeled if e["ground_truth_label"] == 0 and not e["blocked"])
            pos = tp + fn
            neg = tn + fp
            stats["replay_confusion"] = {
                "labeled_count": len(labeled),
                "tp": tp,
                "fn": fn,
                "fp": fp,
                "tn": tn,
                "recall": round(tp / pos, 4) if pos else 0.0,
                "fpr": round(fp / neg, 4) if neg else 0.0,
            }

        payload: dict[str, Any] = {
            "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "mode": self.source_mode,
            "certstream_url": certstream_url,
            "backend": self.classifier.backend,
            "threshold": self.classifier.threshold,
            "transports": check_certstream_transports(),
            "stats": stats,
            "sandbox_queue": queued[:50],
            "events": event_dicts,
        }
        if connection_error:
            payload["connection_error"] = connection_error
        return payload


def _pick_rows(
    df: pd.DataFrame,
    count: int,
    exclude: set[str],
    rng: random.Random,
) -> list[tuple[str, int]]:
    if count <= 0 or df.empty:
        return []
    candidates = [
        (normalize_domain(str(row.fqdn)), int(row.label))
        for row in df.itertuples(index=False)
        if normalize_domain(str(row.fqdn)) not in exclude
    ]
    if len(candidates) > count:
        candidates = rng.sample(candidates, count)
    for dom, _ in candidates:
        exclude.add(dom)
    return candidates


def build_replay_messages(
    test_csv: Path,
    test_pages_dev_csv: Path,
    limit: int = 60,
    seed: int = 42,
    whitelist_samples: list[str] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, int]]:
    """Construct realistic CertStream messages from held-out test sets for offline replay."""
    rng = random.Random(int(seed))
    target_n = max(6, int(limit))

    pages_df = pd.read_csv(test_pages_dev_csv) if Path(test_pages_dev_csv).exists() else pd.DataFrame()
    test_df = pd.read_csv(test_csv) if Path(test_csv).exists() else pd.DataFrame()

    exclude: set[str] = set()
    sampled: list[tuple[str, int]] = []

    wl_list = [normalize_domain(d) for d in (whitelist_samples or ["kuangzixian.pages.dev", "winamp.com"]) if normalize_domain(d)]
    wl_take = wl_list[: min(2, max(1, target_n // 15))]
    for d in wl_take:
        if d not in exclude:
            exclude.add(d)
            sampled.append((d, 0))

    remaining = max(0, target_n - len(sampled))
    n_pd_pos = max(1, int(round(remaining * 0.28)))
    n_pd_neg = max(1, int(round(remaining * 0.28)))
    n_gen_pos = max(1, int(round(remaining * 0.22)))
    n_gen_neg = max(0, remaining - n_pd_pos - n_pd_neg - n_gen_pos)

    if not pages_df.empty:
        sampled.extend(_pick_rows(pages_df[pages_df["label"] == 1], n_pd_pos, exclude, rng))
        sampled.extend(_pick_rows(pages_df[pages_df["label"] == 0], n_pd_neg, exclude, rng))

    if not test_df.empty:
        non_pd = test_df[test_df["is_pages_dev"] == 0] if "is_pages_dev" in test_df.columns else test_df
        sampled.extend(_pick_rows(non_pd[non_pd["label"] == 1], n_gen_pos, exclude, rng))
        sampled.extend(_pick_rows(non_pd[non_pd["label"] == 0], n_gen_neg, exclude, rng))

    # Top up if any stratum had fewer available rows than requested.
    shortfall = target_n - len(sampled)
    if shortfall > 0 and not test_df.empty:
        sampled.extend(_pick_rows(test_df, shortfall, exclude, rng))

    rng.shuffle(sampled)
    sampled = sampled[:target_n]

    ground_truth_map: dict[str, int] = {dom: int(lbl) for dom, lbl in sampled}
    issuers = [
        "Google Trust Services (WE1)",
        "Let's Encrypt (E6)",
        "ZeroSSL RSA Domain Secure Site CA",
        "Cloudflare Inc ECC CA-3",
    ]

    messages: list[dict[str, Any]] = [{"message_type": "heartbeat"}]
    idx = 0
    cert_num = 100001
    base_ts = time.time()

    while idx < len(sampled):
        group_size = 1 if rng.random() < 0.72 else min(2, len(sampled) - idx)
        chunk = sampled[idx : idx + group_size]
        idx += group_size

        san_list: list[str] = []
        for pos_in_chunk, (dom, _) in enumerate(chunk):
            # Mark selected domains with wildcard SANs to test wildcard normalization.
            if pos_in_chunk == 0 and (cert_num % 7 == 0):
                san_list.append(f"*.{dom}")
            else:
                san_list.append(dom)

        # Every 15th certificate injects one benign duplicate SAN to verify LRU dedup.
        if idx > 3 and (cert_num % 15 == 0):
            san_list.append(sampled[0][0])

        cn_dom = clean_cert_domain(san_list[0]) or chunk[0][0]
        issuer = issuers[cert_num % len(issuers)]
        messages.append(
            {
                "message_type": "certificate_update",
                "data": {
                    "cert_index": cert_num,
                    "seen": base_ts + cert_num * 0.05,
                    "source": {"name": "PALANG.IN CT Replay"},
                    "leaf_cert": {
                        "subject": {"CN": cn_dom},
                        "issuer": {"O": issuer},
                        "all_domains": san_list,
                        "not_before": int(base_ts),
                    },
                },
            }
        )
        cert_num += 1

    return messages, ground_truth_map


def run_replay(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    limit: int | None = None,
    seed: int = 42,
    output_path: str | Path | None = None,
    classifier: DomainClassifierClient | None = None,
) -> dict[str, Any]:
    """Run deterministic offline CertStream replay and save JSON output."""
    cfg = load_settings(Path(config_path))
    paths = cfg.get("paths", {})
    radar_cfg = cfg.get("radar_sandbox", {})
    dns_cfg = cfg.get("dns_firewall", {})

    eff_limit = int(limit if limit is not None else radar_cfg.get("replay_sample_count", 60))
    out_file = Path(
        output_path
        if output_path is not None
        else paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json")
    )

    clf = classifier if classifier is not None else DomainClassifierClient.from_config(config_path)
    radar = CertStreamRadar(
        classifier=clf,
        seen_max_size=int(radar_cfg.get("seen_cache_max_size", 20000)),
        sandbox_queue_pages_dev_min_score=float(
            radar_cfg.get("sandbox_queue_pages_dev_min_score", 0.50)
        ),
        sandbox_queue_near_threshold_min_score=float(
            radar_cfg.get("sandbox_queue_near_threshold_min_score", 0.70)
        ),
        source_mode="replay",
    )

    wl_samples = [
        d
        for d in dns_cfg.get("default_whitelist", [])
        if str(d).endswith(".pages.dev") or str(d) == "winamp.com"
    ][:2]
    messages, gt_map = build_replay_messages(
        test_csv=Path(paths.get("test_csv", "data/processed/test.csv")),
        test_pages_dev_csv=Path(paths.get("test_pages_dev_csv", "data/processed/test_pages_dev.csv")),
        limit=eff_limit,
        seed=seed,
        whitelist_samples=wl_samples or None,
    )

    for msg in messages:
        radar.process_message(msg, ground_truth_map=gt_map)

    summary = radar.build_summary(certstream_url=str(radar_cfg.get("certstream_url", DEFAULT_CERTSTREAM_URL)))
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def run_live(
    config_path: str | Path = DEFAULT_CONFIG_PATH,
    url: str | None = None,
    duration_sec: float = 15.0,
    max_events: int = 100,
    output_path: str | Path | None = None,
    classifier: DomainClassifierClient | None = None,
) -> dict[str, Any]:
    """Listen to a live CertStream WebSocket feed with strict duration/event bounds."""
    cfg = load_settings(Path(config_path))
    paths = cfg.get("paths", {})
    radar_cfg = cfg.get("radar_sandbox", {})

    eff_url = str(url or radar_cfg.get("certstream_url") or DEFAULT_CERTSTREAM_URL)
    out_file = Path(
        output_path
        if output_path is not None
        else paths.get("certstream_events_json", "data/processed/radar_sandbox/certstream_events.json")
    )
    clf = classifier if classifier is not None else DomainClassifierClient.from_config(config_path)
    radar = CertStreamRadar(
        classifier=clf,
        seen_max_size=int(radar_cfg.get("seen_cache_max_size", 20000)),
        sandbox_queue_pages_dev_min_score=float(
            radar_cfg.get("sandbox_queue_pages_dev_min_score", 0.50)
        ),
        sandbox_queue_near_threshold_min_score=float(
            radar_cfg.get("sandbox_queue_near_threshold_min_score", 0.70)
        ),
        source_mode="live",
    )

    connection_error: str | None = None
    transports = check_certstream_transports()

    if transports["websocket_client_installed"]:
        import websocket  # type: ignore

        stop_event = threading.Event()
        errors: list[str] = []

        def _on_message(ws: Any, raw_msg: str) -> None:
            if stop_event.is_set():
                ws.close()
                return
            try:
                msg = json.loads(raw_msg)
            except json.JSONDecodeError:
                return
            radar.process_message(msg)
            if len(radar.events) >= int(max_events):
                stop_event.set()
                ws.close()

        def _on_error(_ws: Any, err: Any) -> None:
            errors.append(str(err))

        ws_app = websocket.WebSocketApp(
            eff_url,
            on_message=_on_message,
            on_error=_on_error,
        )
        timer = threading.Timer(max(1.0, float(duration_sec)), lambda: (stop_event.set(), ws_app.close()))
        timer.daemon = True
        timer.start()
        try:
            ws_app.run_forever(ping_interval=10, ping_timeout=5)
        except Exception as exc:  # pragma: no cover - defensive runtime guard
            errors.append(str(exc))
        finally:
            timer.cancel()

        if errors and not radar.events:
            connection_error = errors[0]
    else:
        connection_error = "websocket-client tidak tersedia di environment; gunakan --mode replay."

    summary = radar.build_summary(certstream_url=eff_url, connection_error=connection_error)
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="PALANG.IN CertStream Radar (Fase 4)")
    parser.add_argument("--mode", choices=("replay", "live"), default="replay")
    parser.add_argument("--limit", type=int, default=None, help="Jumlah domain uji pada mode replay.")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--duration", type=float, default=15.0, help="Batas durasi stream live (detik).")
    parser.add_argument("--max-events", type=int, default=100, help="Batas maksimum domain pada mode live.")
    parser.add_argument("--url", type=str, default=None)
    parser.add_argument("--output", type=str, default=None)
    parser.add_argument("--config", type=str, default=str(DEFAULT_CONFIG_PATH))
    args = parser.parse_args()

    if args.mode == "live":
        summary = run_live(
            config_path=args.config,
            url=args.url,
            duration_sec=args.duration,
            max_events=args.max_events,
            output_path=args.output,
        )
    else:
        summary = run_replay(
            config_path=args.config,
            limit=args.limit,
            seed=args.seed,
            output_path=args.output,
        )

    st = summary["stats"]
    print(
        f"[CertStreamRadar:{summary['mode']}] certs={st['certificates_processed']} "
        f"scored={st['domains_unique_scored']} blocked={st['blocked_count']} "
        f"pages_dev={st['pages_dev_total']} (blocked={st['pages_dev_blocked']}) "
        f"sandbox_queue={st['queued_for_sandbox_count']} mean_ms={st['mean_inference_ms']}"
    )
    if summary.get("connection_error"):
        print(f"[CertStreamRadar] connection_error={summary['connection_error']}")


if __name__ == "__main__":
    main()
