"""Pre-demo verification & hardening check (< 5s) for PALANG.IN."""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import tempfile
from pathlib import Path
from typing import Any

from PIL import Image
from dnslib import QTYPE, RCODE, RR, A, DNSRecord

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.ai_models.visual_embedding import VisualEmbeddingClient  # noqa: E402
from src.data_prep.fetch_negatives import load_settings  # noqa: E402
from src.dns_firewall.classifier_client import DomainClassifierClient  # noqa: E402
from src.dns_firewall.db import FirewallDB  # noqa: E402
from src.dns_firewall.dns_server import (  # noqa: E402
    DEFAULT_DOH_CANARY_DOMAINS,
    PalangDNSResolver,
    detect_primary_lan_ip,
    forward_dns_udp,
    get_network_diagnostics,
    validate_upstream_dns,
)

REQUIRED_DEMO_ARTIFACTS: tuple[str, ...] = (
    "data/processed/denoised_clusters.csv",
    "data/processed/top_chokepoints.csv",
    "data/processed/radar_sandbox/certstream_events.json",
    "data/processed/radar_sandbox/sandbox_reports.json",
    "data/processed/radar_sandbox/visual_similarity_summary.json",
)

CONNECTIVITY_CHECK_DOMAINS: tuple[str, ...] = (
    "connectivitycheck.gstatic.com",
    "captive.apple.com",
    "www.msftconnecttest.com",
)


def _probe_tcp_port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except OSError:
        return False


def _probe_port53_bindable(host: str = "0.0.0.0") -> tuple[bool, str]:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp_s, socket.socket(
            socket.AF_INET, socket.SOCK_STREAM
        ) as tcp_s:
            udp_s.bind((host, 53))
            tcp_s.bind((host, 53))
        return True, "Port 53 UDP+TCP siap di-bind oleh PALANG.IN"
    except PermissionError:
        return False, "Butuh Run as Administrator untuk bind Port 53 (fallback uji: --port 5353)"
    except OSError as exc:
        return False, f"Port 53 sedang dipakai proses lain ({exc})"


def run_preflight(
    project_root: str | Path | None = None,
    check_upstream: bool = True,
) -> dict[str, Any]:
    """Run all demo readiness checks cleanly and return structured `[PASS]/[WARN]/[FAIL]` results."""
    root = Path(project_root) if project_root is not None else PROJECT_ROOT
    cfg_path = root / "config/settings.yaml"
    cfg = load_settings(cfg_path)
    dns_cfg = cfg.get("dns_firewall", {})

    checks: list[dict[str, Any]] = []

    def _add(name: str, status: str, detail: str) -> None:
        checks.append({"name": name, "status": status, "detail": detail})

    # 1. OpenVINO CharCNN INT8 & Visual Embedder FP16 inference check
    classifier: DomainClassifierClient | None = None
    try:
        classifier = DomainClassifierClient.from_config(config_path=cfg_path)
        res_sample = classifier.classify("slotgacor88-demo.pages.dev")
        if res_sample.blocked and classifier.backend == "openvino_int8":
            _add(
                "openvino_char_cnn_int8",
                "PASS",
                f"backend={classifier.backend}, slotgacor88-demo.pages.dev -> BLOCKED "
                f"(score={res_sample.risk_score:.4f}, {res_sample.inference_ms:.2f} ms)",
            )
        else:
            _add(
                "openvino_char_cnn_int8",
                "FAIL",
                f"Unexpected CharCNN output: backend={classifier.backend}, blocked={res_sample.blocked}, "
                f"score={res_sample.risk_score:.4f}",
            )
    except Exception as exc:
        _add("openvino_char_cnn_int8", "FAIL", f"Gagal memuat/inferensi CharCNN INT8: {exc}")

    try:
        vis_client = VisualEmbeddingClient.from_config(config_path=cfg_path)
        shot_dir = root / cfg.get("paths", {}).get("sandbox_screenshots_dir", "data/processed/radar_sandbox/screenshots")
        pngs = sorted(shot_dir.glob("*.png")) if shot_dir.exists() else []
        sample_img: Path | Image.Image = pngs[0] if pngs else Image.new("RGB", (128, 128), (30, 10, 60))
        vec, vis_ms = vis_client.embed_image(sample_img)
        if vec.shape[0] == vis_client.embedding_dim and vis_client.backend.startswith("openvino_visual"):
            _add(
                "openvino_visual_fp16",
                "PASS",
                f"backend={vis_client.backend}, dim={vec.shape[0]}, {vis_ms:.2f} ms",
            )
        else:
            _add(
                "openvino_visual_fp16",
                "FAIL",
                f"Visual backend={vis_client.backend}, dim={vec.shape[0]}",
            )
    except Exception as exc:
        _add("openvino_visual_fp16", "FAIL", f"Gagal memuat/inferensi Visual Embedder: {exc}")

    # 2. Required Fase 3 & Fase 4 artifacts
    missing_art: list[str] = []
    for rel in REQUIRED_DEMO_ARTIFACTS:
        p = root / rel
        if not p.exists() or p.stat().st_size == 0:
            missing_art.append(rel)
    if not missing_art:
        _add(
            "fase3_fase4_artifacts",
            "PASS",
            f"{len(REQUIRED_DEMO_ARTIFACTS)}/{len(REQUIRED_DEMO_ARTIFACTS)} artefak graf, radar, sandbox, & visual tersedia",
        )
    else:
        _add("fase3_fase4_artifacts", "FAIL", f"Artefak hilang/kosong: {', '.join(missing_art)}")

    # 3. Network LAN IP, Ports 53 / 8501, and Upstream DNS probe
    lan_ip = detect_primary_lan_ip()
    _add(
        "lan_ipv4_detection",
        "PASS" if not lan_ip.endswith(".x") else "WARN",
        f"IPv4 LAN PC Server: {lan_ip}",
    )

    p53_ok, p53_msg = _probe_port53_bindable("0.0.0.0")
    db_file = root / cfg.get("paths", {}).get("db_path", "data/db/palang_in.db")
    p53_alive = False
    if db_file.exists():
        try:
            st = FirewallDB(db_file).get_service_status(stale_after_sec=20.0)
            p53_alive = bool(st.get("is_alive"))
        except Exception:
            p53_alive = False
    if p53_alive:
        _add("port_53_status", "PASS", "DNS Server PALANG.IN sedang AKTIF (heartbeat RUNNING)")
    elif p53_ok:
        _add("port_53_status", "PASS", p53_msg)
    else:
        _add("port_53_status", "WARN", p53_msg)

    p8501_busy = _probe_tcp_port_open("127.0.0.1", 8501, timeout=0.25)
    _add(
        "port_8501_status",
        "PASS",
        "Dashboard Port 8501 sudah aktif berjalan" if p8501_busy else "Port 8501 siap digunakan Streamlit Dashboard",
    )

    upstream_ip = str(dns_cfg.get("upstream_dns", "1.1.1.1"))
    fallback_ip = str(dns_cfg.get("upstream_dns_fallback", "8.8.8.8"))
    net_diag = get_network_diagnostics()
    try:
        validate_upstream_dns(upstream_ip, local_ips=net_diag["all_lan_ipv4"])
        if fallback_ip:
            validate_upstream_dns(fallback_ip, local_ips=net_diag["all_lan_ipv4"])
        if net_diag["warnings"]:
            _add(
                "network_interfaces_and_loop_guard",
                "WARN",
                f"Anti-loop OK | {' ; '.join(net_diag['warnings'])}",
            )
        else:
            _add(
                "network_interfaces_and_loop_guard",
                "PASS",
                f"Anti-loop OK ({upstream_ip}/{fallback_ip}), antarmuka LAN={net_diag['interface_count']}",
            )
    except ValueError as exc:
        _add("network_interfaces_and_loop_guard", "FAIL", f"Anti-loop upstream gagal: {exc}")

    if check_upstream:
        probe_ok = False
        probe_msgs: list[str] = []
        for cand_up in [u for u in (upstream_ip, fallback_ip) if u]:
            try:
                q_probe = DNSRecord.question("example.com", "A").pack()
                raw_up = forward_dns_udp(q_probe, cand_up, 53, timeout_sec=1.5)
                parsed_up = DNSRecord.parse(raw_up)
                probe_msgs.append(f"{cand_up}:53 RCODE={RCODE.get(parsed_up.header.rcode)}")
                probe_ok = True
                break
            except Exception as exc:
                probe_msgs.append(f"{cand_up}:53 err={type(exc).__name__}")
        if probe_ok:
            _add("upstream_dns_connectivity", "PASS", f"Upstream responsif ({probe_msgs[-1]})")
        else:
            _add(
                "upstream_dns_connectivity",
                "WARN",
                f"Upstream tidak terjangkau ({', '.join(probe_msgs)}); mode stale cache aktif saat DNS berjalan",
            )
    else:
        _add("upstream_dns_connectivity", "PASS", "Pemeriksaan jaringan eksternal dilewati (--offline)")

    # 4. Critical classification, phone connectivity, .go.id, DoH canary, & multi-record short-TTL checks
    if classifier is not None:
        safe_check = classifier.classify("amazon.com")
        conn_bad = [d for d in CONNECTIVITY_CHECK_DOMAINS if classifier.classify(d).blocked]
        judol_check = classifier.classify("slotgacor88-demo.pages.dev")
        gov_safe = classifier.classify("kemkes.go.id")
        gov_bad = classifier.classify("slotgacor88.dinas.go.id")

        if (
            not safe_check.blocked
            and not conn_bad
            and judol_check.blocked
            and not gov_safe.blocked
            and gov_safe.threshold >= 0.97
            and gov_bad.blocked
        ):
            _add(
                "domain_policy_guardrails",
                "PASS",
                f"amazon.com=ALLOW ({safe_check.risk_score:.4f}), connectivity_HP(3/3)=ALLOW, "
                f"kemkes.go.id=ALLOW(thr={gov_safe.threshold:.2f}), slotgacor88-demo=BLOCKED({judol_check.risk_score:.4f})",
            )
        else:
            _add(
                "domain_policy_guardrails",
                "FAIL",
                f"Anomali klasifikasi: safe={safe_check.action}, conn_blocked={conn_bad}, "
                f"judol={judol_check.action}, gov_safe={gov_safe.action}, gov_bad={gov_bad.action}",
            )

        with tempfile.TemporaryDirectory() as tmp_dir:
            tmp_db = FirewallDB(Path(tmp_dir) / "preflight.db")
            tmp_db.seed_whitelist(dns_cfg.get("default_whitelist", []))

            def _stub_forward(raw_q: bytes, _host: str, _port: int, _to: float) -> bytes:
                req = DNSRecord.parse(raw_q)
                rep = req.reply()
                if req.q.qtype == QTYPE.A:
                    rep.add_answer(RR(req.q.qname, QTYPE.A, rdata=A("93.184.216.34"), ttl=60))
                return rep.pack()

            tmp_clf = DomainClassifierClient.from_config(config_path=cfg_path, db=tmp_db)
            resolver = PalangDNSResolver(
                classifier=tmp_clf,
                db=tmp_db,
                upstream_dns=upstream_ip,
                upstream_dns_fallback=str(dns_cfg.get("upstream_dns_fallback", "8.8.8.8")),
                upstream_timeout_sec=float(dns_cfg.get("upstream_timeout_sec", 2.0)),
                block_ttl_sec=int(dns_cfg.get("block_ttl_sec", 5)),
                enable_doh_canary_block=bool(dns_cfg.get("enable_doh_canary_block", True)),
                doh_canary_domains=dns_cfg.get("doh_canary_domains", DEFAULT_DOH_CANARY_DOMAINS),
                upstream_forwarder=_stub_forward,
            )

            r_a = DNSRecord.parse(resolver.resolve_packet(DNSRecord.question("slotgacor88-demo.pages.dev", "A").pack()))
            r_aaaa = DNSRecord.parse(resolver.resolve_packet(DNSRecord.question("slotgacor88-demo.pages.dev", "AAAA").pack()))
            r_https = DNSRecord.parse(resolver.resolve_packet(DNSRecord.question("slotgacor88-demo.pages.dev", "HTTPS").pack()))
            r_canary = DNSRecord.parse(resolver.resolve_packet(DNSRecord.question("use-application-dns.net", "A").pack()))

            multi_ok = (
                str(r_a.rr[0].rdata) == "0.0.0.0"
                and r_a.rr[0].ttl == int(dns_cfg.get("block_ttl_sec", 5))
                and str(r_aaaa.rr[0].rdata) == "::"
                and r_https.header.rcode == RCODE.NOERROR
                and len(r_https.rr) == 0
                and r_canary.header.rcode == RCODE.NXDOMAIN
            )
            _add(
                "dns_multi_record_and_doh_canary",
                "PASS" if multi_ok else "FAIL",
                f"A=0.0.0.0(TTL {r_a.rr[0].ttl}s), AAAA=::, HTTPS=NODATA, DoH canary=NXDOMAIN",
            )

    # 5. Guardrails & weakness audit availability
    radar_cfg = cfg.get("radar_sandbox", {})
    cur_cfg = cfg.get("curated_feedback", {})
    live_sb_flag = str(os.environ.get("ALLOW_LIVE_SANDBOX", str(radar_cfg.get("allow_live_sandbox", False)))).strip().lower()
    auto_retrain_flag = str(os.environ.get("CURATED_AUTO_RETRAIN", str(cur_cfg.get("auto_retrain", False)))).strip().lower()
    thr_ok = abs(float(dns_cfg.get("risk_threshold", 0.89)) - 0.89) < 1e-6 and abs(float(dns_cfg.get("protected_suffix_threshold", 0.97)) - 0.97) < 1e-6
    guardrail_safe = (
        live_sb_flag not in {"1", "true", "yes", "on"}
        and auto_retrain_flag not in {"1", "true", "yes", "on"}
        and thr_ok
    )
    audit_rel = cfg.get("paths", {}).get("weakness_audit_json", "data/processed/weakness_audit.json")
    audit_file = root / audit_rel
    if not guardrail_safe:
        _add(
            "guardrails_and_weakness_audit",
            "FAIL",
            f"Guardrail tidak aman (live_sb={live_sb_flag}, auto_retrain={auto_retrain_flag}, thr_ok={thr_ok})",
        )
    elif audit_file.is_file():
        audit_status = "unknown"
        try:
            audit_status = str(json.loads(audit_file.read_text(encoding="utf-8")).get("status", "ok"))
        except Exception:
            audit_status = "invalid"
        _add(
            "guardrails_and_weakness_audit",
            "PASS" if audit_status in {"ok", "partial"} else "WARN",
            f"thr=0.89/0.97, live_sandbox=false, auto_retrain=false, weakness_audit={audit_status}",
        )
    else:
        _add(
            "guardrails_and_weakness_audit",
            "WARN",
            "Guardrail aman, namun `data/processed/weakness_audit.json` belum dibuat (jalankan `python scripts/audit_weaknesses.py`)",
        )

    fail_count = sum(1 for c in checks if c["status"] == "FAIL")
    warn_count = sum(1 for c in checks if c["status"] == "WARN")
    pass_count = sum(1 for c in checks if c["status"] == "PASS")
    return {
        "lan_ip": lan_ip,
        "overall_ok": fail_count == 0,
        "counts": {"PASS": pass_count, "WARN": warn_count, "FAIL": fail_count},
        "checks": checks,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="PALANG.IN Demo Readiness Preflight Check")
    parser.add_argument("--offline", action="store_true", help="Lewati probe UDP upstream 1.1.1.1:53.")
    args = parser.parse_args()

    res = run_preflight(check_upstream=not args.offline)
    print("=" * 72)
    print("  P A L [A] N G . [I] N  —  Demo Readiness Preflight Check")
    print("=" * 72)
    for item in res["checks"]:
        print(f"  [{item['status']:4s}] {item['name']:32s} : {item['detail']}")
    print("-" * 72)
    cnt = res["counts"]
    print(
        f"  Summary: PASS={cnt['PASS']} | WARN={cnt['WARN']} | FAIL={cnt['FAIL']} | "
        f"LAN_IP={res['lan_ip']} | READY={res['overall_ok']}"
    )
    print("=" * 72)
    sys.exit(0 if res["overall_ok"] else 1)


if __name__ == "__main__":
    main()
