"""Local AI-DNS Firewall UDP Proxy Server (Port 53) for PALANG.IN."""

from __future__ import annotations

import argparse
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Callable

from dnslib import A, AAAA, QTYPE, RCODE, RR, DNSRecord

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings
from src.dns_firewall.classifier_client import DomainClassifierClient
from src.dns_firewall.db import FirewallDB, utc_now_iso

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


UpstreamForwarder = Callable[[bytes, str, int, float], bytes]


def forward_dns_udp(
    raw_query: bytes,
    upstream_host: str,
    upstream_port: int = 53,
    timeout_sec: float = 3.0,
) -> bytes:
    """Forward raw UDP DNS query to an upstream resolver and return its raw reply."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(float(timeout_sec))
        sock.sendto(raw_query, (str(upstream_host), int(upstream_port)))
        resp_bytes, _ = sock.recvfrom(4096)
        return resp_bytes


class DNSResponseCache:
    """Thread-safe LRU cache with TTL for upstream DNS responses (rewrites TX ID)."""

    def __init__(
        self,
        max_size: int = 4096,
        max_ttl_sec: int = 300,
        min_ttl_sec: int = 10,
        nxdomain_ttl_sec: int = 30,
    ) -> None:
        self.max_size = max(1, int(max_size))
        self.max_ttl_sec = max(1, int(max_ttl_sec))
        self.min_ttl_sec = max(1, int(min_ttl_sec))
        self.nxdomain_ttl_sec = max(1, int(nxdomain_ttl_sec))
        self._lock = threading.Lock()
        self._store: OrderedDict[tuple[str, int], tuple[bytes, str, str, float]] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(
        self, domain: str, qtype_code: int, req_id: int
    ) -> tuple[bytes, str, str] | None:
        key = (domain, int(qtype_code))
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self._misses += 1
                return None
            raw_bytes, response_ip, upstream_server, expires_at = entry
            if now >= expires_at or len(raw_bytes) < 2:
                del self._store[key]
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
        patched = struct.pack("!H", int(req_id) & 0xFFFF) + raw_bytes[2:]
        return patched, response_ip, upstream_server

    def put(
        self,
        domain: str,
        qtype_code: int,
        raw_bytes: bytes,
        response_ip: str,
        upstream_server: str,
        ttl_sec: float,
    ) -> None:
        if len(raw_bytes) < 2:
            return
        eff_ttl = max(float(self.min_ttl_sec), min(float(ttl_sec), float(self.max_ttl_sec)))
        expires_at = time.monotonic() + eff_ttl
        key = (domain, int(qtype_code))
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (raw_bytes, str(response_ip), str(upstream_server), expires_at)
            while len(self._store) > self.max_size:
                self._store.popitem(last=False)

    def invalidate(self, domain: str | None = None) -> int:
        with self._lock:
            if domain is None:
                n = len(self._store)
                self._store.clear()
                return n
            keys = [k for k in self._store if k[0] == domain]
            for k in keys:
                del self._store[k]
            return len(keys)

    def stats(self) -> dict:
        with self._lock:
            total = self._hits + self._misses
            return {
                "size": len(self._store),
                "max_size": self.max_size,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round((self._hits / total) if total > 0 else 0.0, 4),
            }


class PalangDNSResolver:
    """Resolve DNS packets using whitelist, LRU cache, OpenVINO INT8, and upstream DNS."""

    def __init__(
        self,
        classifier: DomainClassifierClient,
        db: FirewallDB,
        upstream_dns: str = "1.1.1.1",
        upstream_dns_fallback: str = "8.8.8.8",
        upstream_port: int = 53,
        upstream_timeout_sec: float = 3.0,
        block_ipv4: str = "0.0.0.0",
        block_ipv6: str = "::",
        block_ttl_sec: int = 60,
        upstream_forwarder: UpstreamForwarder | None = None,
        enable_response_cache: bool = True,
        response_cache_max_size: int = 4096,
        response_cache_max_ttl_sec: int = 300,
    ) -> None:
        self.classifier = classifier
        self.db = db
        self.upstream_dns = str(upstream_dns)
        self.upstream_dns_fallback = str(upstream_dns_fallback or "")
        self.upstream_port = int(upstream_port)
        self.upstream_timeout_sec = float(upstream_timeout_sec)
        self.block_ipv4 = str(block_ipv4)
        self.block_ipv6 = str(block_ipv6)
        self.block_ttl_sec = int(block_ttl_sec)
        self.upstream_forwarder: UpstreamForwarder = upstream_forwarder or forward_dns_udp
        self.response_cache: DNSResponseCache | None = (
            DNSResponseCache(
                max_size=response_cache_max_size,
                max_ttl_sec=response_cache_max_ttl_sec,
            )
            if enable_response_cache
            else None
        )

    def _build_blocked_reply(self, req: DNSRecord, qtype_code: int) -> tuple[bytes, str]:
        reply = req.reply()
        reply.header.rcode = RCODE.NOERROR
        reply.header.aa = 1
        reply.header.ra = 1

        if qtype_code in (QTYPE.A, QTYPE.ANY):
            reply.add_answer(
                RR(
                    req.q.qname,
                    QTYPE.A,
                    rdata=A(self.block_ipv4),
                    ttl=self.block_ttl_sec,
                )
            )
            return reply.pack(), self.block_ipv4

        if qtype_code == QTYPE.AAAA:
            reply.add_answer(
                RR(
                    req.q.qname,
                    QTYPE.AAAA,
                    rdata=AAAA(self.block_ipv6),
                    ttl=self.block_ttl_sec,
                )
            )
            return reply.pack(), self.block_ipv6

        # Empty NOERROR (NODATA) blocks HTTPS/SVCB/TXT/MX bypasses cleanly.
        return reply.pack(), "NODATA"

    @staticmethod
    def _extract_response_ip(resp_bytes: bytes, req_id: int) -> tuple[bytes, str]:
        resp_bytes, resp_ip, _ = PalangDNSResolver._parse_reply_with_record(resp_bytes, req_id)
        return resp_bytes, resp_ip

    @staticmethod
    def _parse_reply_with_record(
        resp_bytes: bytes, req_id: int
    ) -> tuple[bytes, str, DNSRecord | None]:
        try:
            resp = DNSRecord.parse(resp_bytes)
        except Exception:
            return resp_bytes, "RAW", None

        if resp.header.id != req_id:
            resp.header.id = req_id
            resp_bytes = resp.pack()

        for rr in resp.rr:
            if rr.rtype in (QTYPE.A, QTYPE.AAAA, QTYPE.CNAME):
                return resp_bytes, str(rr.rdata).rstrip("."), resp
        return resp_bytes, str(RCODE.get(resp.header.rcode, resp.header.rcode)), resp

    def _maybe_cache_reply(
        self,
        cache_key_dom: str,
        qtype_code: int,
        resp_bytes: bytes,
        resp_ip: str,
        upstream: str,
        resp_record: DNSRecord | None,
    ) -> None:
        if self.response_cache is None or resp_record is None or not cache_key_dom:
            return
        rcode = int(resp_record.header.rcode)
        if rcode == RCODE.NOERROR and resp_record.rr:
            min_rr_ttl = min(int(rr.ttl) for rr in resp_record.rr)
            self.response_cache.put(
                cache_key_dom,
                qtype_code,
                resp_bytes,
                resp_ip,
                upstream,
                ttl_sec=float(min_rr_ttl),
            )
        elif rcode == RCODE.NXDOMAIN:
            self.response_cache.put(
                cache_key_dom,
                qtype_code,
                resp_bytes,
                resp_ip,
                upstream,
                ttl_sec=float(self.response_cache.nxdomain_ttl_sec),
            )

    def resolve_packet(self, raw_data: bytes, client_ip: str = "127.0.0.1") -> bytes:
        """Process a raw DNS UDP query packet and return raw DNS response bytes."""
        t0 = time.perf_counter_ns()
        try:
            req = DNSRecord.parse(raw_data)
        except Exception:
            return b""

        if not req.questions:
            reply = req.reply()
            reply.header.rcode = RCODE.FORMERR
            return reply.pack()

        qname = str(req.q.qname).rstrip(".")
        qtype_code = int(req.q.qtype)
        qtype_name = str(QTYPE.get(qtype_code, str(qtype_code)))

        res = self.classifier.classify(qname)

        if res.blocked:
            resp_bytes, resp_ip = self._build_blocked_reply(req, qtype_code)
            total_ms = (time.perf_counter_ns() - t0) / 1e6
            self.db.log_dns_query(
                client_ip=client_ip,
                query_domain=qname,
                normalized_domain=res.normalized_domain,
                qtype=qtype_name,
                action="BLOCKED",
                reason=res.reason,
                risk_score=res.risk_score,
                threshold=res.threshold,
                is_pages_dev=res.is_pages_dev,
                cache_hit=res.cache_hit,
                inference_ms=res.inference_ms,
                total_ms=round(total_ms, 4),
                response_ip=resp_ip,
                upstream_server="",
                backend=res.backend,
            )
            return resp_bytes

        cache_key_dom = res.normalized_domain or qname.lower()
        if self.response_cache is not None and cache_key_dom:
            cached = self.response_cache.get(cache_key_dom, qtype_code, req.header.id)
            if cached is not None:
                cached_bytes, cached_ip, cached_upstream = cached
                total_ms = (time.perf_counter_ns() - t0) / 1e6
                self.db.log_dns_query(
                    client_ip=client_ip,
                    query_domain=qname,
                    normalized_domain=res.normalized_domain,
                    qtype=qtype_name,
                    action=res.action,
                    reason=f"{res.reason}_dns_cache",
                    risk_score=res.risk_score,
                    threshold=res.threshold,
                    is_pages_dev=res.is_pages_dev,
                    cache_hit=True,
                    inference_ms=0.0,
                    total_ms=round(total_ms, 4),
                    response_ip=cached_ip,
                    upstream_server=f"{cached_upstream} (cache)",
                    backend=res.backend,
                )
                return cached_bytes

        upstreams = [self.upstream_dns]
        if self.upstream_dns_fallback and self.upstream_dns_fallback != self.upstream_dns:
            upstreams.append(self.upstream_dns_fallback)

        last_err: Exception | None = None
        for upstream in upstreams:
            try:
                raw_resp = self.upstream_forwarder(
                    raw_data, upstream, self.upstream_port, self.upstream_timeout_sec
                )
                resp_bytes, resp_ip, resp_record = self._parse_reply_with_record(
                    raw_resp, req.header.id
                )
                self._maybe_cache_reply(
                    cache_key_dom, qtype_code, resp_bytes, resp_ip, upstream, resp_record
                )
                total_ms = (time.perf_counter_ns() - t0) / 1e6
                self.db.log_dns_query(
                    client_ip=client_ip,
                    query_domain=qname,
                    normalized_domain=res.normalized_domain,
                    qtype=qtype_name,
                    action=res.action,
                    reason=res.reason,
                    risk_score=res.risk_score,
                    threshold=res.threshold,
                    is_pages_dev=res.is_pages_dev,
                    cache_hit=res.cache_hit,
                    inference_ms=res.inference_ms,
                    total_ms=round(total_ms, 4),
                    response_ip=resp_ip,
                    upstream_server=upstream,
                    backend=res.backend,
                )
                return resp_bytes
            except Exception as exc:
                last_err = exc

        reply = req.reply()
        reply.header.rcode = RCODE.SERVFAIL
        total_ms = (time.perf_counter_ns() - t0) / 1e6
        err_note = f"upstream_error:{type(last_err).__name__}" if last_err else "upstream_error"
        self.db.log_dns_query(
            client_ip=client_ip,
            query_domain=qname,
            normalized_domain=res.normalized_domain,
            qtype=qtype_name,
            action="ERROR",
            reason=err_note,
            risk_score=res.risk_score,
            threshold=res.threshold,
            is_pages_dev=res.is_pages_dev,
            cache_hit=res.cache_hit,
            inference_ms=res.inference_ms,
            total_ms=round(total_ms, 4),
            response_ip="SERVFAIL",
            upstream_server=",".join(upstreams),
            backend=res.backend,
        )
        return reply.pack()


class _ThreadedUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


class _PalangUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        raw_data, sock = self.request
        client_ip = str(self.client_address[0])
        resolver: PalangDNSResolver = self.server.resolver  # type: ignore[attr-defined]
        reply = resolver.resolve_packet(raw_data, client_ip=client_ip)
        if reply:
            sock.sendto(reply, self.client_address)


class PalangDNSServer:
    """Threaded UDP DNS Firewall lifecycle manager with SQLite heartbeat."""

    def __init__(
        self,
        resolver: PalangDNSResolver,
        host: str = "0.0.0.0",
        port: int = 53,
        heartbeat_interval_sec: float = 5.0,
    ) -> None:
        self.resolver = resolver
        self.host = str(host)
        self.port = int(port)
        self.heartbeat_interval_sec = max(0.5, float(heartbeat_interval_sec))

        self._server = _ThreadedUDPServer((self.host, self.port), _PalangUDPHandler)
        self._server.resolver = self.resolver  # type: ignore[attr-defined]

        self._stop_event = threading.Event()
        self._server_thread: threading.Thread | None = None
        self._heartbeat_thread: threading.Thread | None = None
        self._started_at: str | None = None
        self._running = False

    @property
    def bound_port(self) -> int:
        return int(self._server.server_address[1])

    def _write_heartbeat(self, status: str) -> None:
        self.resolver.db.update_service_status(
            status=status,
            host=self.host,
            port=self.bound_port,
            backend=self.resolver.classifier.backend,
            threshold=self.resolver.classifier.threshold,
            upstream_dns=f"{self.resolver.upstream_dns} / {self.resolver.upstream_dns_fallback}",
            pid=os.getpid(),
            started_at=self._started_at,
        )

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.wait(self.heartbeat_interval_sec):
            try:
                self._write_heartbeat("RUNNING")
            except Exception:
                pass

    def start(self) -> None:
        """Start UDP DNS server and heartbeat threads in the background."""
        if self._running:
            return
        self._stop_event.clear()
        self._started_at = utc_now_iso()
        self._write_heartbeat("RUNNING")

        self._server_thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="palang-dns-udp",
            daemon=True,
        )
        self._server_thread.start()

        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="palang-dns-heartbeat",
            daemon=True,
        )
        self._heartbeat_thread.start()
        self._running = True

    def stop(self) -> None:
        """Gracefully shut down UDP server, close sockets, and mark status STOPPED."""
        self._stop_event.set()
        if self._running:
            try:
                self._server.shutdown()
            except Exception:
                pass
        try:
            self._server.server_close()
        except Exception:
            pass

        if self._server_thread and self._server_thread.is_alive():
            self._server_thread.join(timeout=2.0)
        if self._heartbeat_thread and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=1.0)

        self._running = False
        try:
            self._write_heartbeat("STOPPED")
        except Exception:
            pass

    def serve_forever(self) -> None:
        """Run the DNS firewall server in the foreground until Ctrl+C."""
        self.start()
        try:
            while not self._stop_event.wait(0.5):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()


def _resolve_runtime_options(args: argparse.Namespace) -> dict:
    if load_dotenv is not None:
        load_dotenv()

    cfg = load_settings(args.config)
    paths = cfg.get("paths", {})
    dns_cfg = cfg.get("dns_firewall", {})
    ov_cfg = cfg.get("openvino", {})

    host = str(args.host or os.environ.get("DNS_HOST") or dns_cfg.get("host", "0.0.0.0"))
    port = int(args.port if args.port is not None else (os.environ.get("DNS_PORT") or dns_cfg.get("port", 53)))
    upstream = str(
        args.upstream or os.environ.get("UPSTREAM_DNS") or dns_cfg.get("upstream_dns", "1.1.1.1")
    )
    fallback = str(
        args.fallback
        if args.fallback is not None
        else (os.environ.get("UPSTREAM_DNS_FALLBACK") or dns_cfg.get("upstream_dns_fallback", "8.8.8.8"))
    )
    threshold = float(
        args.threshold
        if args.threshold is not None
        else (os.environ.get("RISK_THRESHOLD") or dns_cfg.get("risk_threshold", 0.89))
    )
    backend = str(
        args.backend
        or os.environ.get("OPENVINO_BACKEND")
        or dns_cfg.get("backend")
        or ov_cfg.get("default_backend", "openvino_int8")
    )
    db_path = Path(args.db or os.environ.get("SQLITE_DB_PATH") or paths.get("db_path", "data/db/palang_in.db"))
    timeout_sec = float(os.environ.get("UPSTREAM_TIMEOUT_SEC") or dns_cfg.get("upstream_timeout_sec", 3.0))
    cache_max_size = int(os.environ.get("CACHE_MAX_SIZE") or dns_cfg.get("cache_max_size", 4096))

    return {
        "cfg": cfg,
        "host": host,
        "port": port,
        "upstream": upstream,
        "fallback": fallback,
        "threshold": threshold,
        "backend": backend,
        "db_path": db_path,
        "timeout_sec": timeout_sec,
        "cache_max_size": cache_max_size,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="PALANG.IN Local AI-DNS Firewall Server.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH)
    parser.add_argument("--host", type=str, default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--backend", type=str, default=None)
    parser.add_argument("--upstream", type=str, default=None)
    parser.add_argument("--fallback", type=str, default=None)
    parser.add_argument("--db", type=Path, default=None)
    args = parser.parse_args()

    opts = _resolve_runtime_options(args)
    cfg = opts["cfg"]
    paths = cfg.get("paths", {})
    dns_cfg = cfg.get("dns_firewall", {})

    db = FirewallDB(opts["db_path"])
    seed_domains = dns_cfg.get("default_whitelist", [])
    newly_seeded = db.seed_whitelist(seed_domains, source="seed", note="Seed whitelist Fase 1/2")
    bm_json = Path(paths.get("benchmark_json", "data/processed/benchmark_results.json"))
    db.import_benchmark_json(bm_json)

    classifier = DomainClassifierClient.from_config(
        config_path=args.config,
        db=db,
        backend=opts["backend"],
        threshold=opts["threshold"],
        cache_max_size=opts["cache_max_size"],
        cache_ttl_sec=float(dns_cfg.get("cache_ttl_sec", 300.0)),
    )

    resolver = PalangDNSResolver(
        classifier=classifier,
        db=db,
        upstream_dns=opts["upstream"],
        upstream_dns_fallback=opts["fallback"],
        upstream_timeout_sec=opts["timeout_sec"],
        block_ipv4=str(dns_cfg.get("block_ipv4", "0.0.0.0")),
        block_ipv6=str(dns_cfg.get("block_ipv6", "::")),
        block_ttl_sec=int(dns_cfg.get("block_ttl_sec", 60)),
        enable_response_cache=bool(dns_cfg.get("enable_response_cache", True)),
        response_cache_max_size=int(dns_cfg.get("response_cache_max_size", 4096)),
        response_cache_max_ttl_sec=int(dns_cfg.get("response_cache_max_ttl_sec", 300)),
    )

    try:
        server = PalangDNSServer(
            resolver=resolver,
            host=opts["host"],
            port=opts["port"],
            heartbeat_interval_sec=float(dns_cfg.get("heartbeat_interval_sec", 5.0)),
        )
    except PermissionError:
        print(
            f"[PALANG.IN] Gagal membuka port {opts['port']} (butuh hak Administrator/root). "
            "Jalankan terminal sebagai Administrator/sudo untuk Port 53, atau gunakan `--port 5353` untuk uji lokal.",
            file=sys.stderr,
        )
        sys.exit(1)
    except OSError as exc:
        print(
            f"[PALANG.IN] Gagal mengikat socket DNS {opts['host']}:{opts['port']} -> {exc}. "
            "Pastikan port tidak dipakai layanan DNS lain (mis. port 5353 untuk simulasi lokal).",
            file=sys.stderr,
        )
        sys.exit(1)

    print("=" * 68)
    print("  P A L [A] N G . [I] N  —  Local AI-DNS Firewall")
    print("  \"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar.\"")
    print("=" * 68)
    print(f"  Bind UDP     : {opts['host']}:{server.bound_port}")
    print(f"  Backend AI   : {classifier.backend} (threshold >= {classifier.threshold:.2f})")
    print(f"  Upstream DNS : {opts['upstream']} (fallback: {opts['fallback']})")
    print(f"  SQLite DB    : {opts['db_path']} (whitelist aktif: {len(db.get_whitelist_entries())}, +{newly_seeded} baru)")
    print("  Tekan Ctrl+C untuk menghentikan server dengan aman.")
    print("=" * 68)

    server.serve_forever()


if __name__ == "__main__":
    main()
