"""Local AI-DNS Firewall UDP Proxy Server (Port 53) for PALANG.IN."""

from __future__ import annotations

import argparse
import ipaddress
import os
import socket
import socketserver
import struct
import sys
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from pathlib import Path
from typing import Callable

from dnslib import A, AAAA, QTYPE, RCODE, RR, SOA, DNSRecord

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings, normalize_domain
from src.dns_firewall.classifier_client import DomainClassifierClient
from src.dns_firewall.db import FirewallDB, utc_now_iso

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover
    load_dotenv = None


UpstreamForwarder = Callable[[bytes, str, int, float], bytes]

DEFAULT_DOH_CANARY_DOMAINS: frozenset[str] = frozenset(
    {
        "use-application-dns.net",
        "mask.icloud.com",
        "mask-h2.icloud.com",
    }
)


def _is_usable_lan_ipv4(addr: str) -> bool:
    """Return True for usable non-loopback, non-unspecified, non-APIPA IPv4 addresses."""
    try:
        ip_obj = ipaddress.ip_address(str(addr).strip())
    except ValueError:
        return False
    return (
        ip_obj.version == 4
        and not ip_obj.is_loopback
        and not ip_obj.is_unspecified
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
    )


def detect_local_ipv4_addresses() -> set[str]:
    """Return known local host usable IPv4 addresses for anti-loop and interface diagnostics."""
    found: set[str] = set()
    for probe_host in ("8.8.8.8", "1.1.1.1", "192.168.0.1", "192.168.1.1", "10.0.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.25)
                sock.connect((probe_host, 80))
                ip = str(sock.getsockname()[0])
                if _is_usable_lan_ipv4(ip):
                    found.add(ip)
        except OSError:
            continue
    try:
        _, _, ip_list = socket.gethostbyname_ex(socket.gethostname())
        for addr in ip_list:
            if _is_usable_lan_ipv4(str(addr)):
                found.add(str(addr))
    except OSError:
        pass
    return found


def detect_primary_lan_ip() -> str:
    """Detect primary LAN IPv4 address via non-sending UDP probes with offline RFC1918 fallback."""
    for probe_host in ("8.8.8.8", "1.1.1.1", "192.168.0.1", "192.168.1.1", "10.0.0.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(0.35)
                sock.connect((probe_host, 80))
                ip = str(sock.getsockname()[0])
                if _is_usable_lan_ipv4(ip):
                    return ip
        except OSError:
            continue
    candidates = sorted(detect_local_ipv4_addresses())
    private_first = sorted(
        candidates,
        key=lambda a: (0 if ipaddress.ip_address(a).is_private else 1, a),
    )
    if private_first:
        return private_first[0]
    return "192.168.1.x"


def get_network_diagnostics(previous_lan_ip: str | None = None) -> dict:
    """Summarize local LAN IPv4 state, multi-interface count, and IP change warnings."""
    primary = detect_primary_lan_ip()
    all_ips = set(detect_local_ipv4_addresses())
    if _is_usable_lan_ipv4(primary):
        all_ips.add(primary)
    ordered_ips = sorted(all_ips)
    is_placeholder = primary.endswith(".x")
    ip_changed = bool(
        previous_lan_ip
        and not str(previous_lan_ip).endswith(".x")
        and not is_placeholder
        and str(previous_lan_ip).strip() != primary
    )

    warnings: list[str] = []
    if is_placeholder:
        warnings.append(
            "Tidak ada IPv4 LAN aktif (terputus dari Wi-Fi/Ethernet); mode lokal 127.0.0.1 tetap dapat dipakai."
        )
    if len(ordered_ips) > 1:
        warnings.append(
            f"Terdeteksi {len(ordered_ips)} antarmuka IPv4 ({', '.join(ordered_ips)}); pastikan router memakai {primary}."
        )
    if ip_changed:
        warnings.append(
            f"IPv4 LAN berubah dari {previous_lan_ip} ke {primary}; perbarui Primary DNS di router atau aktifkan DHCP Address Reservation."
        )

    return {
        "primary_lan_ip": primary,
        "all_lan_ipv4": ordered_ips,
        "interface_count": len(ordered_ips),
        "is_fallback_placeholder": is_placeholder,
        "ip_changed": ip_changed,
        "warnings": warnings,
    }


def diagnose_port_bind_error(host: str, port: int, exc: BaseException) -> str:
    """Return clear actionable troubleshooting guidance when binding DNS UDP/TCP fails."""
    if isinstance(exc, PermissionError):
        return (
            f"[PALANG.IN] Gagal membuka port {host}:{port} (butuh hak Administrator/root). "
            "Jalankan terminal sebagai Administrator/sudo untuk Port 53, atau gunakan `--port 5353` untuk uji lokal."
        )
    return (
        f"[PALANG.IN] Gagal mengikat socket DNS {host}:{port} -> {exc}. "
        f"Periksa proses bentrok via `netstat -ano | findstr :{port}` (mis. Windows ICS/WARP/AdGuard/Docker DNS), "
        "atau jalankan fallback `--port 5353` untuk mode 1 laptop."
    )


def validate_upstream_dns(
    host: str,
    local_ips: Iterable[str] | None = None,
) -> str:
    """Reject loopback, unspecified, localhost, or self-LAN IPs to prevent DNS loops."""
    clean = str(host or "").strip()
    if not clean:
        raise ValueError("Upstream DNS tidak boleh kosong.")
    low = clean.lower().rstrip(".")
    if low in {"localhost", "localhost.localdomain"} or low.endswith(".local"):
        raise ValueError(f"Upstream DNS lokal ditolak (anti-loop): {clean}")

    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return clean

    if ip_obj.is_loopback or ip_obj.is_unspecified:
        raise ValueError(f"Upstream DNS loopback/unspecified ditolak (anti-loop): {clean}")

    local_set = set(local_ips) if local_ips is not None else detect_local_ipv4_addresses()
    if clean in local_set:
        raise ValueError(f"Upstream DNS mengarah ke IP LAN server sendiri (anti-loop): {clean}")
    return clean


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def forward_dns_udp(
    raw_query: bytes,
    upstream_host: str,
    upstream_port: int = 53,
    timeout_sec: float = 2.0,
) -> bytes:
    """Forward raw UDP DNS query to an upstream resolver and return its raw reply."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(float(timeout_sec))
        sock.sendto(raw_query, (str(upstream_host), int(upstream_port)))
        resp_bytes, _ = sock.recvfrom(4096)
        return resp_bytes


def forward_dns_tcp(
    raw_query: bytes,
    upstream_host: str,
    upstream_port: int = 53,
    timeout_sec: float = 2.0,
) -> bytes:
    """Forward length-prefixed DNS query over TCP and return raw DNS payload."""
    with socket.create_connection(
        (str(upstream_host), int(upstream_port)),
        timeout=float(timeout_sec),
    ) as sock:
        sock.settimeout(float(timeout_sec))
        frame = struct.pack("!H", len(raw_query)) + raw_query
        sock.sendall(frame)
        hdr = _recv_exact(sock, 2)
        if not hdr:
            raise OSError("Empty TCP DNS length header")
        (resp_len,) = struct.unpack("!H", hdr)
        payload = _recv_exact(sock, resp_len)
        if payload is None:
            raise OSError("Truncated TCP DNS response payload")
        return payload


class DNSResponseCache:
    """Thread-safe LRU cache with TTL for upstream DNS responses (rewrites TX ID)."""

    def __init__(
        self,
        max_size: int = 4096,
        max_ttl_sec: float = 300.0,
        min_ttl_sec: float = 10.0,
        nxdomain_ttl_sec: float = 30.0,
        stale_max_age_sec: float = 300.0,
    ) -> None:
        self.max_size = max(1, int(max_size))
        self.max_ttl_sec = max(0.01, float(max_ttl_sec))
        self.min_ttl_sec = max(0.0, float(min_ttl_sec))
        self.nxdomain_ttl_sec = max(0.05, float(nxdomain_ttl_sec))
        self.stale_max_age_sec = max(0.0, float(stale_max_age_sec))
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
                age_past = now - expires_at
                if (
                    len(raw_bytes) < 2
                    or self.stale_max_age_sec <= 0
                    or age_past > self.stale_max_age_sec
                ):
                    del self._store[key]
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
        patched = struct.pack("!H", int(req_id) & 0xFFFF) + raw_bytes[2:]
        return patched, response_ip, upstream_server

    def get_stale(
        self,
        domain: str,
        qtype_code: int,
        req_id: int,
        stale_ttl_sec: int = 15,
    ) -> tuple[bytes, str, str] | None:
        """Return bounded stale reply when upstream resolvers are temporarily unreachable."""
        if self.stale_max_age_sec <= 0:
            return None
        key = (domain, int(qtype_code))
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            raw_bytes, response_ip, upstream_server, expires_at = entry
            if len(raw_bytes) < 2 or (now - expires_at) > self.stale_max_age_sec:
                del self._store[key]
                return None
        cap_ttl = max(1, int(stale_ttl_sec))
        patched = struct.pack("!H", int(req_id) & 0xFFFF) + raw_bytes[2:]
        try:
            rep = DNSRecord.parse(patched)
            for rr in rep.rr:
                rr.ttl = min(int(rr.ttl), cap_ttl) if int(rr.ttl) > 0 else cap_ttl
            for rr in rep.auth:
                rr.ttl = min(int(rr.ttl), cap_ttl) if int(rr.ttl) > 0 else cap_ttl
            patched = rep.pack()
        except Exception:
            pass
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
        upstream_timeout_sec: float = 2.0,
        block_ipv4: str = "0.0.0.0",
        block_ipv6: str = "::",
        block_ttl_sec: int = 5,
        upstream_forwarder: UpstreamForwarder | None = None,
        enable_response_cache: bool = True,
        response_cache_max_size: int = 4096,
        response_cache_max_ttl_sec: int = 300,
        enable_stale_on_upstream_error: bool = True,
        stale_max_age_sec: float = 300.0,
        stale_reply_ttl_sec: int = 15,
        enable_doh_canary_block: bool = True,
        doh_canary_domains: Iterable[str] | None = None,
        local_ips: Iterable[str] | None = None,
    ) -> None:
        self.classifier = classifier
        self.db = db
        local_ip_set = set(local_ips) if local_ips is not None else detect_local_ipv4_addresses()
        self.upstream_dns = validate_upstream_dns(str(upstream_dns), local_ips=local_ip_set)
        raw_fb = str(upstream_dns_fallback or "").strip()
        self.upstream_dns_fallback = (
            validate_upstream_dns(raw_fb, local_ips=local_ip_set) if raw_fb else ""
        )
        self.upstream_port = int(upstream_port)
        self.upstream_timeout_sec = max(0.2, float(upstream_timeout_sec))
        self.block_ipv4 = str(block_ipv4)
        self.block_ipv6 = str(block_ipv6)
        self.block_ttl_sec = max(1, int(block_ttl_sec))
        self.enable_stale_on_upstream_error = bool(enable_stale_on_upstream_error)
        self.stale_max_age_sec = max(0.0, float(stale_max_age_sec))
        self.stale_reply_ttl_sec = max(1, int(stale_reply_ttl_sec))
        self.enable_doh_canary_block = bool(enable_doh_canary_block)
        canary_src = doh_canary_domains if doh_canary_domains is not None else DEFAULT_DOH_CANARY_DOMAINS
        self.doh_canary_domains: frozenset[str] = frozenset(
            norm for d in canary_src if (norm := normalize_domain(str(d)))
        )
        self.upstream_forwarder: UpstreamForwarder = upstream_forwarder or forward_dns_udp
        self.response_cache: DNSResponseCache | None = (
            DNSResponseCache(
                max_size=response_cache_max_size,
                max_ttl_sec=response_cache_max_ttl_sec,
                stale_max_age_sec=self.stale_max_age_sec,
            )
            if enable_response_cache
            else None
        )
        self._health_lock = threading.Lock()
        self._consecutive_upstream_errors = 0
        self._last_upstream_error = ""
        self._last_upstream_ok_at = ""
        self._stale_serves_count = 0

    def get_upstream_health(self) -> dict:
        """Return thread-safe upstream reachability and stale-failover telemetry."""
        with self._health_lock:
            return {
                "consecutive_upstream_errors": self._consecutive_upstream_errors,
                "last_upstream_error": self._last_upstream_error,
                "last_upstream_ok_at": self._last_upstream_ok_at,
                "stale_serves_count": self._stale_serves_count,
            }

    def _make_negative_soa(self, qname) -> RR:
        return RR(
            qname,
            QTYPE.SOA,
            rdata=SOA(
                "palang.in.",
                "hostmaster.palang.in.",
                (1, 60, 60, 60, self.block_ttl_sec),
            ),
            ttl=self.block_ttl_sec,
        )

    def _build_nxdomain_reply(self, req: DNSRecord) -> bytes:
        reply = req.reply()
        reply.header.rcode = RCODE.NXDOMAIN
        reply.header.aa = 1
        reply.header.ra = 1
        reply.add_auth(self._make_negative_soa(req.q.qname))
        return reply.pack()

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

        # Empty NOERROR (NODATA) + short negative SOA blocks HTTPS/SVCB/TXT/MX bypasses cleanly.
        reply.add_auth(self._make_negative_soa(req.q.qname))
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
        norm_q = normalize_domain(qname)

        # DoH Canary blocking signals Firefox/iOS/browsers to fall back to router Port 53 DNS.
        if self.enable_doh_canary_block and norm_q and norm_q in self.doh_canary_domains:
            resp_bytes = self._build_nxdomain_reply(req)
            total_ms = (time.perf_counter_ns() - t0) / 1e6
            self.db.log_dns_query(
                client_ip=client_ip,
                query_domain=qname,
                normalized_domain=norm_q,
                qtype=qtype_name,
                action="BLOCKED",
                reason="doh_canary_nxdomain",
                risk_score=1.0,
                threshold=self.classifier.threshold,
                is_pages_dev=False,
                cache_hit=False,
                inference_ms=0.0,
                total_ms=round(total_ms, 4),
                response_ip="NXDOMAIN",
                upstream_server="",
                backend=self.classifier.backend,
            )
            return resp_bytes

        res = self.classifier.classify(qname)

        # Cross-process 1-click whitelist freshness check before returning any BLOCKED reply.
        if res.blocked and self.db is not None and res.normalized_domain:
            is_wl_db, _ = self.db.is_whitelisted(res.normalized_domain)
            if is_wl_db:
                self.classifier.refresh_whitelist()
                self.classifier.invalidate_cache(res.normalized_domain)
                if self.response_cache is not None:
                    self.response_cache.invalidate(res.normalized_domain)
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
                with self._health_lock:
                    self._consecutive_upstream_errors = 0
                    self._last_upstream_error = ""
                    self._last_upstream_ok_at = utc_now_iso()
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

        err_summary = f"{type(last_err).__name__}: {last_err}" if last_err else "upstream_error"
        with self._health_lock:
            self._consecutive_upstream_errors += 1
            self._last_upstream_error = err_summary

        if (
            self.enable_stale_on_upstream_error
            and not res.blocked
            and self.response_cache is not None
            and cache_key_dom
        ):
            stale = self.response_cache.get_stale(
                cache_key_dom,
                qtype_code,
                req.header.id,
                stale_ttl_sec=self.stale_reply_ttl_sec,
            )
            if stale is not None:
                stale_bytes, stale_ip, stale_upstream = stale
                with self._health_lock:
                    self._stale_serves_count += 1
                total_ms = (time.perf_counter_ns() - t0) / 1e6
                self.db.log_dns_query(
                    client_ip=client_ip,
                    query_domain=qname,
                    normalized_domain=res.normalized_domain,
                    qtype=qtype_name,
                    action=res.action,
                    reason=f"{res.reason}_stale_failover",
                    risk_score=res.risk_score,
                    threshold=res.threshold,
                    is_pages_dev=res.is_pages_dev,
                    cache_hit=True,
                    inference_ms=0.0,
                    total_ms=round(total_ms, 4),
                    response_ip=stale_ip,
                    upstream_server=f"{stale_upstream} (stale)",
                    backend=res.backend,
                )
                return stale_bytes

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
            try:
                sock.sendto(reply, self.client_address)
            except OSError:
                pass


class _ThreadedTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64


class _PalangTCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        conn: socket.socket = self.request
        conn.settimeout(3.0)
        client_ip = str(self.client_address[0])
        resolver: PalangDNSResolver = self.server.resolver  # type: ignore[attr-defined]
        try:
            while True:
                hdr = _recv_exact(conn, 2)
                if not hdr:
                    break
                (msg_len,) = struct.unpack("!H", hdr)
                if msg_len <= 0:
                    break
                raw_query = _recv_exact(conn, msg_len)
                if not raw_query:
                    break
                reply = resolver.resolve_packet(raw_query, client_ip=client_ip)
                if reply:
                    conn.sendall(struct.pack("!H", len(reply)) + reply)
        except (TimeoutError, ConnectionResetError, BrokenPipeError, OSError):
            pass


class PalangDNSServer:
    """Threaded UDP + TCP DNS Firewall lifecycle manager with SQLite heartbeat."""

    def __init__(
        self,
        resolver: PalangDNSResolver,
        host: str = "0.0.0.0",
        port: int = 53,
        heartbeat_interval_sec: float = 5.0,
        enable_tcp: bool = True,
        log_retention_days: float = 30.0,
    ) -> None:
        self.resolver = resolver
        self.host = str(host)
        self.port = int(port)
        self.heartbeat_interval_sec = max(0.5, float(heartbeat_interval_sec))
        self.enable_tcp = bool(enable_tcp)
        self.log_retention_days = max(0.0, float(log_retention_days))
        self._last_prune_mono: float = 0.0
        self._prune_interval_sec: float = 3600.0

        self._tcp_server: _ThreadedTCPServer | None = None
        if self.enable_tcp:
            attempts = 5 if self.port == 0 else 1
            last_exc: OSError | None = None
            udp_srv: _ThreadedUDPServer | None = None
            tcp_srv: _ThreadedTCPServer | None = None
            for _ in range(attempts):
                udp_cand: _ThreadedUDPServer | None = None
                try:
                    udp_cand = _ThreadedUDPServer((self.host, self.port), _PalangUDPHandler)
                    cand_port = int(udp_cand.server_address[1])
                    tcp_cand = _ThreadedTCPServer((self.host, cand_port), _PalangTCPHandler)
                    udp_srv = udp_cand
                    tcp_srv = tcp_cand
                    break
                except OSError as exc:
                    last_exc = exc
                    if udp_cand is not None:
                        try:
                            udp_cand.server_close()
                        except Exception:
                            pass
            if udp_srv is None or tcp_srv is None:
                raise last_exc if last_exc is not None else OSError("Failed to bind UDP+TCP DNS sockets")
            self._server = udp_srv
            self._tcp_server = tcp_srv
            self._tcp_server.resolver = self.resolver  # type: ignore[attr-defined]
        else:
            self._server = _ThreadedUDPServer((self.host, self.port), _PalangUDPHandler)

        self._server.resolver = self.resolver  # type: ignore[attr-defined]

        self._stop_event = threading.Event()
        self._server_thread: threading.Thread | None = None
        self._tcp_thread: threading.Thread | None = None
        self._heartbeat_thread: threading.Thread | None = None
        self._started_at: str | None = None
        self._running = False
        self._startup_lan_ip: str = detect_primary_lan_ip()
        self.last_detected_lan_ip: str = self._startup_lan_ip

    @property
    def bound_port(self) -> int:
        return int(self._server.server_address[1])

    @property
    def bound_tcp_port(self) -> int | None:
        if self._tcp_server is None:
            return None
        return int(self._tcp_server.server_address[1])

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

    def _maybe_prune_logs(self, force: bool = False) -> None:
        """Prune `dns_logs` older than `log_retention_days` at most once per hour."""
        if self.log_retention_days <= 0:
            return
        now = time.monotonic()
        if not force and (now - self._last_prune_mono) < self._prune_interval_sec:
            return
        self._last_prune_mono = now
        try:
            self.resolver.db.prune_dns_logs(self.log_retention_days)
        except Exception:
            pass

    def _heartbeat_loop(self) -> None:
        while not self._stop_event.wait(self.heartbeat_interval_sec):
            try:
                self._write_heartbeat("RUNNING")
                self._maybe_prune_logs()
                diag = get_network_diagnostics(previous_lan_ip=self.last_detected_lan_ip)
                if diag["ip_changed"]:
                    print(
                        f"[PALANG.IN] PERINGATAN JARINGAN: IPv4 LAN berubah {self.last_detected_lan_ip} -> "
                        f"{diag['primary_lan_ip']}. Periksa DHCP Primary DNS router.",
                        file=sys.stderr,
                    )
                    self.last_detected_lan_ip = diag["primary_lan_ip"]
            except Exception:
                pass

    def start(self) -> None:
        """Start UDP/TCP DNS server and heartbeat threads in the background."""
        if self._running:
            return
        self._stop_event.clear()
        self._started_at = utc_now_iso()
        self._write_heartbeat("RUNNING")
        self._maybe_prune_logs(force=True)

        self._server_thread = threading.Thread(
            target=self._server.serve_forever,
            kwargs={"poll_interval": 0.25},
            name="palang-dns-udp",
            daemon=True,
        )
        self._server_thread.start()

        if self._tcp_server is not None:
            self._tcp_thread = threading.Thread(
                target=self._tcp_server.serve_forever,
                kwargs={"poll_interval": 0.25},
                name="palang-dns-tcp",
                daemon=True,
            )
            self._tcp_thread.start()

        self._heartbeat_thread = threading.Thread(
            target=self._heartbeat_loop,
            name="palang-dns-heartbeat",
            daemon=True,
        )
        self._heartbeat_thread.start()
        self._running = True

    def stop(self) -> None:
        """Gracefully shut down UDP/TCP servers, close sockets, and mark status STOPPED."""
        self._stop_event.set()
        if self._running:
            try:
                self._server.shutdown()
            except Exception:
                pass
            if self._tcp_server is not None:
                try:
                    self._tcp_server.shutdown()
                except Exception:
                    pass
        try:
            self._server.server_close()
        except Exception:
            pass
        if self._tcp_server is not None:
            try:
                self._tcp_server.server_close()
            except Exception:
                pass

        if self._server_thread and self._server_thread.is_alive():
            self._server_thread.join(timeout=2.0)
        if self._tcp_thread and self._tcp_thread.is_alive():
            self._tcp_thread.join(timeout=2.0)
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
    timeout_sec = float(os.environ.get("UPSTREAM_TIMEOUT_SEC") or dns_cfg.get("upstream_timeout_sec", 2.0))
    cache_max_size = int(os.environ.get("CACHE_MAX_SIZE") or dns_cfg.get("cache_max_size", 4096))
    enable_tcp = bool(dns_cfg.get("enable_tcp", True)) and not bool(getattr(args, "no_tcp", False))
    enable_doh_canary = bool(dns_cfg.get("enable_doh_canary_block", True))
    stale_env = os.environ.get("DNS_SERVE_STALE_ON_ERROR")
    enable_stale = (
        str(stale_env).strip().lower() in {"1", "true", "yes", "on"}
        if stale_env is not None
        else bool(dns_cfg.get("enable_stale_on_upstream_error", True))
    )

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
        "enable_tcp": enable_tcp,
        "enable_doh_canary_block": enable_doh_canary,
        "doh_canary_domains": dns_cfg.get("doh_canary_domains"),
        "enable_stale_on_upstream_error": enable_stale,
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
    parser.add_argument("--no-tcp", action="store_true", help="Nonaktifkan DNS TCP fallback listener.")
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
        block_ttl_sec=int(dns_cfg.get("block_ttl_sec", 5)),
        enable_response_cache=bool(dns_cfg.get("enable_response_cache", True)),
        response_cache_max_size=int(dns_cfg.get("response_cache_max_size", 4096)),
        response_cache_max_ttl_sec=int(dns_cfg.get("response_cache_max_ttl_sec", 300)),
        enable_stale_on_upstream_error=opts["enable_stale_on_upstream_error"],
        stale_max_age_sec=float(dns_cfg.get("stale_max_age_sec", 300.0)),
        stale_reply_ttl_sec=int(dns_cfg.get("stale_reply_ttl_sec", 15)),
        enable_doh_canary_block=opts["enable_doh_canary_block"],
        doh_canary_domains=opts["doh_canary_domains"],
    )

    try:
        server = PalangDNSServer(
            resolver=resolver,
            host=opts["host"],
            port=opts["port"],
            heartbeat_interval_sec=float(dns_cfg.get("heartbeat_interval_sec", 5.0)),
            enable_tcp=opts["enable_tcp"],
            log_retention_days=float(dns_cfg.get("log_retention_days", 30.0)),
        )
    except (PermissionError, OSError) as exc:
        print(diagnose_port_bind_error(opts["host"], opts["port"], exc), file=sys.stderr)
        sys.exit(1)

    lan_ip = detect_primary_lan_ip()
    net_diag = get_network_diagnostics()
    tcp_label = f"{opts['host']}:{server.bound_tcp_port}" if server.bound_tcp_port else "DISABLED"
    print("=" * 68)
    print("  P A L [A] N G . [I] N  —  Local AI-DNS Firewall")
    print("  \"Dipalang di Ujung Jaringan, Lumpuh di Pusat Bandar.\"")
    print("=" * 68)
    print(f"  LAN IPv4     : {lan_ip} (isi sebagai Primary DNS router)")
    print(f"  Bind UDP/TCP : {opts['host']}:{server.bound_port} (TCP: {tcp_label})")
    print(f"  Backend AI   : {classifier.backend} (threshold >= {classifier.threshold:.2f}, block TTL={resolver.block_ttl_sec}s)")
    print(f"  DoH Canary   : {'BLOCK NXDOMAIN (5s)' if resolver.enable_doh_canary_block else 'PASS'} ({len(resolver.doh_canary_domains)} domains)")
    print(f"  Upstream DNS : {opts['upstream']} (fallback: {opts['fallback']}, timeout={opts['timeout_sec']}s, stale_failover={resolver.enable_stale_on_upstream_error})")
    if net_diag["warnings"]:
        for w in net_diag["warnings"]:
            print(f"  [JARINGAN]   : {w}")
    print(f"  SQLite DB    : {opts['db_path']} (WAL mode, whitelist aktif: {len(db.get_whitelist_entries())}, +{newly_seeded} baru)")
    print("  Tekan Ctrl+C untuk menghentikan server dengan aman.")
    print("=" * 68)

    server.serve_forever()


if __name__ == "__main__":
    main()
