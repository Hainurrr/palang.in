"""SQLite persistence layer for PALANG.IN Local AI-DNS Firewall & Dashboard."""

from __future__ import annotations

import csv
import json
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable, Iterator

from src.data_prep.fetch_negatives import (
    extract_hostname_from_url,
    is_valid_hostname,
    normalize_domain,
)

SHARED_CLOUD_SUFFIXES: frozenset[str] = frozenset(
    {
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "netlify.app",
        "vercel.app",
        "github.io",
        "gitlab.io",
        "blogspot.com",
        "blogspot.co.id",
        "web.app",
        "firebaseapp.com",
        "b-cdn.net",
        "kinsta.cloud",
        "jimdofree.com",
        "wordpress.com",
        "wixsite.com",
        "weebly.com",
        "carrd.co",
        "herokuapp.com",
        "onrender.com",
        "fly.dev",
        "railway.app",
        "deno.dev",
        "is-a.dev",
        "surge.sh",
        "glitch.me",
    }
)

DEFAULT_TRUSTED_PARENT_WHITELIST: tuple[str, ...] = (
    # E-commerce & Big Tech CDN
    "amazon.com",
    "media-amazon.com",
    "ssl-images-amazon.com",
    "apple.com",
    "aaplimg.com",
    "icloud.com",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "facebook.com",
    "whatsapp.net",
    "whatsapp.com",
    "tiktok.com",
    "tiktokcdn.com",
    "tokopedia.com",
    "shopee.co.id",
    "susercontent.com",
    "toto.co.id",
    "doubleclick.net",
    "adtrafficquality.google",
    # Perbankan, Pembayaran & Fintech Indonesia
    "jenius.com",
    "bca.co.id",
    "bankmandiri.co.id",
    "bri.co.id",
    "bni.co.id",
    "gopay.co.id",
    "ovo.id",
    "dana.id",
    "stockbit.com",
    "bibit.id",
    "ajaib.co.id",
    "pluang.com",
)

PROTECTED_INSTITUTIONAL_SUFFIXES: frozenset[str] = frozenset(
    {"go.id", "ac.id", "mil.id", "sch.id"}
)
VALID_FEEDBACK_LABELS: frozenset[str] = frozenset(
    {"benign_fp", "judol_fn", "institutional_defaced_subpath"}
)
VALID_FEEDBACK_REVIEW_STATUSES: frozenset[str] = frozenset(
    {"PENDING_REVIEW", "APPROVED_FOR_CURATION", "REJECTED"}
)


def utc_now_iso() -> str:
    """Return current UTC timestamp formatted with millisecond precision."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")


def sanitize_control_chars(value: str) -> str:
    """Replace ASCII control chars (including CR/LF/tabs) and collapse whitespace."""
    if not isinstance(value, str):
        return ""
    cleaned = _CONTROL_CHAR_RE.sub(" ", value)
    return " ".join(cleaned.split())


def extract_curation_domain(raw_input: str) -> str:
    """Safely extract and validate a normalized hostname from a domain or URL string."""
    cleaned = sanitize_control_chars(str(raw_input or ""))
    if not cleaned:
        raise ValueError("Masukkan domain atau URL yang valid (tidak boleh kosong).")
    if " " in cleaned:
        raise ValueError(
            "Input mengandung spasi atau karakter kontrol tidak valid; masukkan satu domain atau URL saja."
        )

    candidate = re.sub(r"^hxxps://", "https://", cleaned, flags=re.IGNORECASE)
    candidate = re.sub(r"^hxxp://", "http://", candidate, flags=re.IGNORECASE)
    norm = extract_hostname_from_url(candidate)
    if not norm or not is_valid_hostname(norm):
        raise ValueError(
            f"Domain atau URL tidak valid: {cleaned!r}. Pastikan hostname valid (bukan IP, localhost, atau skema non-HTTP)."
        )
    return norm


def _parse_iso_utc(ts: str | None) -> datetime | None:
    if not ts:
        return None
    clean = str(ts).strip()
    if clean.endswith("Z"):
        clean = clean[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(clean)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except ValueError:
        return None


def _coerce_whitelist_match_subdomains(domain: str, match_subdomains: bool) -> int:
    if not match_subdomains:
        return 0
    # Prevent bare shared cloud suffixes (e.g. `pages.dev`) from wildcarding all tenants.
    if domain in SHARED_CLOUD_SUFFIXES:
        return 0
    return 1


class FirewallDB:
    """SQLite storage manager for DNS query logs, whitelist, benchmarks, and service status."""

    def __init__(self, db_path: str | Path = "data/db/palang_in.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=5000;")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        """Create tables and indexes if absent and configure WAL mode."""
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS dns_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    client_ip TEXT NOT NULL,
                    query_domain TEXT NOT NULL,
                    normalized_domain TEXT NOT NULL,
                    qtype TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL DEFAULT '',
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    threshold REAL NOT NULL DEFAULT 0.89,
                    is_pages_dev INTEGER NOT NULL DEFAULT 0,
                    cache_hit INTEGER NOT NULL DEFAULT 0,
                    inference_ms REAL NOT NULL DEFAULT 0.0,
                    total_ms REAL NOT NULL DEFAULT 0.0,
                    response_ip TEXT NOT NULL DEFAULT '',
                    upstream_server TEXT NOT NULL DEFAULT '',
                    backend TEXT NOT NULL DEFAULT 'openvino_int8'
                );

                CREATE INDEX IF NOT EXISTS idx_dns_logs_timestamp
                    ON dns_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_dns_logs_norm_domain
                    ON dns_logs(normalized_domain);
                CREATE INDEX IF NOT EXISTS idx_dns_logs_action
                    ON dns_logs(action);
                CREATE INDEX IF NOT EXISTS idx_dns_logs_pages_dev
                    ON dns_logs(is_pages_dev);

                CREATE TABLE IF NOT EXISTS whitelist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    match_subdomains INTEGER NOT NULL DEFAULT 1,
                    source TEXT NOT NULL DEFAULT 'manual',
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_whitelist_domain
                    ON whitelist(domain);

                CREATE TABLE IF NOT EXISTS blocklist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL DEFAULT 'manual',
                    note TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_blocklist_domain
                    ON blocklist(domain);

                CREATE TABLE IF NOT EXISTS enrichment_queue (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    enrichment_score REAL NOT NULL DEFAULT 0.0,
                    signals_json TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_enrichment_status
                    ON enrichment_queue(status);

                CREATE TABLE IF NOT EXISTS benchmarks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    backend TEXT NOT NULL,
                    threshold_mode TEXT NOT NULL,
                    threshold REAL NOT NULL,
                    subset TEXT NOT NULL,
                    total INTEGER NOT NULL,
                    accuracy REAL NOT NULL,
                    precision REAL NOT NULL,
                    recall REAL NOT NULL,
                    f1 REAL NOT NULL,
                    fpr REAL NOT NULL,
                    roc_auc REAL,
                    pr_auc REAL,
                    latency_mean_ms REAL NOT NULL,
                    latency_p95_ms REAL NOT NULL,
                    qps REAL NOT NULL,
                    sync_throughput_dom_s REAL NOT NULL,
                    async_throughput_dom_s REAL,
                    speedup_latency REAL NOT NULL,
                    speedup_throughput REAL NOT NULL,
                    disk_size_kb REAL NOT NULL,
                    UNIQUE(recorded_at, backend, threshold_mode, subset)
                );

                CREATE TABLE IF NOT EXISTS service_status (
                    service_name TEXT PRIMARY KEY,
                    status TEXT NOT NULL,
                    pid INTEGER,
                    host TEXT NOT NULL DEFAULT '',
                    port INTEGER NOT NULL DEFAULT 53,
                    backend TEXT NOT NULL DEFAULT 'openvino_int8',
                    threshold REAL NOT NULL DEFAULT 0.89,
                    upstream_dns TEXT NOT NULL DEFAULT '1.1.1.1',
                    started_at TEXT,
                    last_heartbeat TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS curated_feedback (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    domain TEXT NOT NULL UNIQUE,
                    feedback_label TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
                    risk_score REAL NOT NULL DEFAULT 0.0,
                    source TEXT NOT NULL DEFAULT 'dashboard_hitl',
                    reviewer TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    guardrail_flag TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    reviewed_at TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_curated_feedback_status
                    ON curated_feedback(review_status);
                """
            )
        self.enforce_shared_cloud_exact_only()

    def enforce_shared_cloud_exact_only(self) -> int:
        """Force exact-only matching for shared hosting/builder domains in whitelist."""
        suffixes = sorted(SHARED_CLOUD_SUFFIXES)
        placeholders = ",".join("?" for _ in suffixes)
        with self._connect() as conn:
            cur = conn.execute(
                f"""
                UPDATE whitelist
                SET match_subdomains = 0
                WHERE match_subdomains = 1
                  AND domain IN ({placeholders})
                """,
                suffixes,
            )
            return max(0, int(cur.rowcount))

    def seed_whitelist(
        self,
        domains: Iterable[str] | None = None,
        source: str = "seed",
        note: str = "Seed whitelist Fase 1/2",
        match_subdomains: bool = True,
    ) -> int:
        """Idempotently insert seed whitelist entries; return number of inserted rows."""
        seed_source = DEFAULT_TRUSTED_PARENT_WHITELIST if domains is None else domains
        now_ts = utc_now_iso()
        inserted = 0
        with self._connect() as conn:
            for raw in seed_source:
                norm = normalize_domain(str(raw))
                if not norm:
                    continue
                match_sub = _coerce_whitelist_match_subdomains(norm, match_subdomains)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO whitelist (domain, match_subdomains, source, note, created_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (norm, match_sub, source, note, now_ts),
                )
                inserted += max(0, int(cur.rowcount))
                if match_sub == 1:
                    conn.execute(
                        """
                        UPDATE whitelist
                        SET match_subdomains = 1
                        WHERE domain = ?
                          AND source = 'seed'
                          AND match_subdomains = 0
                        """,
                        (norm,),
                    )
        self.enforce_shared_cloud_exact_only()
        return inserted

    def add_whitelist(
        self,
        domain: str,
        match_subdomains: bool = True,
        source: str = "manual",
        note: str = "",
    ) -> str:
        """Add or update a domain in the whitelist and return its normalized name."""
        norm = normalize_domain(domain)
        if not norm:
            raise ValueError(f"Domain whitelist tidak valid: {domain!r}")
        match_sub = _coerce_whitelist_match_subdomains(norm, match_subdomains)
        now_ts = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO whitelist (domain, match_subdomains, source, note, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    match_subdomains = excluded.match_subdomains,
                    source = excluded.source,
                    note = CASE WHEN excluded.note != '' THEN excluded.note ELSE whitelist.note END,
                    created_at = excluded.created_at
                """,
                (norm, match_sub, source, note, now_ts),
            )
        return norm

    def remove_whitelist(self, domain: str) -> bool:
        """Remove a domain from the whitelist; return True if a row was deleted."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM whitelist WHERE domain = ?", (norm,))
            return cur.rowcount > 0

    def get_whitelist_entries(self) -> list[dict]:
        """Return all whitelist rows ordered alphabetically by domain."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, domain, match_subdomains, source, note, created_at
                FROM whitelist
                ORDER BY domain ASC
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def get_whitelist_signature(self) -> tuple[int, int, str]:
        """Return lightweight `(count, max_id, max_created_at)` signature for live sync."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       COALESCE(MAX(id), 0) AS max_id,
                       COALESCE(MAX(created_at), '') AS max_ts
                FROM whitelist
                """
            ).fetchone()
            return (int(row["cnt"]), int(row["max_id"]), str(row["max_ts"]))

    def is_whitelisted(self, domain: str) -> tuple[bool, str | None]:
        """Check whether `domain` matches an exact or subdomain-enabled whitelist entry."""
        norm = normalize_domain(domain)
        if not norm:
            return False, None

        labels = norm.split(".")
        parents = [".".join(labels[i:]) for i in range(1, max(1, len(labels) - 1))]
        with self._connect() as conn:
            exact = conn.execute(
                "SELECT domain FROM whitelist WHERE domain = ? LIMIT 1",
                (norm,),
            ).fetchone()
            if exact is not None:
                return True, str(exact["domain"])

            if parents:
                placeholders = ",".join("?" for _ in parents)
                parent_row = conn.execute(
                    f"""
                    SELECT domain
                    FROM whitelist
                    WHERE match_subdomains = 1
                      AND domain IN ({placeholders})
                    ORDER BY length(domain) DESC
                    LIMIT 1
                    """,
                    parents,
                ).fetchone()
                if parent_row is not None:
                    return True, str(parent_row["domain"])

        return False, None

    def add_blocklist(
        self,
        domain: str,
        source: str = "manual",
        note: str = "",
    ) -> str:
        """Add or update a domain in the human-confirmed blocklist; return normalized name."""
        norm = normalize_domain(domain)
        if not norm:
            raise ValueError(f"Domain blocklist tidak valid: {domain!r}")
        now_ts = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO blocklist (domain, source, note, created_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    source = excluded.source,
                    note = CASE WHEN excluded.note != '' THEN excluded.note ELSE blocklist.note END,
                    created_at = excluded.created_at
                """,
                (norm, str(source or "manual"), str(note or ""), now_ts),
            )
        return norm

    def remove_blocklist(self, domain: str) -> bool:
        """Remove a domain from the blocklist; return True if a row was deleted."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM blocklist WHERE domain = ?", (norm,))
            return cur.rowcount > 0

    def get_blocklist_entries(self) -> list[dict]:
        """Return all blocklist rows ordered alphabetically by domain."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, domain, source, note, created_at
                FROM blocklist
                ORDER BY domain ASC
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def get_blocklist_signature(self) -> tuple[int, int, str]:
        """Return lightweight `(count, max_id, max_created_at)` signature for live sync."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt,
                       COALESCE(MAX(id), 0) AS max_id,
                       COALESCE(MAX(created_at), '') AS max_ts
                FROM blocklist
                """
            ).fetchone()
            return (int(row["cnt"]), int(row["max_id"]), str(row["max_ts"]))

    def is_blocklisted(self, domain: str) -> tuple[bool, str | None]:
        """Check whether `domain` matches an exact or parent blocklist entry."""
        norm = normalize_domain(domain)
        if not norm:
            return False, None

        labels = norm.split(".")
        parents = [".".join(labels[i:]) for i in range(1, max(1, len(labels) - 1))]
        with self._connect() as conn:
            exact = conn.execute(
                "SELECT domain FROM blocklist WHERE domain = ? LIMIT 1",
                (norm,),
            ).fetchone()
            if exact is not None:
                return True, str(exact["domain"])

            if parents:
                placeholders = ",".join("?" for _ in parents)
                parent_row = conn.execute(
                    f"""
                    SELECT domain
                    FROM blocklist
                    WHERE domain IN ({placeholders})
                    ORDER BY length(domain) DESC
                    LIMIT 1
                    """,
                    parents,
                ).fetchone()
                if parent_row is not None:
                    return True, str(parent_row["domain"])

        return False, None

    def enqueue_enrichment(self, domain: str, risk_score: float = 0.0) -> bool:
        """Insert a domain into the enrichment queue if not already present."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        now_ts = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO enrichment_queue
                    (domain, status, risk_score, enrichment_score, signals_json, created_at, updated_at)
                VALUES (?, 'PENDING', ?, 0.0, '', ?, ?)
                """,
                (norm, float(risk_score), now_ts, now_ts),
            )
            return cur.rowcount > 0

    def get_pending_enrichment(self, limit: int = 20) -> list[dict]:
        """Return pending enrichment queue items ordered oldest first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM enrichment_queue
                WHERE status = 'PENDING'
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def update_enrichment(
        self,
        domain: str,
        status: str,
        score: float = 0.0,
        signals_json: str = "",
    ) -> bool:
        """Update enrichment queue item status, score, and signals."""
        norm = normalize_domain(domain)
        if not norm:
            return False
        now_ts = utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE enrichment_queue
                SET status = ?, enrichment_score = ?, signals_json = ?, updated_at = ?
                WHERE domain = ?
                """,
                (str(status), float(score), str(signals_json), now_ts, norm),
            )
            return cur.rowcount > 0

    def get_enrichment_entries(self, status: str | None = None) -> list[dict]:
        """Return enrichment queue entries, optionally filtered by status."""
        with self._connect() as conn:
            if status and status.upper() != "ALL":
                rows = conn.execute(
                    "SELECT * FROM enrichment_queue WHERE status = ? ORDER BY id DESC",
                    (status.upper(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM enrichment_queue ORDER BY id DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def log_dns_query(
        self,
        client_ip: str,
        query_domain: str,
        normalized_domain: str,
        qtype: str,
        action: str,
        reason: str,
        risk_score: float,
        threshold: float,
        is_pages_dev: bool | int,
        cache_hit: bool | int,
        inference_ms: float,
        total_ms: float,
        response_ip: str = "",
        upstream_server: str = "",
        backend: str = "openvino_int8",
        timestamp: str | None = None,
    ) -> int:
        """Persist one DNS query audit record and return its inserted row ID."""
        ts = timestamp or utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO dns_logs (
                    timestamp, client_ip, query_domain, normalized_domain, qtype,
                    action, reason, risk_score, threshold, is_pages_dev, cache_hit,
                    inference_ms, total_ms, response_ip, upstream_server, backend
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    str(client_ip),
                    str(query_domain),
                    str(normalized_domain),
                    str(qtype),
                    str(action),
                    str(reason),
                    float(risk_score),
                    float(threshold),
                    int(bool(is_pages_dev)),
                    int(bool(cache_hit)),
                    float(inference_ms),
                    float(total_ms),
                    str(response_ip),
                    str(upstream_server),
                    str(backend),
                ),
            )
            return int(cur.lastrowid)

    def clear_dns_logs(self) -> int:
        """Delete demo query rows from `dns_logs` without altering whitelist or benchmarks."""
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM dns_logs")
            return max(0, int(cur.rowcount))

    def prune_dns_logs(self, retention_days: float = 30.0) -> int:
        """Delete `dns_logs` rows older than `retention_days` (ISO-8601 UTC lexicographic cutoff)."""
        days = float(retention_days)
        if days <= 0:
            return 0
        cutoff_dt = datetime.now(timezone.utc) - timedelta(days=days)
        cutoff_iso = cutoff_dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM dns_logs WHERE timestamp < ?", (cutoff_iso,))
            return max(0, int(cur.rowcount))

    def delete_dns_logs_for_domain(self, domain: str, action: str | None = None) -> int:
        """Delete DNS log rows for one domain (optionally filtered by action)."""
        norm = normalize_domain(domain)
        if not norm:
            return 0
        with self._connect() as conn:
            if action and action.upper() != "ALL":
                cur = conn.execute(
                    "DELETE FROM dns_logs WHERE normalized_domain = ? AND action = ?",
                    (norm, action.upper()),
                )
            else:
                cur = conn.execute(
                    "DELETE FROM dns_logs WHERE normalized_domain = ?",
                    (norm,),
                )
            return max(0, int(cur.rowcount))

    def get_recent_logs(
        self,
        limit: int = 200,
        action: str | None = None,
        pages_dev_only: bool = False,
        search: str | None = None,
    ) -> list[dict]:
        """Fetch recent DNS logs with optional action, `.pages.dev`, and substring filters."""
        clauses: list[str] = []
        params: list[object] = []

        if action and action.upper() != "ALL":
            clauses.append("action = ?")
            params.append(action.upper())
        if pages_dev_only:
            clauses.append("is_pages_dev = 1")
        if search:
            term = f"%{search.strip().lower()}%"
            clauses.append("(normalized_domain LIKE ? OR query_domain LIKE ?)")
            params.extend([term, term])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        params.append(max(1, int(limit)))

        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, timestamp, client_ip, query_domain, normalized_domain, qtype,
                       action, reason, risk_score, threshold, is_pages_dev, cache_hit,
                       inference_ms, total_ms, response_ip, upstream_server, backend
                FROM dns_logs
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
            return [dict(row) for row in rows]

    def get_summary_stats(self) -> dict:
        """Compute aggregate firewall KPI metrics from `dns_logs` and `whitelist`."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total_queries,
                    COALESCE(SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS blocked_count,
                    COALESCE(SUM(CASE WHEN action = 'ALLOWED' THEN 1 ELSE 0 END), 0) AS allowed_count,
                    COALESCE(SUM(CASE WHEN action = 'WHITELISTED' THEN 1 ELSE 0 END), 0) AS whitelisted_count,
                    COALESCE(SUM(CASE WHEN action = 'ERROR' THEN 1 ELSE 0 END), 0) AS error_count,
                    COALESCE(SUM(CASE WHEN cache_hit = 1 THEN 1 ELSE 0 END), 0) AS cache_hits,
                    COALESCE(SUM(CASE WHEN is_pages_dev = 1 THEN 1 ELSE 0 END), 0) AS pages_dev_total,
                    COALESCE(SUM(CASE WHEN is_pages_dev = 1 AND action = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS pages_dev_blocked,
                    COALESCE(SUM(CASE WHEN is_pages_dev = 1 AND action = 'ALLOWED' THEN 1 ELSE 0 END), 0) AS pages_dev_allowed,
                    COALESCE(SUM(CASE WHEN is_pages_dev = 1 AND action = 'WHITELISTED' THEN 1 ELSE 0 END), 0) AS pages_dev_whitelisted,
                    COALESCE(AVG(CASE WHEN cache_hit = 0 AND action IN ('BLOCKED', 'ALLOWED') THEN inference_ms END), 0.0) AS avg_inference_ms,
                    COALESCE(AVG(total_ms), 0.0) AS avg_total_ms
                FROM dns_logs
                """
            ).fetchone()
            wl_row = conn.execute("SELECT COUNT(*) AS cnt FROM whitelist").fetchone()

        total = int(row["total_queries"])
        blocked = int(row["blocked_count"])
        cache_hits = int(row["cache_hits"])
        pd_total = int(row["pages_dev_total"])

        return {
            "total_queries": total,
            "blocked_count": blocked,
            "allowed_count": int(row["allowed_count"]),
            "whitelisted_count": int(row["whitelisted_count"]),
            "error_count": int(row["error_count"]),
            "cache_hits": cache_hits,
            "cache_hit_rate": round((cache_hits / total) if total > 0 else 0.0, 4),
            "block_rate": round((blocked / total) if total > 0 else 0.0, 4),
            "pages_dev_total": pd_total,
            "pages_dev_blocked": int(row["pages_dev_blocked"]),
            "pages_dev_allowed": int(row["pages_dev_allowed"]),
            "pages_dev_whitelisted": int(row["pages_dev_whitelisted"]),
            "pages_dev_ratio": round((pd_total / total) if total > 0 else 0.0, 4),
            "avg_inference_ms": round(float(row["avg_inference_ms"]), 4),
            "avg_total_ms": round(float(row["avg_total_ms"]), 4),
            "whitelist_count": int(wl_row["cnt"]),
        }

    def get_timeseries_stats(self, limit: int = 60) -> list[dict]:
        """Return per-minute query counts grouped by action."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    substr(timestamp, 1, 16) AS minute_bucket,
                    COUNT(*) AS total,
                    COALESCE(SUM(CASE WHEN action = 'BLOCKED' THEN 1 ELSE 0 END), 0) AS blocked,
                    COALESCE(SUM(CASE WHEN action = 'ALLOWED' THEN 1 ELSE 0 END), 0) AS allowed,
                    COALESCE(SUM(CASE WHEN action = 'WHITELISTED' THEN 1 ELSE 0 END), 0) AS whitelisted
                FROM dns_logs
                GROUP BY minute_bucket
                ORDER BY minute_bucket DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
            return [dict(row) for row in reversed(rows)]

    def get_top_blocked_domains(
        self,
        limit: int = 15,
        exclude_whitelisted: bool = True,
    ) -> list[dict]:
        """Return most frequently blocked domains with latest risk score and `.pages.dev` flag."""
        top_n = max(1, int(limit))
        base_sql = """
            SELECT
                normalized_domain,
                COUNT(*) AS hit_count,
                MAX(risk_score) AS max_risk_score,
                MAX(is_pages_dev) AS is_pages_dev,
                MAX(timestamp) AS last_seen
            FROM dns_logs
            WHERE action = 'BLOCKED'
            GROUP BY normalized_domain
            ORDER BY hit_count DESC, max_risk_score DESC
        """
        with self._connect() as conn:
            if not exclude_whitelisted:
                rows = conn.execute(f"{base_sql}\nLIMIT ?", (top_n,)).fetchall()
                return [dict(row) for row in rows]

            wl_rows = conn.execute("SELECT domain, match_subdomains FROM whitelist").fetchall()
            wl_exact = {str(r["domain"]).lower() for r in wl_rows}
            wl_sub = {str(r["domain"]).lower() for r in wl_rows if int(r["match_subdomains"] or 0) == 1}
            rows = conn.execute(base_sql).fetchall()

        filtered: list[dict] = []
        for row in rows:
            dom = str(row["normalized_domain"] or "").lower()
            if not dom or dom in wl_exact:
                continue
            labels = dom.split(".")
            parents = [".".join(labels[i:]) for i in range(1, max(1, len(labels) - 1))]
            if any(p in wl_sub for p in parents):
                continue
            filtered.append(dict(row))
            if len(filtered) >= top_n:
                break
        return filtered

    def import_benchmark_json(self, json_path: str | Path) -> int:
        """Import Fase 1 `benchmark_results.json` rows idempotently into `benchmarks`."""
        path = Path(json_path)
        if not path.exists():
            return 0
        payload = json.loads(path.read_text(encoding="utf-8"))
        recorded_at = str(payload.get("generated_at") or utc_now_iso())
        backends = payload.get("backends", {})

        inserted = 0
        with self._connect() as conn:
            for backend_name, b_data in backends.items():
                lat = b_data.get("latency_batch1", {})
                tp = b_data.get("throughput", {})
                disk_kb = float(b_data.get("disk_size_kb") or 0.0)

                for thr_mode, m_key in (
                    ("default_0.50", "metrics_at_0_50"),
                    ("calibrated", "metrics_at_calibrated"),
                ):
                    subsets = b_data.get(m_key, {})
                    for subset_name, m in subsets.items():
                        if int(m.get("total", 0)) <= 0:
                            continue
                        cur = conn.execute(
                            """
                            INSERT OR IGNORE INTO benchmarks (
                                recorded_at, backend, threshold_mode, threshold, subset, total,
                                accuracy, precision, recall, f1, fpr, roc_auc, pr_auc,
                                latency_mean_ms, latency_p95_ms, qps,
                                sync_throughput_dom_s, async_throughput_dom_s,
                                speedup_latency, speedup_throughput, disk_size_kb
                            )
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (
                                recorded_at,
                                str(backend_name),
                                str(thr_mode),
                                float(m.get("threshold", 0.5)),
                                str(subset_name),
                                int(m.get("total", 0)),
                                float(m.get("accuracy", 0.0)),
                                float(m.get("precision", 0.0)),
                                float(m.get("recall", 0.0)),
                                float(m.get("f1", 0.0)),
                                float(m.get("fpr", 0.0)),
                                m.get("roc_auc"),
                                m.get("pr_auc"),
                                float(lat.get("mean_ms", 0.0)),
                                float(lat.get("p95_ms", 0.0)),
                                float(lat.get("qps", 0.0)),
                                float(tp.get("domains_per_sec", 0.0)),
                                tp.get("async_domains_per_sec"),
                                float(lat.get("speedup_vs_pytorch", 1.0)),
                                float(tp.get("speedup_vs_pytorch", 1.0)),
                                disk_kb,
                            ),
                        )
                        inserted += max(0, int(cur.rowcount))
        return inserted

    def get_benchmarks(self, latest_only: bool = True) -> list[dict]:
        """Read stored benchmark records from SQLite."""
        with self._connect() as conn:
            if latest_only:
                ts_row = conn.execute(
                    "SELECT recorded_at FROM benchmarks ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if ts_row is None:
                    return []
                rows = conn.execute(
                    """
                    SELECT * FROM benchmarks
                    WHERE recorded_at = ?
                    ORDER BY id ASC
                    """,
                    (ts_row["recorded_at"],),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM benchmarks ORDER BY id ASC").fetchall()
            return [dict(row) for row in rows]

    def update_service_status(
        self,
        status: str,
        host: str,
        port: int,
        backend: str,
        threshold: float,
        upstream_dns: str,
        pid: int | None = None,
        started_at: str | None = None,
        service_name: str = "dns_firewall",
    ) -> None:
        """Upsert live service status and heartbeat timestamp."""
        now_ts = utc_now_iso()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT started_at FROM service_status WHERE service_name = ?",
                (service_name,),
            ).fetchone()
            eff_started = started_at or (
                str(existing["started_at"])
                if existing is not None and existing["started_at"]
                else now_ts
            )
            conn.execute(
                """
                INSERT INTO service_status (
                    service_name, status, pid, host, port, backend,
                    threshold, upstream_dns, started_at, last_heartbeat
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(service_name) DO UPDATE SET
                    status = excluded.status,
                    pid = excluded.pid,
                    host = excluded.host,
                    port = excluded.port,
                    backend = excluded.backend,
                    threshold = excluded.threshold,
                    upstream_dns = excluded.upstream_dns,
                    started_at = COALESCE(excluded.started_at, service_status.started_at),
                    last_heartbeat = excluded.last_heartbeat
                """,
                (
                    service_name,
                    str(status),
                    pid,
                    str(host),
                    int(port),
                    str(backend),
                    float(threshold),
                    str(upstream_dns),
                    eff_started,
                    now_ts,
                ),
            )

    def get_service_status(
        self,
        stale_after_sec: float = 20.0,
        service_name: str = "dns_firewall",
    ) -> dict:
        """Fetch service status along with heartbeat freshness (`is_alive`)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM service_status WHERE service_name = ?",
                (service_name,),
            ).fetchone()

        if row is None:
            return {
                "service_name": service_name,
                "status": "OFFLINE",
                "is_alive": False,
                "pid": None,
                "host": None,
                "port": None,
                "backend": None,
                "threshold": None,
                "upstream_dns": None,
                "started_at": None,
                "last_heartbeat": None,
                "heartbeat_age_sec": None,
            }

        data = dict(row)
        hb_dt = _parse_iso_utc(data.get("last_heartbeat"))
        age_sec: float | None = None
        if hb_dt is not None:
            age_sec = max(0.0, (datetime.now(timezone.utc) - hb_dt).total_seconds())
        data["heartbeat_age_sec"] = round(age_sec, 2) if age_sec is not None else None
        data["is_alive"] = bool(
            data.get("status") == "RUNNING"
            and age_sec is not None
            and age_sec <= float(stale_after_sec)
        )
        return data

    def add_curated_feedback(
        self,
        domain: str,
        feedback_label: str,
        risk_score: float = 0.0,
        source: str = "dashboard_hitl",
        reviewer: str = "",
        note: str = "",
        protected_suffixes: Iterable[str] | None = None,
    ) -> dict:
        """Stage a normalized domain into curated_feedback under strict PENDING_REVIEW HITL."""
        norm = extract_curation_domain(str(domain))
        if norm in SHARED_CLOUD_SUFFIXES:
            raise ValueError(
                f"Root shared cloud/builder `{norm}` ditolak oleh guardrail agar tidak melabeli seluruh tenant."
            )

        lbl = str(feedback_label or "").strip().lower()
        if lbl not in VALID_FEEDBACK_LABELS:
            raise ValueError(
                f"Label feedback tidak dikenali: {feedback_label!r}. Pilih {sorted(VALID_FEEDBACK_LABELS)}."
            )

        rev_clean = str(reviewer or "").strip()
        note_clean = str(note or "").strip()
        if "\r" in rev_clean or "\n" in rev_clean or "\r" in note_clean or "\n" in note_clean:
            raise ValueError("Karakter newline tidak diizinkan pada reviewer atau catatan feedback.")

        prot_set = {
            normalize_domain(str(s))
            for s in (
                protected_suffixes
                if protected_suffixes is not None
                else PROTECTED_INSTITUTIONAL_SUFFIXES
            )
            if normalize_domain(str(s))
        }
        is_institutional = any(norm == s or norm.endswith(f".{s}") for s in prot_set)
        eff_label = lbl
        guardrail_flag = ""
        if is_institutional and lbl == "judol_fn":
            eff_label = "institutional_defaced_subpath"
            guardrail_flag = "institutional_subpath_only"
        elif lbl == "institutional_defaced_subpath":
            guardrail_flag = "institutional_subpath_only"

        now_ts = utc_now_iso()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO curated_feedback (
                    domain, feedback_label, review_status, risk_score, source,
                    reviewer, note, guardrail_flag, created_at, reviewed_at
                )
                VALUES (?, ?, 'PENDING_REVIEW', ?, ?, ?, ?, ?, ?, NULL)
                ON CONFLICT(domain) DO UPDATE SET
                    feedback_label = excluded.feedback_label,
                    review_status = 'PENDING_REVIEW',
                    risk_score = excluded.risk_score,
                    source = excluded.source,
                    reviewer = CASE WHEN excluded.reviewer != '' THEN excluded.reviewer ELSE curated_feedback.reviewer END,
                    note = CASE WHEN excluded.note != '' THEN excluded.note ELSE curated_feedback.note END,
                    guardrail_flag = excluded.guardrail_flag,
                    created_at = excluded.created_at,
                    reviewed_at = NULL
                """,
                (
                    norm,
                    eff_label,
                    float(risk_score),
                    str(source or "dashboard_hitl").strip(),
                    rev_clean,
                    note_clean,
                    guardrail_flag,
                    now_ts,
                ),
            )
            row = conn.execute(
                "SELECT * FROM curated_feedback WHERE domain = ?",
                (norm,),
            ).fetchone()
            return dict(row)

    def submit_verified_judol_candidate(
        self,
        domain_or_url: str,
        *,
        risk_score: float = 0.0,
        source: str = "dashboard_quick_submit",
        note: str = "",
        protected_suffixes: Iterable[str] | None = None,
    ) -> dict:
        """Normalize a user-verified domain or URL and stage it for HITL PENDING_REVIEW."""
        clean_dom = extract_curation_domain(domain_or_url)
        clean_note = sanitize_control_chars(str(note or ""))
        clean_src = sanitize_control_chars(str(source or "dashboard_quick_submit")) or "dashboard_quick_submit"
        return self.add_curated_feedback(
            domain=clean_dom,
            feedback_label="judol_fn",
            risk_score=float(risk_score),
            source=clean_src,
            note=clean_note,
            protected_suffixes=protected_suffixes,
        )

    def review_curated_feedback(
        self,
        domain_or_id: str | int,
        approve: bool,
        reviewer: str,
        note: str = "",
    ) -> dict:
        """Approve or reject a staged curated feedback item with explicit reviewer attribution."""
        rev_clean = str(reviewer or "").strip()
        if not rev_clean:
            raise ValueError("Nama reviewer wajib diisi sebelum menyetujui atau menolak kurasi feedback.")
        note_clean = str(note or "").strip()
        if "\r" in rev_clean or "\n" in rev_clean or "\r" in note_clean or "\n" in note_clean:
            raise ValueError("Karakter newline tidak diizinkan pada nama reviewer atau catatan.")

        new_status = "APPROVED_FOR_CURATION" if approve else "REJECTED"
        now_ts = utc_now_iso()

        with self._connect() as conn:
            if isinstance(domain_or_id, int) or (
                isinstance(domain_or_id, str) and domain_or_id.strip().isdigit()
            ):
                row = conn.execute(
                    "SELECT * FROM curated_feedback WHERE id = ?",
                    (int(domain_or_id),),
                ).fetchone()
            else:
                norm = normalize_domain(str(domain_or_id))
                row = conn.execute(
                    "SELECT * FROM curated_feedback WHERE domain = ?",
                    (norm,),
                ).fetchone()

            if row is None:
                raise ValueError(f"Entri curated feedback tidak ditemukan: {domain_or_id!r}")

            conn.execute(
                """
                UPDATE curated_feedback
                SET review_status = ?,
                    reviewer = ?,
                    note = CASE WHEN ? != '' THEN ? ELSE note END,
                    reviewed_at = ?
                WHERE id = ?
                """,
                (new_status, rev_clean, note_clean, note_clean, now_ts, int(row["id"])),
            )
            updated = conn.execute(
                "SELECT * FROM curated_feedback WHERE id = ?",
                (int(row["id"]),),
            ).fetchone()
            return dict(updated)

    def get_curated_feedback(self, status: str | None = None) -> list[dict]:
        """Return staged/reviewed offline feedback items ordered newest first (zero PII)."""
        with self._connect() as conn:
            if status and status.upper() != "ALL":
                rows = conn.execute(
                    """
                    SELECT * FROM curated_feedback
                    WHERE review_status = ?
                    ORDER BY id DESC
                    """,
                    (status.upper(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM curated_feedback ORDER BY id DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def export_curated_feedback_csv(self, output_path: str | Path) -> dict:
        """Export strictly human-approved benign_fp / judol_fn rows to CSV (zero PII, offline-only)."""
        rows = list(reversed(self.get_curated_feedback()))
        export_rows: list[dict[str, object]] = []
        judol_fn_count = 0
        benign_fp_count = 0
        skipped_institutional = 0
        skipped_unapproved = 0

        for row in rows:
            if row.get("review_status") != "APPROVED_FOR_CURATION":
                skipped_unapproved += 1
                continue
            lbl = str(row.get("feedback_label") or "")
            gflag = str(row.get("guardrail_flag") or "")
            if gflag or lbl == "institutional_defaced_subpath":
                skipped_institutional += 1
                continue
            if lbl not in ("benign_fp", "judol_fn"):
                skipped_unapproved += 1
                continue

            num_label = 1 if lbl == "judol_fn" else 0
            if num_label == 1:
                judol_fn_count += 1
            else:
                benign_fp_count += 1

            export_rows.append(
                {
                    "fqdn": row["domain"],
                    "label": num_label,
                    "feedback_label": lbl,
                    "source": row["source"],
                    "reviewer": row["reviewer"],
                    "reviewed_at": row.get("reviewed_at") or "",
                }
            )

        out_file = Path(output_path)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        with out_file.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.DictWriter(
                fh,
                fieldnames=["fqdn", "label", "feedback_label", "source", "reviewer", "reviewed_at"],
            )
            writer.writeheader()
            writer.writerows(export_rows)

        return {
            "exported_count": len(export_rows),
            "judol_fn_count": judol_fn_count,
            "benign_fp_count": benign_fp_count,
            "skipped_institutional_count": skipped_institutional,
            "skipped_unapproved_count": skipped_unapproved,
            "output_csv": str(out_file),
        }
