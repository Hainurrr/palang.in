"""OpenVINO INT8 inference wrapper with thread-safe LRU cache and whitelist sync."""

from __future__ import annotations

import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import numpy as np

from src.ai_models.char_cnn import (
    DEFAULT_ALPHABET,
    DEFAULT_MAX_LEN,
    build_char_vocab,
    encode_domain,
)
from src.ai_models.openvino_env import ensure_openvino
from src.data_prep.fetch_negatives import (
    DEFAULT_CONFIG_PATH,
    load_settings,
    normalize_domain,
)
from src.dns_firewall.db import SHARED_CLOUD_SUFFIXES, FirewallDB

LOCAL_EXACT_DOMAINS: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "local", "broadcasthost", "wpad", "isatap"}
)
LOCAL_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".lan",
    ".home",
    ".arpa",
    ".internal",
    ".localhost",
    ".localdomain",
    ".home.arpa",
)


@dataclass(frozen=True)
class ClassificationResult:
    """Structured domain classification outcome."""

    domain: str
    normalized_domain: str
    action: str  # WHITELISTED | BLOCKED | ALLOWED
    blocked: bool
    risk_score: float
    threshold: float
    is_pages_dev: bool
    cache_hit: bool
    whitelisted: bool
    whitelist_match: str | None
    reason: str
    inference_ms: float
    backend: str


class DomainLRUCache:
    """Thread-safe in-memory LRU cache with monotonic TTL expiration."""

    def __init__(self, max_size: int = 4096, ttl_sec: float = 300.0) -> None:
        self.max_size = max(1, int(max_size))
        self.ttl_sec = max(0.0, float(ttl_sec))
        self._lock = threading.Lock()
        self._store: OrderedDict[str, tuple[float, float]] = OrderedDict()
        self._hits = 0
        self._misses = 0

    def get(self, key: str) -> float | None:
        now = time.monotonic()
        with self._lock:
            item = self._store.get(key)
            if item is None:
                self._misses += 1
                return None
            score, expires_at = item
            if self.ttl_sec > 0 and now >= expires_at:
                del self._store[key]
                self._misses += 1
                return None
            self._store.move_to_end(key)
            self._hits += 1
            return score

    def put(self, key: str, score: float) -> None:
        expires_at = time.monotonic() + self.ttl_sec if self.ttl_sec > 0 else float("inf")
        with self._lock:
            if key in self._store:
                self._store.move_to_end(key)
            self._store[key] = (float(score), expires_at)
            while len(self._store) > self.max_size:
                self._store.popitem(last=False)

    def invalidate(self, key: str | None = None) -> int:
        with self._lock:
            if key is None:
                count = len(self._store)
                self._store.clear()
                return count
            if key in self._store:
                del self._store[key]
                return 1
            return 0

    def invalidate_suffix(self, suffix: str) -> int:
        dot_suffix = f".{suffix}"
        with self._lock:
            targets = [
                k for k in self._store if k == suffix or k.endswith(dot_suffix)
            ]
            for k in targets:
                del self._store[k]
            return len(targets)

    def clear(self) -> None:
        self.invalidate(None)

    def stats(self) -> dict:
        with self._lock:
            total = self._hits + self._misses
            return {
                "size": len(self._store),
                "max_size": self.max_size,
                "ttl_sec": self.ttl_sec,
                "hits": self._hits,
                "misses": self._misses,
                "hit_rate": round((self._hits / total) if total > 0 else 0.0, 4),
            }


def _is_local_domain(norm: str) -> bool:
    if not norm or "." not in norm:
        return True
    if norm in LOCAL_EXACT_DOMAINS:
        return True
    return norm.endswith(LOCAL_SUFFIXES)


def _resolve_precision_from_backend(backend: str | None, precision: str | None) -> str:
    if precision:
        return precision.strip().lower()
    b = (backend or "openvino_int8").strip().lower()
    if b.endswith("fp16"):
        return "fp16"
    if b.endswith("fp32"):
        return "fp32"
    return "int8"


class DomainClassifierClient:
    """Thread-safe OpenVINO domain risk classifier with whitelist & LRU caching."""

    def __init__(
        self,
        model_xml_path: str | Path | None = None,
        db: FirewallDB | None = None,
        threshold: float = 0.89,
        backend: str = "openvino_int8",
        device: str = "CPU",
        toolkit_dir: str | None = None,
        alphabet: str = DEFAULT_ALPHABET,
        max_len: int = DEFAULT_MAX_LEN,
        cache_max_size: int = 4096,
        cache_ttl_sec: float = 300.0,
        static_whitelist: Iterable[str] | None = None,
        score_fn: Callable[[str], float] | None = None,
        whitelist_sync_interval_sec: float = 0.0,
        protected_suffixes: Iterable[str] | None = None,
        protected_suffix_threshold: float | None = None,
    ) -> None:
        self.db = db
        self.threshold = float(threshold)
        self.backend = str(backend)
        self.device = str(device)
        self.alphabet = str(alphabet)
        self.max_len = int(max_len)
        self.char_to_idx = build_char_vocab(self.alphabet)
        self.cache = DomainLRUCache(max_size=cache_max_size, ttl_sec=cache_ttl_sec)
        self._score_fn = score_fn
        self._tls = threading.local()
        self.whitelist_sync_interval_sec = max(0.0, float(whitelist_sync_interval_sec))
        self.protected_suffixes: tuple[str, ...] = tuple(
            sorted(
                {
                    normalize_domain(str(s))
                    for s in (protected_suffixes or ())
                    if normalize_domain(str(s))
                },
                key=len,
                reverse=True,
            )
        )
        self.protected_suffix_threshold: float | None = (
            float(protected_suffix_threshold)
            if protected_suffix_threshold is not None
            else None
        )

        self._wl_lock = threading.Lock()
        self._wl_exact: set[str] = set()
        self._wl_suffixes: set[str] = set()
        self._wl_signature: tuple[int, int, str] | None = None
        self._last_wl_sync_mono: float = 0.0

        self._bl_lock = threading.Lock()
        self._bl_exact: set[str] = set()
        self._bl_suffixes: set[str] = set()
        self._bl_signature: tuple[int, int, str] | None = None
        self._last_bl_sync_mono: float = 0.0

        if static_whitelist:
            for raw in static_whitelist:
                norm = normalize_domain(str(raw))
                if not norm:
                    continue
                self._wl_exact.add(norm)
                if norm not in SHARED_CLOUD_SUFFIXES:
                    self._wl_suffixes.add(norm)

        self._compiled_model = None
        self._input_name = "input_ids"
        self._output_port = None

        if self._score_fn is None:
            if model_xml_path is None:
                raise ValueError("`model_xml_path` wajib diisi jika `score_fn` tidak diberikan.")
            xml_path = Path(model_xml_path)
            if not xml_path.exists():
                raise FileNotFoundError(f"Model OpenVINO IR tidak ditemukan: {xml_path}")
            ov = ensure_openvino(toolkit_dir=toolkit_dir)
            core = ov.Core()
            self._compiled_model = core.compile_model(
                str(xml_path),
                self.device,
                {"PERFORMANCE_HINT": "LATENCY"},
            )
            self._input_name = self._compiled_model.inputs[0].get_any_name()
            self._output_port = self._compiled_model.outputs[0]

        if self.db is not None:
            self.refresh_whitelist()
            self.refresh_blocklist()

    @classmethod
    def from_config(
        cls,
        config_path: str | Path = DEFAULT_CONFIG_PATH,
        db: FirewallDB | None = None,
        precision: str | None = None,
        backend: str | None = None,
        threshold: float | None = None,
        cache_max_size: int | None = None,
        cache_ttl_sec: float | None = None,
        score_fn: Callable[[str], float] | None = None,
    ) -> "DomainClassifierClient":
        """Build client from `config/settings.yaml` and `model_metadata.json`."""
        cfg = load_settings(Path(config_path))
        paths = cfg.get("paths", {})
        ov_cfg = cfg.get("openvino", {})
        dns_cfg = cfg.get("dns_firewall", {})
        model_cfg = cfg.get("model", {})

        eff_backend = str(
            backend
            or dns_cfg.get("backend")
            or ov_cfg.get("default_backend")
            or f"openvino_{ov_cfg.get('default_precision', 'int8')}"
        )
        eff_prec = _resolve_precision_from_backend(eff_backend, precision)
        if precision is not None:
            eff_backend = f"openvino_{eff_prec}"

        ov_dir = Path(paths.get("openvino_dir", "models/openvino"))
        meta_path = ov_dir / "model_metadata.json"

        alphabet = str(model_cfg.get("alphabet", DEFAULT_ALPHABET))
        max_len = int(model_cfg.get("max_len", DEFAULT_MAX_LEN))
        xml_path = ov_dir / eff_prec / "char_cnn.xml"

        if meta_path.exists():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            alphabet = str(meta.get("alphabet", alphabet))
            max_len = int(meta.get("max_len", max_len))
            art_xml = meta.get("artifacts", {}).get(f"openvino_{eff_prec}", {}).get("xml_path")
            if art_xml and Path(art_xml).exists():
                xml_path = Path(art_xml)

        eff_threshold = float(
            threshold if threshold is not None else dns_cfg.get("risk_threshold", 0.89)
        )
        eff_cache_size = int(
            cache_max_size
            if cache_max_size is not None
            else dns_cfg.get("cache_max_size", 4096)
        )
        eff_cache_ttl = float(
            cache_ttl_sec
            if cache_ttl_sec is not None
            else dns_cfg.get("cache_ttl_sec", 300.0)
        )
        toolkit_dir = str(ov_cfg.get("toolkit_dir", "") or "").strip() or None
        static_wl = None if db is not None else dns_cfg.get("default_whitelist", [])
        eff_sync_interval = float(dns_cfg.get("whitelist_sync_interval_sec", 1.0))
        eff_prot_suffixes = dns_cfg.get("protected_suffixes", [])
        eff_prot_thr = dns_cfg.get("protected_suffix_threshold")

        return cls(
            model_xml_path=xml_path if score_fn is None else None,
            db=db,
            threshold=eff_threshold,
            backend=eff_backend,
            device=str(ov_cfg.get("device", "CPU")),
            toolkit_dir=toolkit_dir,
            alphabet=alphabet,
            max_len=max_len,
            cache_max_size=eff_cache_size,
            cache_ttl_sec=eff_cache_ttl,
            static_whitelist=static_wl,
            score_fn=score_fn,
            whitelist_sync_interval_sec=eff_sync_interval,
            protected_suffixes=eff_prot_suffixes,
            protected_suffix_threshold=eff_prot_thr,
        )

    def refresh_whitelist(self) -> None:
        """Reload whitelist from SQLite and evict newly whitelisted cached entries."""
        if self.db is None:
            return
        sig = self.db.get_whitelist_signature()
        entries = self.db.get_whitelist_entries()

        new_exact: set[str] = set()
        new_suffixes: set[str] = set()
        for row in entries:
            dom = str(row["domain"])
            new_exact.add(dom)
            if int(row.get("match_subdomains", 0)) == 1 and dom not in SHARED_CLOUD_SUFFIXES:
                new_suffixes.add(dom)

        with self._wl_lock:
            added_exact = new_exact - self._wl_exact
            added_suffixes = new_suffixes - self._wl_suffixes
            self._wl_exact = new_exact
            self._wl_suffixes = new_suffixes
            self._wl_signature = sig
            self._last_wl_sync_mono = time.monotonic()

        for dom in added_exact:
            self.cache.invalidate(dom)
        for suf in added_suffixes:
            self.cache.invalidate_suffix(suf)

    def _sync_whitelist_if_needed(self) -> None:
        if self.db is None:
            return
        now = time.monotonic()
        if (
            self.whitelist_sync_interval_sec > 0
            and self._wl_signature is not None
            and (now - self._last_wl_sync_mono) < self.whitelist_sync_interval_sec
        ):
            return
        sig = self.db.get_whitelist_signature()
        self._last_wl_sync_mono = now
        if sig != self._wl_signature:
            self.refresh_whitelist()

    def refresh_blocklist(self) -> None:
        """Reload blocklist from SQLite and evict cached entries for newly blocked domains."""
        if self.db is None:
            return
        sig = self.db.get_blocklist_signature()
        entries = self.db.get_blocklist_entries()

        new_exact: set[str] = set()
        new_suffixes: set[str] = set()
        for row in entries:
            dom = str(row["domain"])
            new_exact.add(dom)
            if dom not in SHARED_CLOUD_SUFFIXES:
                new_suffixes.add(dom)

        with self._bl_lock:
            added_exact = new_exact - self._bl_exact
            added_suffixes = new_suffixes - self._bl_suffixes
            self._bl_exact = new_exact
            self._bl_suffixes = new_suffixes
            self._bl_signature = sig
            self._last_bl_sync_mono = time.monotonic()

        for dom in added_exact:
            self.cache.invalidate(dom)
        for suf in added_suffixes:
            self.cache.invalidate_suffix(suf)

    def _sync_blocklist_if_needed(self) -> None:
        if self.db is None:
            return
        now = time.monotonic()
        if (
            self.whitelist_sync_interval_sec > 0
            and self._bl_signature is not None
            and (now - self._last_bl_sync_mono) < self.whitelist_sync_interval_sec
        ):
            return
        sig = self.db.get_blocklist_signature()
        self._last_bl_sync_mono = now
        if sig != self._bl_signature:
            self.refresh_blocklist()

    def _check_blocklist(self, norm: str) -> tuple[bool, str | None]:
        self._sync_blocklist_if_needed()
        labels = norm.split(".")
        parents = [".".join(labels[i:]) for i in range(1, max(1, len(labels) - 1))]
        with self._bl_lock:
            if norm in self._bl_exact:
                return True, norm
            for parent in parents:
                if parent in self._bl_suffixes:
                    return True, parent
        return False, None

    def _check_whitelist(self, norm: str) -> tuple[bool, str | None, str]:
        self._sync_whitelist_if_needed()
        labels = norm.split(".")
        parents = [".".join(labels[i:]) for i in range(1, max(1, len(labels) - 1))]
        with self._wl_lock:
            if norm in self._wl_exact:
                return True, norm, "whitelist"
            for parent in parents:
                if parent in self._wl_suffixes:
                    return True, parent, "whitelist_suffix"
        return False, None, ""

    def _infer_score(self, norm: str) -> tuple[float, float]:
        t0 = time.perf_counter_ns()
        if self._score_fn is not None:
            raw_score = float(self._score_fn(norm))
        else:
            arr = encode_domain(
                norm, max_len=self.max_len, char_to_idx=self.char_to_idx
            ).reshape(1, -1)
            infer_req = getattr(self._tls, "infer_req", None)
            if infer_req is None:
                infer_req = self._compiled_model.create_infer_request()
                self._tls.infer_req = infer_req
            infer_req.infer({self._input_name: arr})
            raw_score = float(
                np.asarray(infer_req.get_tensor(self._output_port).data).reshape(-1)[0]
            )
        elapsed_ms = (time.perf_counter_ns() - t0) / 1e6
        score = max(0.0, min(1.0, raw_score))
        return score, round(elapsed_ms, 4)

    def _resolve_effective_threshold(
        self, norm: str, override: float | None
    ) -> tuple[float, bool]:
        if override is not None:
            return float(override), False
        if self.protected_suffixes and self.protected_suffix_threshold is not None:
            for suf in self.protected_suffixes:
                if norm == suf or norm.endswith(f".{suf}"):
                    return max(self.threshold, self.protected_suffix_threshold), True
        return self.threshold, False

    def classify(
        self,
        domain: str,
        threshold: float | None = None,
    ) -> ClassificationResult:
        """Evaluate a domain through local bypass, whitelist, LRU cache, and OpenVINO."""
        norm = normalize_domain(domain)
        eff_threshold, is_protected_suffix = self._resolve_effective_threshold(norm, threshold)
        is_pd = bool(norm and norm != "pages.dev" and norm.endswith(".pages.dev"))

        # 1. Local / non-routable hostname bypass.
        if _is_local_domain(norm):
            return ClassificationResult(
                domain=domain,
                normalized_domain=norm,
                action="ALLOWED",
                blocked=False,
                risk_score=0.0,
                threshold=eff_threshold,
                is_pages_dev=is_pd,
                cache_hit=False,
                whitelisted=False,
                whitelist_match=None,
                reason="local_domain",
                inference_ms=0.0,
                backend=self.backend,
            )

        # 2. Human-confirmed blocklist check (wins over whitelist & model score).
        is_bl, bl_match = self._check_blocklist(norm)
        if is_bl:
            return ClassificationResult(
                domain=domain,
                normalized_domain=norm,
                action="BLOCKED",
                blocked=True,
                risk_score=1.0,
                threshold=eff_threshold,
                is_pages_dev=is_pd,
                cache_hit=False,
                whitelisted=False,
                whitelist_match=None,
                reason="blocklist_hit",
                inference_ms=0.0,
                backend=self.backend,
            )

        # 3. Whitelist check (human-in-the-loop override & seed domains).
        is_wl, wl_match, wl_reason = self._check_whitelist(norm)
        if is_wl:
            return ClassificationResult(
                domain=domain,
                normalized_domain=norm,
                action="WHITELISTED",
                blocked=False,
                risk_score=0.0,
                threshold=eff_threshold,
                is_pages_dev=is_pd,
                cache_hit=False,
                whitelisted=True,
                whitelist_match=wl_match,
                reason=wl_reason,
                inference_ms=0.0,
                backend=self.backend,
            )

        # 4. In-memory LRU cache lookup.
        cached_score = self.cache.get(norm)
        if cached_score is not None:
            is_blocked = cached_score >= eff_threshold
            if is_blocked:
                reason = (
                    "cache_blocked_protected_suffix"
                    if is_protected_suffix
                    else "cache_blocked"
                )
            else:
                reason = "cache_allowed"
            return ClassificationResult(
                domain=domain,
                normalized_domain=norm,
                action="BLOCKED" if is_blocked else "ALLOWED",
                blocked=is_blocked,
                risk_score=round(cached_score, 6),
                threshold=eff_threshold,
                is_pages_dev=is_pd,
                cache_hit=True,
                whitelisted=False,
                whitelist_match=None,
                reason=reason,
                inference_ms=0.0,
                backend=self.backend,
            )

        # 5. Local OpenVINO inference.
        score, infer_ms = self._infer_score(norm)
        self.cache.put(norm, score)
        is_blocked = score >= eff_threshold
        if is_blocked:
            reason = (
                "openvino_risk_protected_suffix"
                if is_protected_suffix
                else "openvino_risk"
            )
        else:
            reason = "openvino_safe"
        return ClassificationResult(
            domain=domain,
            normalized_domain=norm,
            action="BLOCKED" if is_blocked else "ALLOWED",
            blocked=is_blocked,
            risk_score=round(score, 6),
            threshold=eff_threshold,
            is_pages_dev=is_pd,
            cache_hit=False,
            whitelisted=False,
            whitelist_match=None,
            reason=reason,
            inference_ms=infer_ms,
            backend=self.backend,
        )

    def invalidate_cache(self, domain: str | None = None) -> int:
        """Invalidate a single normalized domain or the entire LRU cache."""
        if domain is None:
            return self.cache.invalidate(None)
        norm = normalize_domain(domain)
        return self.cache.invalidate(norm)

    def cache_stats(self) -> dict:
        """Return current LRU cache statistics."""
        return self.cache.stats()
