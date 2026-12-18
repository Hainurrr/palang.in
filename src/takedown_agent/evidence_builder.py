"""Evidence bundle builder for PALANG.IN Autonomous Takedown Agent."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

import pandas as pd

from src.data_prep.fetch_negatives import DEFAULT_CONFIG_PATH, load_settings
from src.graph_intel.chokepoint_mapper import (
    DEFAULT_CLOUDFLARE_ASNS,
    build_ip_asn_map,
    is_cloudflare_ip,
    is_global_public_ip,
)
from src.graph_intel.graph_denoiser import (
    DEFAULT_EXPLICIT_POISONED_PIVOTS,
    DEFAULT_EXTENDED_POISONED_PIVOTS,
    classify_poisoned_pivot,
    normalize_indicator_value,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_evidence_bundle_sha256(items: Iterable[tuple[str, str]]) -> str:
    """Compute canonical SHA-256 checksum over `(fqdn, html_sha256)` evidence pairs."""
    unique_lines = sorted(
        {f"{str(fqdn).strip().lower()}|{str(sha).strip().lower()}\n" for fqdn, sha in items if fqdn}
    )
    digest = hashlib.sha256()
    for line in unique_lines:
        digest.update(line.encode("utf-8"))
    return digest.hexdigest()


@dataclass
class EvidenceDomainItem:
    """Single domain evidence record extracted from `domains.csv`."""

    fqdn: str
    score: float
    is_pages_dev: bool
    html_sha256: str
    screenshot_url: str
    verified_at: str
    source: str
    syndicate_code: str
    engine_type: str


@dataclass
class EvidencePacket:
    """Structured evidence packet ready for human-in-the-loop takedown review."""

    packet_id: str
    created_at: str
    target_type: str
    target_value: str
    recommended_recipient_role: str
    recommended_recipient_email: str
    total_domains: int
    pages_dev_count: int
    pages_dev_share_pct: float
    unique_html_sha256_count: int
    polymorphism_ratio_pct: float
    avg_risk_score: float
    first_seen: str
    last_seen: str
    related_tracker_ids: list[str]
    related_livechat_ids: list[str]
    related_non_cf_ips: list[str]
    related_asns: list[str]
    syndicate_codes: list[str]
    impact_summary: str
    evidence_items: list[EvidenceDomainItem]
    all_domains_truncated: bool
    evidence_bundle_sha256: str

    def to_dict(self) -> dict:
        data = asdict(self)
        return data

    def to_markdown(self) -> str:
        lines = [
            f"# PALANG.IN - Paket Bukti Penindakan (`{self.packet_id}`)",
            "",
            f"- **Target Chokepoint:** `{self.target_type}:{self.target_value}`",
            f"- **Rekomendasi Penerima:** {self.recommended_recipient_role} (`{self.recommended_recipient_email}`)",
            f"- **Total Domain Terhubung:** `{self.total_domains}` (`{self.pages_dev_count}` `*.pages.dev` / `{self.pages_dev_share_pct:.1f}%`)",
            f"- **Polimorfisme HTML:** `{self.unique_html_sha256_count}` hash `html_sha256` unik (`{self.polymorphism_ratio_pct:.1f}%`)",
            f"- **Rata-rata Skor Risiko:** `{self.avg_risk_score:.2f}/100`",
            f"- **Rentang Terdeteksi:** `{self.first_seen}` s.d. `{self.last_seen}`",
            f"- **SHA-256 Integritas Paket:** `{self.evidence_bundle_sha256}`",
            "",
            "## Ringkasan Dampak",
            self.impact_summary,
            "",
            "## Indikator Terkait",
            f"- **Tracker ID:** {', '.join(f'`{x}`' for x in self.related_tracker_ids) or '-'}",
            f"- **LiveChat ID:** {', '.join(f'`{x}`' for x in self.related_livechat_ids) or '-'}",
            f"- **IP Non-Cloudflare:** {', '.join(f'`{x}`' for x in self.related_non_cf_ips) or '-'}",
            f"- **ASN Terobservasi:** {', '.join(f'`{x}`' for x in self.related_asns) or '-'}",
            f"- **Kode Klaster Awal:** {', '.join(f'`{x}`' for x in self.syndicate_codes) or '-'}",
            "",
            f"## Daftar Bukti Domain ({len(self.evidence_items)} ditampilkan"
            + (" dari total)" if self.all_domains_truncated else ")"),
            "",
            "| Domain (`fqdn`) | Skor | pages.dev | `html_sha256` (prefix) | `screenshot_url` | `verified_at` |",
            "| :--- | ---: | :---: | :--- | :--- | :--- |",
        ]
        for item in self.evidence_items:
            sha_short = f"{item.html_sha256[:16]}..." if item.html_sha256 else "-"
            ss_str = item.screenshot_url or "-"
            lines.append(
                f"| `{item.fqdn}` | {item.score:.0f} | {item.is_pages_dev} | "
                f"`{sha_short}` | {ss_str} | `{item.verified_at}` |"
            )
        return "\n".join(lines) + "\n"


class EvidenceBuilder:
    """Assemble verified domain, hash, screenshot, and indicator bundles for abuse reports."""

    def __init__(
        self,
        domains_df: pd.DataFrame,
        indicators_df: pd.DataFrame,
        chokepoints_summary: dict | None = None,
        explicit_pivots: Iterable[str] = DEFAULT_EXPLICIT_POISONED_PIVOTS,
        extended_pivots: Iterable[str] = DEFAULT_EXTENDED_POISONED_PIVOTS,
        min_verification_len: int = 12,
        cf_asns: Iterable[str] = DEFAULT_CLOUDFLARE_ASNS,
        default_recipients: dict[str, str] | None = None,
    ) -> None:
        self.domains_df = domains_df.copy()
        self.domains_df["fqdn_norm"] = (
            self.domains_df["fqdn"].astype(str).str.strip().str.lower().str.rstrip(".")
        )
        self.domains_df["score"] = pd.to_numeric(
            self.domains_df["score"], errors="coerce"
        ).fillna(0.0)

        self.indicators_df = indicators_df.copy()
        self.indicators_df["fqdn_norm"] = (
            self.indicators_df["fqdn"].astype(str).str.strip().str.lower().str.rstrip(".")
        )
        self.indicators_df["indicator_type_norm"] = (
            self.indicators_df["indicator_type"].astype(str).str.strip().str.lower()
        )
        self.indicators_df["val_norm"] = [
            normalize_indicator_value(t, v)
            for t, v in zip(
                self.indicators_df["indicator_type_norm"].tolist(),
                self.indicators_df["indicator_value"].fillna("").astype(str).tolist(),
            )
        ]

        self.chokepoints_summary = chokepoints_summary or {}
        self.explicit_pivots = tuple(explicit_pivots)
        self.extended_pivots = tuple(extended_pivots)
        self.min_verification_len = int(min_verification_len)
        self.cf_asns = {str(a).strip().lower() for a in cf_asns}
        self.default_recipients = default_recipients or {
            "cloudflare_pages": "abuse@cloudflare.com",
            "komdigi": "aduankonten@komdigi.go.id",
            "hosting_ip": "abuse@hosting-provider.invalid",
            "tracker_id": "abuse-review@palang.in.local",
            "livechat_id": "abuse-review@palang.in.local",
            "default": "abuse-review@palang.in.local",
        }
        self._ip_asn_map: dict[str, dict] | None = None

    @classmethod
    def from_config(cls, config_path: Path = DEFAULT_CONFIG_PATH) -> "EvidenceBuilder":
        """Load raw domains, indicators, and optional chokepoints summary from config."""
        cfg = load_settings(config_path)
        paths = cfg.get("paths", {})
        gi_cfg = cfg.get("graph_intel", {})
        td_cfg = cfg.get("takedown_agent", {})

        domains_df = pd.read_csv(paths["domains_csv"], low_memory=False)
        indicators_df = pd.read_csv(paths["indicators_csv"], low_memory=False)

        cp_path = Path(paths.get("chokepoints_json", "data/processed/chokepoints_summary.json"))
        cp_summary = (
            json.loads(cp_path.read_text(encoding="utf-8")) if cp_path.exists() else {}
        )

        return cls(
            domains_df=domains_df,
            indicators_df=indicators_df,
            chokepoints_summary=cp_summary,
            explicit_pivots=gi_cfg.get("poisoned_pivots", DEFAULT_EXPLICIT_POISONED_PIVOTS),
            extended_pivots=gi_cfg.get(
                "extended_poisoned_pivots", DEFAULT_EXTENDED_POISONED_PIVOTS
            ),
            min_verification_len=int(gi_cfg.get("min_verification_token_len", 12)),
            cf_asns=gi_cfg.get("cloudflare_asns", DEFAULT_CLOUDFLARE_ASNS),
            default_recipients=td_cfg.get("default_recipients"),
        )

    def _assert_not_poisoned(self, indicator_type: str, indicator_value: str) -> None:
        mapped_type = "ip" if indicator_type == "non_cloudflare_ip" else indicator_type
        is_poison, tier, rule = classify_poisoned_pivot(
            mapped_type,
            indicator_value,
            explicit_pivots=self.explicit_pivots,
            extended_pivots=self.extended_pivots,
            min_verification_len=self.min_verification_len,
        )
        if is_poison:
            raise ValueError(
                f"Ditolak oleh guardrail graph-denoising: `{indicator_type}:{indicator_value}` "
                f"termasuk poisoned pivot ({tier}: {rule})."
            )

    def _recommend_recipient(
        self,
        target_type: str,
        pages_dev_share_pct: float,
    ) -> tuple[str, str]:
        if target_type == "pages_dev_cluster" or pages_dev_share_pct >= 50.0:
            return (
                "Cloudflare Trust & Safety (Pages Abuse)",
                self.default_recipients.get("cloudflare_pages", "abuse@cloudflare.com"),
            )
        if target_type in ("non_cloudflare_ip", "ip"):
            return (
                "Hosting Provider / Origin IP Abuse Desk",
                self.default_recipients.get(
                    "hosting_ip", "abuse@hosting-provider.invalid"
                ),
            )
        if target_type == "tracker_id":
            return (
                "Analytics / Ad-Tech & Komdigi Enforcement Review",
                self.default_recipients.get(
                    "tracker_id",
                    self.default_recipients.get("komdigi", "aduankonten@komdigi.go.id"),
                ),
            )
        if target_type == "livechat_id":
            return (
                "LiveChat Provider Abuse & Komdigi Review",
                self.default_recipients.get(
                    "livechat_id",
                    self.default_recipients.get("komdigi", "aduankonten@komdigi.go.id"),
                ),
            )
        return (
            "Komdigi / Nasional Anti-Judol Enforcement",
            self.default_recipients.get("komdigi", "aduankonten@komdigi.go.id"),
        )

    def _assemble_packet(
        self,
        target_type: str,
        target_value: str,
        fqdn_set: set[str],
        max_domains: int = 50,
    ) -> EvidencePacket:
        if not fqdn_set:
            raise ValueError(f"Tidak ada domain ditemukan untuk target {target_type}:{target_value}")

        sub_dom = self.domains_df[self.domains_df["fqdn_norm"].isin(fqdn_set)].copy()
        if sub_dom.empty:
            raise ValueError(f"Domain target tidak ditemukan di domains.csv untuk {target_type}:{target_value}")

        sub_dom = (
            sub_dom.sort_values(["score", "verified_at"], ascending=[False, False], kind="mergesort")
            .drop_duplicates(subset=["fqdn_norm"], keep="first")
            .reset_index(drop=True)
        )

        total_domains = int(len(sub_dom))
        is_pd_series = sub_dom["fqdn_norm"].str.endswith(".pages.dev")
        pages_dev_count = int(is_pd_series.sum())
        pages_dev_share_pct = round((pages_dev_count / total_domains) * 100.0, 2)

        sha_series = (
            sub_dom["html_sha256"].fillna("").astype(str).str.strip().str.lower()
        )
        unique_hashes = int(sha_series[sha_series != ""].nunique())
        poly_pct = round((unique_hashes / total_domains) * 100.0, 2)
        avg_score = round(float(sub_dom["score"].mean()), 2)

        verif_series = sub_dom["verified_at"].dropna().astype(str)
        first_seen = str(verif_series.min()) if not verif_series.empty else ""
        last_seen = str(verif_series.max()) if not verif_series.empty else ""

        syndicate_codes = sorted(
            {
                str(s).strip()
                for s in sub_dom.get("syndicate_code", pd.Series(dtype=str)).dropna().tolist()
                if str(s).strip()
            }
        )[:10]

        sub_ind = self.indicators_df[self.indicators_df["fqdn_norm"].isin(fqdn_set)]
        related_trackers = (
            sub_ind[sub_ind["indicator_type_norm"] == "tracker_id"]["val_norm"]
            .value_counts()
            .head(8)
            .index.tolist()
        )
        related_livechats = (
            sub_ind[sub_ind["indicator_type_norm"] == "livechat_id"]["val_norm"]
            .value_counts()
            .head(8)
            .index.tolist()
        )
        related_asns = (
            sub_ind[sub_ind["indicator_type_norm"] == "asn"]["val_norm"]
            .value_counts()
            .head(8)
            .index.tolist()
        )

        if self._ip_asn_map is None:
            self._ip_asn_map = build_ip_asn_map(self.indicators_df, cf_asns=self.cf_asns)
        ip_counts = sub_ind[sub_ind["indicator_type_norm"] == "ip"]["val_norm"].value_counts()
        related_non_cf_ips = [
            ip_val
            for ip_val in ip_counts.index.tolist()
            if is_global_public_ip(ip_val)
            and not is_cloudflare_ip(ip_val, self._ip_asn_map.get(ip_val), cf_asns=self.cf_asns)
        ][:8]

        all_pairs = list(zip(sub_dom["fqdn_norm"].tolist(), sha_series.tolist()))
        bundle_sha256 = compute_evidence_bundle_sha256(all_pairs)

        top_dom = sub_dom.head(max(1, int(max_domains)))
        evidence_items: list[EvidenceDomainItem] = []
        for _, r in top_dom.iterrows():
            fq = str(r["fqdn_norm"])
            evidence_items.append(
                EvidenceDomainItem(
                    fqdn=fq,
                    score=float(r["score"]),
                    is_pages_dev=fq.endswith(".pages.dev"),
                    html_sha256=str(r.get("html_sha256") or "").strip().lower(),
                    screenshot_url=str(r.get("screenshot_url") or "").strip(),
                    verified_at=str(r.get("verified_at") or "").strip(),
                    source=str(r.get("source") or "").strip(),
                    syndicate_code=str(r.get("syndicate_code") or "").strip(),
                    engine_type=str(r.get("engine_type") or "").strip(),
                )
            )

        rec_role, rec_email = self._recommend_recipient(target_type, pages_dev_share_pct)
        impact_summary = (
            f"Chokepoint `{target_type}:{target_value}` mengikat {total_domains} domain judol aktif "
            f"({pages_dev_count} atau {pages_dev_share_pct:.1f}% berada di `*.pages.dev`) dengan rata-rata "
            f"skor risiko {avg_score:.1f}/100. Ditemukan {unique_hashes} variasi `html_sha256` unik "
            f"({poly_pct:.1f}% polimorfisme HTML), sehingga pemutusan di titik kendali ini jauh lebih "
            f"efektif dibanding memblokir satu per satu halaman polimorfik."
        )

        short_id = bundle_sha256[:10].upper()
        safe_type = target_type.upper().replace("_", "")[:6]
        packet_id = f"PKT-{safe_type}-{short_id}"

        return EvidencePacket(
            packet_id=packet_id,
            created_at=_utc_now_iso(),
            target_type=target_type,
            target_value=target_value,
            recommended_recipient_role=rec_role,
            recommended_recipient_email=rec_email,
            total_domains=total_domains,
            pages_dev_count=pages_dev_count,
            pages_dev_share_pct=pages_dev_share_pct,
            unique_html_sha256_count=unique_hashes,
            polymorphism_ratio_pct=poly_pct,
            avg_risk_score=avg_score,
            first_seen=first_seen,
            last_seen=last_seen,
            related_tracker_ids=[str(x) for x in related_trackers],
            related_livechat_ids=[str(x) for x in related_livechats],
            related_non_cf_ips=[str(x) for x in related_non_cf_ips],
            related_asns=[str(x) for x in related_asns],
            syndicate_codes=syndicate_codes,
            impact_summary=impact_summary,
            evidence_items=evidence_items,
            all_domains_truncated=total_domains > len(evidence_items),
            evidence_bundle_sha256=bundle_sha256,
        )

    def build_for_indicator(
        self,
        indicator_type: str,
        indicator_value: str,
        max_domains: int = 50,
        pages_dev_only: bool = False,
    ) -> EvidencePacket:
        """Build an evidence packet for a specific non-poisoned indicator pivot."""
        itype_req = str(indicator_type).strip().lower()
        itype_ind = "ip" if itype_req == "non_cloudflare_ip" else itype_req
        val_norm = normalize_indicator_value(itype_ind, indicator_value)
        self._assert_not_poisoned(itype_req, val_norm)

        matched = self.indicators_df[
            (self.indicators_df["indicator_type_norm"] == itype_ind)
            & (self.indicators_df["val_norm"] == val_norm)
        ]
        fqdns = set(matched["fqdn_norm"].tolist())
        if pages_dev_only:
            fqdns = {d for d in fqdns if d.endswith(".pages.dev")}

        return self._assemble_packet(
            target_type=itype_req,
            target_value=val_norm,
            fqdn_set=fqdns,
            max_domains=max_domains,
        )

    def build_for_cluster(
        self,
        cluster_id: str,
        fqdns: Iterable[str],
        primary_pivot_type: str = "",
        primary_pivot_value: str = "",
        max_domains: int = 50,
    ) -> EvidencePacket:
        """Build an evidence packet for an explicit denoised domain cluster."""
        if primary_pivot_type and primary_pivot_value:
            self._assert_not_poisoned(primary_pivot_type, primary_pivot_value)
        fqdn_set = {str(f).strip().lower().rstrip(".") for f in fqdns if str(f).strip()}
        target_val = (
            f"{cluster_id} ({primary_pivot_type}:{primary_pivot_value})"
            if primary_pivot_type and primary_pivot_value
            else str(cluster_id)
        )
        return self._assemble_packet(
            target_type="pages_dev_cluster",
            target_value=target_val,
            fqdn_set=fqdn_set,
            max_domains=max_domains,
        )

    def build_for_chokepoint(
        self,
        chokepoint_row: dict,
        max_domains: int = 50,
    ) -> EvidencePacket:
        """Build an evidence packet directly from a `chokepoint_mapper` record."""
        category = str(chokepoint_row.get("category", "")).strip().lower()
        if category == "pages_dev_cluster":
            cluster_id = str(
                chokepoint_row.get("cluster_id")
                or chokepoint_row.get("chokepoint_value", "")
            )
            members = chokepoint_row.get("cluster_domains") or self.chokepoints_summary.get(
                "pages_dev_cluster_members", {}
            ).get(cluster_id)
            ptype = str(chokepoint_row.get("primary_pivot_type", ""))
            pval = str(chokepoint_row.get("primary_pivot_value", ""))
            if members:
                return self.build_for_cluster(
                    cluster_id=cluster_id,
                    fqdns=members,
                    primary_pivot_type=ptype,
                    primary_pivot_value=pval,
                    max_domains=max_domains,
                )
            return self.build_for_indicator(
                ptype,
                pval,
                max_domains=max_domains,
                pages_dev_only=True,
            )

        val = str(
            chokepoint_row.get("primary_pivot_value")
            or chokepoint_row.get("chokepoint_value", "")
        )
        return self.build_for_indicator(category, val, max_domains=max_domains)

    @staticmethod
    def save_evidence_json(packet: EvidencePacket, output_dir: str | Path) -> Path:
        """Persist an `EvidencePacket` JSON file to disk."""
        out_dir = Path(output_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        out_path = out_dir / f"{packet.packet_id}.json"
        out_path.write_text(json.dumps(packet.to_dict(), indent=2), encoding="utf-8")
        return out_path
