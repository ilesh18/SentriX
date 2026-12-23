import uuid
from datetime import datetime, timezone
from typing import Dict, List, Set

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.logging import get_logger
from app.intelligence.base import ProviderError
from app.intelligence.cache import get_cached_payload, set_cached_payload
from app.intelligence.nvd_client import CVE_PATTERN, NvdClient
from app.intelligence.osv_client import OsvClient, infer_osv_ecosystem
from app.intelligence.schemas import EnrichScanResponse, EnrichmentSummaryResponse
from app.models.intelligence import ExternalIntelligenceRecord
from app.models.scan import FindingRecord

logger = get_logger(__name__)


async def enrich_scan_findings(
    scan_id: str,
    db: Session,
    settings: Settings,
) -> EnrichScanResponse:
    """
    Enrich all applicable findings in a scan using OSV.dev and NIST NVD.
    Preserves original scanner data and prevents duplicate intelligence records.
    """
    findings = db.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).all()
    osv_client = OsvClient(base_url=settings.osv_api_base_url)
    nvd_client = NvdClient(
        base_url=settings.nvd_api_base_url,
        api_key=settings.nvd_api_key,
    )

    provider_errors: Dict[str, str] = {}
    enriched_finding_ids: Set[str] = set()
    records_created = 0

    for finding in findings:
        existing_sources = {
            (r.source, r.vulnerability_id)
            for r in db.query(ExternalIntelligenceRecord)
            .filter(ExternalIntelligenceRecord.finding_id == finding.finding_id)
            .all()
        }

        # 1. OSV.dev enrichment for dependency findings with known ecosystem & version
        ecosystem = infer_osv_ecosystem(finding.file_path)
        if finding.dependency_name and finding.installed_version and ecosystem:
            cache_key = f"osv:{ecosystem}:{finding.dependency_name}:{finding.installed_version}"
            try:
                cached = get_cached_payload(db, cache_key)
                if cached is not None:
                    vulns = cached.get("vulns", [])
                else:
                    vulns = await osv_client.query_package(
                        finding.dependency_name,
                        finding.installed_version,
                        ecosystem,
                    )
                    set_cached_payload(
                        db,
                        cache_key,
                        "osv",
                        {"vulns": vulns},
                        ttl_hours=settings.intelligence_cache_ttl_hours,
                    )

                for v in vulns:
                    vid = v["vulnerability_id"]
                    if ("osv", vid) in existing_sources:
                        continue
                    db.add(
                        ExternalIntelligenceRecord(
                            intelligence_id=f"intel-{uuid.uuid4().hex[:12]}",
                            finding_id=finding.finding_id,
                            source="osv",
                            vulnerability_id=vid,
                            aliases=v.get("aliases", []),
                            description=v.get("description", ""),
                            severity=v.get("severity"),
                            cwe_ids=[],
                            affected_versions=v.get("affected_versions", []),
                            fixed_versions=v.get("fixed_versions", []),
                            published_at=v.get("published_at"),
                            modified_at=v.get("modified_at"),
                            references=v.get("references", []),
                            confidence="High",
                            source_url=v.get("source_url"),
                            enriched_at=datetime.now(timezone.utc),
                        )
                    )
                    existing_sources.add(("osv", vid))
                    enriched_finding_ids.add(finding.finding_id)
                    records_created += 1
            except ProviderError as exc:
                provider_errors["osv"] = exc.detail
                logger.warning("OSV enrichment failed: %s", exc.detail)

        # 2. NVD enrichment only when CVE identifiers are present
        cve_candidates = [c for c in (finding.cve_ids or []) if CVE_PATTERN.match(c)]
        for cve_id in cve_candidates:
            if ("nvd", cve_id.upper()) in existing_sources:
                enriched_finding_ids.add(finding.finding_id)
                continue

            cache_key = f"nvd:{cve_id.upper()}"
            try:
                cached = get_cached_payload(db, cache_key)
                if cached is not None:
                    nvd_data = cached.get("cve")
                else:
                    nvd_data = await nvd_client.lookup_cve(cve_id)
                    if nvd_data:
                        set_cached_payload(
                            db,
                            cache_key,
                            "nvd",
                            {"cve": nvd_data},
                            ttl_hours=settings.intelligence_cache_ttl_hours,
                        )

                if nvd_data:
                    db.add(
                        ExternalIntelligenceRecord(
                            intelligence_id=f"intel-{uuid.uuid4().hex[:12]}",
                            finding_id=finding.finding_id,
                            source="nvd",
                            vulnerability_id=nvd_data["vulnerability_id"],
                            aliases=nvd_data.get("aliases", []),
                            description=nvd_data.get("description", ""),
                            severity=nvd_data.get("severity"),
                            cvss_score=nvd_data.get("cvss_score"),
                            cvss_version=nvd_data.get("cvss_version"),
                            cwe_ids=nvd_data.get("cwe_ids", []),
                            affected_versions=nvd_data.get("affected_versions", []),
                            fixed_versions=nvd_data.get("fixed_versions", []),
                            published_at=nvd_data.get("published_at"),
                            modified_at=nvd_data.get("modified_at"),
                            references=nvd_data.get("references", []),
                            confidence="High",
                            source_url=nvd_data.get("source_url"),
                            enriched_at=datetime.now(timezone.utc),
                        )
                    )
                    existing_sources.add(("nvd", nvd_data["vulnerability_id"]))
                    enriched_finding_ids.add(finding.finding_id)
                    records_created += 1
            except ProviderError as exc:
                provider_errors["nvd"] = exc.detail
                logger.warning("NVD enrichment failed for %s: %s", cve_id, exc.detail)

    db.commit()

    status_str = "completed"
    if provider_errors and records_created > 0:
        status_str = "partially_completed"
    elif provider_errors and records_created == 0:
        status_str = "failed"

    return EnrichScanResponse(
        scan_id=scan_id,
        enriched_findings=len(enriched_finding_ids),
        records_created=records_created,
        provider_errors=provider_errors,
        status=status_str,
    )


def build_enrichment_summary(scan_id: str, db: Session) -> EnrichmentSummaryResponse:
    """Build aggregated external intelligence summary for a scan."""
    findings = db.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).all()
    finding_ids = [f.finding_id for f in findings]

    intel_records: List[ExternalIntelligenceRecord] = []
    if finding_ids:
        intel_records = (
            db.query(ExternalIntelligenceRecord)
            .filter(ExternalIntelligenceRecord.finding_id.in_(finding_ids))
            .all()
        )

    enriched_ids = {r.finding_id for r in intel_records}
    cves = sorted(
        {
            r.vulnerability_id
            for r in intel_records
            if r.vulnerability_id.upper().startswith("CVE-")
        }
    )
    crit_high = sum(
        1
        for r in intel_records
        if (r.severity or "").upper() in ("CRITICAL", "HIGH")
    )

    return EnrichmentSummaryResponse(
        scan_id=scan_id,
        total_findings=len(findings),
        enriched_findings=len(enriched_ids),
        missing_intelligence=max(0, len(findings) - len(enriched_ids)),
        cve_identifiers=cves,
        critical_and_high_count=crit_high,
        provider_failures=0,
    )
