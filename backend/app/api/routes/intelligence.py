from typing import List

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import SentrixError
from app.intelligence.enrichment_service import (
    build_enrichment_summary,
    enrich_scan_findings,
)
from app.intelligence.schemas import (
    EnrichScanResponse,
    EnrichmentSummaryResponse,
    ExternalIntelligenceResponse,
    ProviderStatusResponse,
)
from app.models.intelligence import ExternalIntelligenceRecord
from app.models.scan import FindingRecord, ScanRecord

router = APIRouter(prefix="/intelligence", tags=["Vulnerability Intelligence"])


@router.get(
    "/providers",
    response_model=List[ProviderStatusResponse],
    summary="List external vulnerability intelligence providers",
)
async def list_providers(
    settings: Settings = Depends(get_settings),
) -> List[ProviderStatusResponse]:
    """Return configured external intelligence providers and their operational status."""
    return [
        ProviderStatusResponse(
            name="osv",
            base_url=settings.osv_api_base_url,
            configured=bool(settings.osv_api_base_url),
            api_key_configured=False,
            status="ready",
        ),
        ProviderStatusResponse(
            name="nvd",
            base_url=settings.nvd_api_base_url,
            configured=bool(settings.nvd_api_base_url),
            api_key_configured=bool(settings.nvd_api_key.strip()),
            status="ready",
        ),
    ]


@router.post(
    "/enrich/{scan_id}",
    response_model=EnrichScanResponse,
    summary="Enrich all applicable findings in a scan",
)
async def enrich_scan(
    scan_id: str,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> EnrichScanResponse:
    """Enrich findings in a scan using OSV.dev and NIST NVD."""
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return await enrich_scan_findings(scan_id=scan_id, db=db, settings=settings)


@router.get(
    "/findings/{finding_id}",
    response_model=List[ExternalIntelligenceResponse],
    summary="Retrieve external intelligence for a finding",
)
async def get_finding_intelligence(
    finding_id: str,
    db: Session = Depends(get_db),
) -> List[ExternalIntelligenceResponse]:
    """Return external intelligence records associated with a finding."""
    finding = (
        db.query(FindingRecord)
        .filter(FindingRecord.finding_id == finding_id)
        .first()
    )
    if not finding:
        raise SentrixError(
            error="finding_not_found",
            detail=f"Finding '{finding_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    records = (
        db.query(ExternalIntelligenceRecord)
        .filter(ExternalIntelligenceRecord.finding_id == finding_id)
        .all()
    )
    return [
        ExternalIntelligenceResponse(
            intelligence_id=r.intelligence_id,
            finding_id=r.finding_id,
            source=r.source,
            vulnerability_id=r.vulnerability_id,
            aliases=r.aliases or [],
            description=r.description,
            severity=r.severity,
            cvss_score=r.cvss_score,
            cvss_version=r.cvss_version,
            cwe_ids=r.cwe_ids or [],
            affected_versions=r.affected_versions or [],
            fixed_versions=r.fixed_versions or [],
            published_at=r.published_at,
            modified_at=r.modified_at,
            references=r.references or [],
            confidence=r.confidence,
            source_url=r.source_url,
            enriched_at=r.enriched_at,
        )
        for r in records
    ]


@router.get(
    "/summary/{scan_id}",
    response_model=EnrichmentSummaryResponse,
    summary="Retrieve external intelligence summary for a scan",
)
async def get_enrichment_summary(
    scan_id: str,
    db: Session = Depends(get_db),
) -> EnrichmentSummaryResponse:
    """Return aggregated external intelligence summary for a scan."""
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return build_enrichment_summary(scan_id=scan_id, db=db)
