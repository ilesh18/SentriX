from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import SentrixError
from app.models.project import ProjectRecord
from app.models.scan import FindingRecord, ScanRecord
from app.schemas.scan import (
    DastScanCreate,
    FindingResponse,
    PaginatedFindingsResponse,
    RiskSummaryResponse,
    ScanCreate,
    ScanDetailResponse,
    ScanReportResponse,
    ScanResponse,
    ScannerInfoResponse,
)
from app.services.scan_orchestrator import create_scan_job, execute_scan_job
from app.services.scanners.registry import list_scanners_info
from app.services.scanners.zap_adapter import run_zap_passive_scan

router = APIRouter(tags=["Security Scans"])


def _to_scan_summary(record: ScanRecord) -> ScanResponse:
    return ScanResponse(
        id=record.id,
        project_id=record.project_id,
        project_name=record.project_name,
        status=record.status,  # type: ignore[arg-type]
        scanners_requested=record.scanners_requested or [],
        scanner_statuses=record.scanner_statuses or {},
        risk_summary=RiskSummaryResponse.model_validate(record.risk_summary or {}),
        started_at=record.started_at,
        completed_at=record.completed_at,
    )


def _to_scan_detail(record: ScanRecord) -> ScanDetailResponse:
    return ScanDetailResponse(
        **_to_scan_summary(record).model_dump(),
        scanner_versions=record.scanner_versions or {},
        execution_errors=record.execution_errors or {},
    )


def _to_finding(record: FindingRecord) -> FindingResponse:
    return FindingResponse(
        finding_id=record.finding_id,
        scan_id=record.scan_id,
        project_id=record.project_id,
        title=record.title,
        description=record.description,
        severity=record.severity,  # type: ignore[arg-type]
        scanner=record.scanner,
        category=record.category,
        rule_id=record.rule_id,
        cwe_ids=record.cwe_ids or [],
        cve_ids=record.cve_ids or [],
        file_path=record.file_path,
        start_line=record.start_line,
        end_line=record.end_line,
        dependency_name=record.dependency_name,
        installed_version=record.installed_version,
        fixed_version=record.fixed_version,
        evidence=record.evidence,
        remediation=record.remediation,
        references=record.references or [],
        confidence=record.confidence,
        validation_status=record.validation_status,  # type: ignore[arg-type]
        first_detected_at=record.first_detected_at,
    )


@router.get(
    "/scanners",
    response_model=List[ScannerInfoResponse],
    summary="List available security scanners and versions",
)
async def get_scanners() -> List[ScannerInfoResponse]:
    """Return availability and version metadata for all integrated scanners."""
    return list_scanners_info()


@router.post(
    "/scans",
    response_model=ScanResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Start a security scan for an imported project",
)
async def start_scan(
    payload: ScanCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanResponse:
    """Create a scan job and execute applicable scanners asynchronously."""
    project = db.query(ProjectRecord).filter(ProjectRecord.id == payload.project_id).first()
    if not project:
        raise SentrixError(
            error="project_not_found",
            detail=f"Project '{payload.project_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    scan = create_scan_job(project=project, scanners=payload.scanners, db=db)
    background_tasks.add_task(execute_scan_job, scan.id, settings)
    return _to_scan_summary(scan)


@router.get("/scans", response_model=List[ScanResponse], summary="List security scan history")
async def list_scans(db: Session = Depends(get_db)) -> List[ScanResponse]:
    """Return all security scans ordered by most recent."""
    records = db.query(ScanRecord).order_by(ScanRecord.started_at.desc()).all()
    return [_to_scan_summary(r) for r in records]


@router.get(
    "/scans/{scan_id}",
    response_model=ScanDetailResponse,
    summary="Retrieve scan details and status",
)
async def get_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanDetailResponse:
    """Return detailed scan metadata, scanner statuses, and execution errors."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return _to_scan_detail(record)


@router.get(
    "/scans/{scan_id}/findings",
    response_model=PaginatedFindingsResponse,
    summary="Retrieve scan findings with filtering and pagination",
)
async def get_scan_findings(
    scan_id: str,
    severity: Optional[str] = Query(default=None),
    scanner: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
) -> PaginatedFindingsResponse:
    """Return filtered and paginated findings for a given scan."""
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    query = db.query(FindingRecord).filter(FindingRecord.scan_id == scan_id)
    if severity:
        query = query.filter(FindingRecord.severity == severity)
    if scanner:
        query = query.filter(FindingRecord.scanner == scanner)
    if search:
        query = query.filter(FindingRecord.title.ilike(f"%{search}%"))

    total = query.count()
    items = query.offset(offset).limit(limit).all()
    return PaginatedFindingsResponse(
        scan_id=scan_id,
        total=total,
        limit=limit,
        offset=offset,
        items=[_to_finding(item) for item in items],
    )


@router.get(
    "/scans/{scan_id}/summary",
    response_model=RiskSummaryResponse,
    summary="Retrieve aggregated risk summary for a scan",
)
async def get_scan_summary(
    scan_id: str, db: Session = Depends(get_db)
) -> RiskSummaryResponse:
    """Return deterministic risk aggregation summary."""
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return RiskSummaryResponse.model_validate(scan.risk_summary or {})


@router.get(
    "/scans/{scan_id}/report",
    response_model=ScanReportResponse,
    summary="Generate structured JSON security report",
)
async def get_scan_report(
    scan_id: str, db: Session = Depends(get_db)
) -> ScanReportResponse:
    """Generate a structured JSON security report for a scan."""
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    project = db.query(ProjectRecord).filter(ProjectRecord.id == scan.project_id).first()
    findings = db.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).all()

    return ScanReportResponse(
        generated_at=datetime.now(timezone.utc),
        project={
            "id": project.id if project else scan.project_id,
            "name": project.name if project else scan.project_name,
            "archive_hash": project.archive_hash if project else None,
        },
        scan=_to_scan_detail(scan),
        risk_summary=RiskSummaryResponse.model_validate(scan.risk_summary or {}),
        findings=[_to_finding(f) for f in findings],
        known_limitations=[
            "Scanner-reported findings have not been autonomously exploited or validated.",
            "Zero findings does not guarantee an application is free of vulnerabilities.",
        ],
    )


@router.post(
    "/scans/{scan_id}/cancel",
    response_model=ScanResponse,
    summary="Cancel a queued or running scan",
)
async def cancel_scan(scan_id: str, db: Session = Depends(get_db)) -> ScanResponse:
    """Cancel a scan if it is currently queued or running."""
    scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not scan:
        raise SentrixError(
            error="scan_not_found",
            detail=f"Scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    if scan.status in ("queued", "running"):
        scan.status = "cancelled"
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        db.refresh(scan)
    return _to_scan_summary(scan)


@router.post(
    "/dast/scans",
    response_model=ScanDetailResponse,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Initiate an explicitly authorised opt-in DAST scan",
)
async def start_dast_scan(
    payload: DastScanCreate,
    db: Session = Depends(get_db),
) -> ScanDetailResponse:
    """Initiate an opt-in OWASP ZAP DAST scan against an authorised target URL."""
    project = db.query(ProjectRecord).filter(ProjectRecord.id == payload.project_id).first()
    if not project:
        raise SentrixError(
            error="project_not_found",
            detail=f"Project '{payload.project_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    result = run_zap_passive_scan(
        target_url=payload.target_url,
        authorized_confirmed=payload.authorized_confirmed,
        enable_active_scan=payload.enable_active_scan,
    )

    scan = create_scan_job(project=project, scanners=[], db=db)
    scan.scanners_requested = ["zap"]
    scan.scanner_statuses = {"zap": result.status}
    scan.execution_errors = {"zap": result.error} if result.error else {}
    scan.status = "completed" if result.status == "completed" else "failed"
    scan.completed_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(scan)
    return _to_scan_detail(scan)
