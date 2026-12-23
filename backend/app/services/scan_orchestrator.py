import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.database import SessionLocal
from app.core.logging import get_logger
from app.models.project import ProjectRecord
from app.models.scan import FindingRecord, ScanRecord
from app.services.finding_normalizer import normalize_and_deduplicate
from app.services.risk_summary import calculate_risk_summary
from app.services.scanners.base import RawFinding
from app.services.scanners.registry import SCANNER_ADAPTERS

logger = get_logger(__name__)


def create_scan_job(
    project: ProjectRecord,
    scanners: List[str],
    db: Session,
) -> ScanRecord:
    """Create and persist a queued scan job."""
    valid_scanners = [s for s in scanners if s in SCANNER_ADAPTERS]
    if not valid_scanners:
        valid_scanners = list(SCANNER_ADAPTERS.keys())

    scan = ScanRecord(
        id=f"scan-{uuid.uuid4().hex[:12]}",
        project_id=project.id,
        project_name=project.name,
        status="queued",
        scanners_requested=valid_scanners,
        scanner_statuses={s: "queued" for s in valid_scanners},
        scanner_versions={},
        execution_errors={},
        risk_summary=calculate_risk_summary([]).model_dump(),
        started_at=datetime.now(timezone.utc),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    return scan


def execute_scan_job(scan_id: str, settings: Settings) -> None:
    """
    Execute all requested scanners for a scan job in isolation.
    Designed to run in a background task outside HTTP request handlers.
    """
    db = SessionLocal()
    try:
        scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
        if not scan or scan.status == "cancelled":
            return

        project = db.query(ProjectRecord).filter(ProjectRecord.id == scan.project_id).first()
        if not project:
            scan.status = "failed"
            scan.execution_errors = {"orchestrator": "Associated project not found."}
            scan.completed_at = datetime.now(timezone.utc)
            db.commit()
            return

        scan.status = "running"
        db.commit()

        staging_root = Path(settings.upload_staging_dir).resolve()
        target_dir = staging_root / project.id / "scan_workspace"
        target_dir.mkdir(parents=True, exist_ok=True)

        raw_findings: List[RawFinding] = []
        scanner_statuses: Dict[str, str] = dict(scan.scanner_statuses or {})
        scanner_versions: Dict[str, str | None] = {}
        execution_errors: Dict[str, str] = {}

        try:
            for scanner_name in scan.scanners_requested:
                db.refresh(scan)
                if scan.status == "cancelled":
                    break

                adapter = SCANNER_ADAPTERS.get(scanner_name)
                if not adapter:
                    scanner_statuses[scanner_name] = "failed"
                    execution_errors[scanner_name] = "Unknown scanner."
                    continue

                scanner_statuses[scanner_name] = "running"
                scan.scanner_statuses = dict(scanner_statuses)
                db.commit()

                result = adapter.scan(
                    target_dir=target_dir,
                    intelligence_profile=project.intelligence_profile or {},
                    timeout_seconds=120,
                )
                scanner_statuses[scanner_name] = result.status
                if result.version:
                    scanner_versions[scanner_name] = result.version
                if result.error:
                    execution_errors[scanner_name] = result.error
                raw_findings.extend(result.findings)
        finally:
            shutil.rmtree(target_dir, ignore_errors=True)

        normalized = normalize_and_deduplicate(raw_findings)
        finding_dicts: List[dict] = []
        for fingerprint, raw, sev in normalized:
            fid = f"find-{scan.id}-{fingerprint[:8]}"
            record = FindingRecord(
                finding_id=fid,
                scan_id=scan.id,
                project_id=project.id,
                title=raw.title[:256],
                description=raw.description,
                severity=sev,
                scanner=raw.scanner,
                category=raw.category,
                rule_id=raw.rule_id,
                cwe_ids=raw.cwe_ids,
                cve_ids=raw.cve_ids,
                file_path=raw.file_path,
                start_line=raw.start_line,
                end_line=raw.end_line,
                dependency_name=raw.dependency_name,
                installed_version=raw.installed_version,
                fixed_version=raw.fixed_version,
                evidence=raw.evidence,
                remediation=raw.remediation,
                references=raw.references,
                confidence=raw.confidence,
                validation_status="Scanner reported",
                first_detected_at=datetime.now(timezone.utc),
            )
            db.merge(record)
            finding_dicts.append(
                {
                    "severity": sev,
                    "scanner": raw.scanner,
                    "category": raw.category,
                }
            )

        if scan.status != "cancelled":
            completed_count = sum(1 for st in scanner_statuses.values() if st == "completed")
            failed_count = sum(1 for st in scanner_statuses.values() if st == "failed")
            if completed_count > 0 and failed_count > 0:
                scan.status = "partially_completed"
            elif completed_count > 0:
                scan.status = "completed"
            else:
                scan.status = "failed"

        scan.scanner_statuses = scanner_statuses
        scan.scanner_versions = scanner_versions
        scan.execution_errors = execution_errors
        scan.risk_summary = calculate_risk_summary(finding_dicts).model_dump()
        scan.completed_at = datetime.now(timezone.utc)
        db.commit()
        logger.info("Scan %s finished with status=%s.", scan.id, scan.status)
    finally:
        db.close()
