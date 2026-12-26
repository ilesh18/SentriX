from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, status

from app.core.config import Settings, get_settings
from app.core.exceptions import SentrixError
from app.security_analysis.sca.engine import get_sca_scan, run_sca_scan
from app.security_analysis.sca.models import (
    DependencyItem,
    ScaFinding,
    ScaScanRequest,
    ScaScanResponse,
)

router = APIRouter(prefix="/security-analysis/sca", tags=["SCA"])

_REPO_ROOT = Path(__file__).resolve().parents[4]
_ALLOWED_SCOPES = {
    "lab_target": _REPO_ROOT / "lab" / "target_app",
    "lab_proxy": _REPO_ROOT / "lab" / "reverse_proxy",
    "frontend": _REPO_ROOT / "frontend",
}


@router.post(
    "/scan",
    response_model=ScaScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run Software Composition Analysis (SCA) & secret detection on an authorized scope",
)
async def start_sca_scan(
    payload: ScaScanRequest,
    settings: Settings = Depends(get_settings),
) -> ScaScanResponse:
    target_dir = _ALLOWED_SCOPES.get(payload.target_scope)
    if not target_dir or not target_dir.exists():
        raise SentrixError(
            error="sca_scope_unavailable",
            detail=f"Authorized SCA scope '{payload.target_scope}' is not available.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return await run_sca_scan(
        target_dir=target_dir,
        target_scope=payload.target_scope,
        settings=settings,
        query_external_intel=payload.query_external_intel,
    )


@router.get("/{scan_id}", response_model=ScaScanResponse, summary="Get SCA scan summary")
async def get_sca_scan_status(scan_id: str) -> ScaScanResponse:
    scan = get_sca_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sca_scan_not_found",
            detail=f"SCA scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan


@router.get("/{scan_id}/dependencies", response_model=List[DependencyItem], summary="List SCA dependency inventory")
async def list_sca_dependencies(scan_id: str) -> List[DependencyItem]:
    scan = get_sca_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sca_scan_not_found",
            detail=f"SCA scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.dependencies


@router.get("/{scan_id}/findings", response_model=List[ScaFinding], summary="List SCA findings")
async def list_sca_findings(scan_id: str) -> List[ScaFinding]:
    scan = get_sca_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sca_scan_not_found",
            detail=f"SCA scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.findings


@router.get("/{scan_id}/findings/{finding_id}", response_model=ScaFinding, summary="Get a specific SCA finding")
async def get_sca_finding_detail(scan_id: str, finding_id: str) -> ScaFinding:
    scan = get_sca_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sca_scan_not_found",
            detail=f"SCA scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    for f in scan.findings:
        if f.finding_id == finding_id:
            return f
    raise SentrixError(
        error="sca_finding_not_found",
        detail=f"SCA finding '{finding_id}' was not found.",
        status_code=status.HTTP_404_NOT_FOUND,
    )
