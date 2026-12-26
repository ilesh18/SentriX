from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, status

from app.core.config import Settings, get_settings
from app.core.exceptions import SentrixError
from app.security_analysis.sast.engine import get_sast_scan, run_sast_scan
from app.security_analysis.sast.models import (
    SastFinding,
    SastScanRequest,
    SastScanResponse,
)

router = APIRouter(prefix="/security-analysis/sast", tags=["SAST"])

# Resolve authorized local lab directories relative to repo root
_REPO_ROOT = Path(__file__).resolve().parents[4]
_ALLOWED_SCOPES = {
    "lab_target": _REPO_ROOT / "lab" / "target_app",
    "lab_proxy": _REPO_ROOT / "lab" / "reverse_proxy",
}


@router.post(
    "/scan",
    response_model=SastScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run Static Application Security Testing on an authorized local scope",
)
async def start_sast_scan(
    payload: SastScanRequest,
    settings: Settings = Depends(get_settings),
) -> SastScanResponse:
    """Run deterministic SAST against an authorized local lab scope."""
    target_dir = _ALLOWED_SCOPES.get(payload.target_scope)
    if not target_dir or not target_dir.exists():
        raise SentrixError(
            error="sast_scope_unavailable",
            detail=f"Authorized SAST scope '{payload.target_scope}' is not available.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return await run_sast_scan(
        target_dir=target_dir,
        target_scope=payload.target_scope,
        settings=settings,
        include_ai_explanations=payload.include_ai_explanations,
    )


@router.get("/{scan_id}", response_model=SastScanResponse, summary="Get SAST scan summary")
async def get_sast_scan_status(scan_id: str) -> SastScanResponse:
    scan = get_sast_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sast_scan_not_found",
            detail=f"SAST scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan


@router.get("/{scan_id}/findings", response_model=List[SastFinding], summary="List SAST findings")
async def list_sast_findings(scan_id: str) -> List[SastFinding]:
    scan = get_sast_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sast_scan_not_found",
            detail=f"SAST scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.findings


@router.get(
    "/{scan_id}/findings/{finding_id}",
    response_model=SastFinding,
    summary="Get a specific SAST finding",
)
async def get_sast_finding_detail(scan_id: str, finding_id: str) -> SastFinding:
    scan = get_sast_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="sast_scan_not_found",
            detail=f"SAST scan '{scan_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    for f in scan.findings:
        if f.finding_id == finding_id:
            return f
    raise SentrixError(
        error="sast_finding_not_found",
        detail=f"SAST finding '{finding_id}' was not found.",
        status_code=status.HTTP_404_NOT_FOUND,
    )
