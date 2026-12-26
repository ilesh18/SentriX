from pathlib import Path
from typing import List

from fastapi import APIRouter, status

from app.core.exceptions import SentrixError
from app.security_analysis.ai_security.engine import (
    cancel_ai_security_scan,
    get_ai_security_scan,
    run_ai_security_scan,
)
from app.security_analysis.ai_security.models import (
    AiComponentInfo,
    AiSecurityFinding,
    AiSecurityScanRequest,
    AiSecurityScanResponse,
)

router = APIRouter(prefix="/security-analysis/ai", tags=["AI Security"])

_REPO_ROOT = Path(__file__).resolve().parents[4]
_ALLOWED_SCOPES = {
    "backend": _REPO_ROOT / "backend" / "app",
    "lab_target": _REPO_ROOT / "lab" / "target_app",
    "lab_proxy": _REPO_ROOT / "lab" / "reverse_proxy",
}


@router.post(
    "/scan",
    response_model=AiSecurityScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run AI/LLM Application Security Analysis on an authorized scope",
)
async def start_ai_security_scan(
    payload: AiSecurityScanRequest,
) -> AiSecurityScanResponse:
    target_dir = _ALLOWED_SCOPES.get(payload.target_scope)
    if not target_dir or not target_dir.exists():
        raise SentrixError(
            error="ai_scope_unavailable",
            detail=f"Authorized AI scope '{payload.target_scope}' is not available.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return await run_ai_security_scan(
        target_dir=target_dir,
        target_scope=payload.target_scope,
    )


@router.get("/scans/{scan_id}", response_model=AiSecurityScanResponse)
async def get_scan(scan_id: str) -> AiSecurityScanResponse:
    scan = get_ai_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="ai_scan_not_found",
            detail=f"AI security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan


@router.get("/scans/{scan_id}/components", response_model=List[AiComponentInfo])
async def list_components(scan_id: str) -> List[AiComponentInfo]:
    scan = get_ai_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="ai_scan_not_found",
            detail=f"AI security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.components


@router.get("/scans/{scan_id}/findings", response_model=List[AiSecurityFinding])
async def list_findings(scan_id: str) -> List[AiSecurityFinding]:
    scan = get_ai_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="ai_scan_not_found",
            detail=f"AI security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.findings


@router.get("/scans/{scan_id}/findings/{finding_id}", response_model=AiSecurityFinding)
async def get_finding(scan_id: str, finding_id: str) -> AiSecurityFinding:
    scan = get_ai_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="ai_scan_not_found",
            detail=f"AI security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    for f in scan.findings:
        if f.finding_id == finding_id:
            return f
    raise SentrixError(
        error="ai_finding_not_found",
        detail=f"AI finding '{finding_id}' not found.",
        status_code=status.HTTP_404_NOT_FOUND,
    )


@router.post("/scans/{scan_id}/cancel", response_model=AiSecurityScanResponse)
async def cancel_scan(scan_id: str) -> AiSecurityScanResponse:
    scan = cancel_ai_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="ai_scan_not_found",
            detail=f"AI security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan
