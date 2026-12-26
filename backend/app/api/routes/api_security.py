from typing import List

from fastapi import APIRouter, status

from app.agents.recon_engine import ReconValidationError
from app.core.exceptions import SentrixError
from app.security_analysis.api_security.engine import (
    cancel_api_security_scan,
    get_api_security_scan,
    run_api_security_scan,
)
from app.security_analysis.api_security.models import (
    ApiEndpointInfo,
    ApiSecurityFinding,
    ApiSecurityScanRequest,
    ApiSecurityScanResponse,
)

router = APIRouter(prefix="/security-analysis/api", tags=["API Security"])


@router.post(
    "/scan",
    response_model=ApiSecurityScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Run API Security Analysis against an authorized local target",
)
async def start_api_security_scan(
    payload: ApiSecurityScanRequest,
) -> ApiSecurityScanResponse:
    try:
        return await run_api_security_scan(
            target_url=payload.target_url,
            authorized=payload.authorized,
        )
    except ReconValidationError as exc:
        raise SentrixError(
            error="api_security_validation_failed",
            detail=str(exc),
            status_code=status.HTTP_403_FORBIDDEN,
        ) from exc


@router.get("/scans/{scan_id}", response_model=ApiSecurityScanResponse)
async def get_scan(scan_id: str) -> ApiSecurityScanResponse:
    scan = get_api_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="api_scan_not_found",
            detail=f"API security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan


@router.get("/scans/{scan_id}/endpoints", response_model=List[ApiEndpointInfo])
async def list_endpoints(scan_id: str) -> List[ApiEndpointInfo]:
    scan = get_api_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="api_scan_not_found",
            detail=f"API security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.endpoints


@router.get("/scans/{scan_id}/findings", response_model=List[ApiSecurityFinding])
async def list_findings(scan_id: str) -> List[ApiSecurityFinding]:
    scan = get_api_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="api_scan_not_found",
            detail=f"API security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan.findings


@router.get("/scans/{scan_id}/findings/{finding_id}", response_model=ApiSecurityFinding)
async def get_finding(scan_id: str, finding_id: str) -> ApiSecurityFinding:
    scan = get_api_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="api_scan_not_found",
            detail=f"API security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    for f in scan.findings:
        if f.finding_id == finding_id:
            return f
    raise SentrixError(
        error="api_finding_not_found",
        detail=f"API finding '{finding_id}' not found.",
        status_code=status.HTTP_404_NOT_FOUND,
    )


@router.post("/scans/{scan_id}/cancel", response_model=ApiSecurityScanResponse)
async def cancel_scan(scan_id: str) -> ApiSecurityScanResponse:
    scan = cancel_api_security_scan(scan_id)
    if not scan:
        raise SentrixError(
            error="api_scan_not_found",
            detail=f"API security scan '{scan_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return scan
