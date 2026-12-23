from datetime import datetime, timezone
from typing import List

from fastapi import APIRouter, status

from app.core.exceptions import SentrixError
from app.schemas.scan import ScanCreate, ScanResponse, VulnerabilitySummary

router = APIRouter(prefix="/scans", tags=["Scans"])

_SAMPLE_SCANS: List[ScanResponse] = [
    ScanResponse(
        id="scan-sample-001",
        project_id="proj-sample-001",
        project_name="lovable-saas-starter",
        status="completed",
        summary=VulnerabilitySummary(critical=2, high=4, medium=7, low=11),
        started_at=datetime(2026, 12, 22, 14, 25, tzinfo=timezone.utc),
        completed_at=datetime(2026, 12, 22, 14, 30, tzinfo=timezone.utc),
        is_sample_data=True,
    ),
]


@router.get("", response_model=List[ScanResponse], summary="List security scans")
async def list_scans() -> List[ScanResponse]:
    """Return scan history (sample data in initial foundation)."""
    return _SAMPLE_SCANS


@router.post(
    "",
    response_model=ScanResponse,
    status_code=status.HTTP_501_NOT_IMPLEMENTED,
    summary="Trigger a security scan (not yet implemented)",
)
async def create_scan(_payload: ScanCreate) -> ScanResponse:
    """Placeholder endpoint for triggering autonomous security scans."""
    raise SentrixError(
        error="not_implemented",
        detail="Autonomous security scanning is scheduled for a future milestone.",
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
    )
