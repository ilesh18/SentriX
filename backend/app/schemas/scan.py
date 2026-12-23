from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, Field


ScanStatus = Literal["queued", "running", "completed", "failed"]


class VulnerabilitySummary(BaseModel):
    """Aggregated vulnerability counts by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class ScanCreate(BaseModel):
    """Schema for requesting a new security scan."""

    project_id: str = Field(..., min_length=1)


class ScanResponse(BaseModel):
    """Schema for returning scan metadata."""

    id: str
    project_id: str
    project_name: str
    status: ScanStatus
    summary: VulnerabilitySummary
    started_at: datetime
    completed_at: Optional[datetime] = None
    is_sample_data: bool = True
