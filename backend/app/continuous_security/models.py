from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

FindingTransition = Literal[
    "NEW",
    "PERSISTING",
    "FIXED",
    "REINTRODUCED",
    "CHANGED",
    "INCONCLUSIVE",
]

ScheduleInterval = Literal["hourly", "daily", "weekly", "monthly"]


class MonitoredAppCreate(BaseModel):
    name: str = Field(..., min_length=2, max_length=100)
    target_scope: Literal["lab_target", "lab_proxy"] = Field(default="lab_target")


class MonitoredApplication(BaseModel):
    app_id: str
    name: str
    target_scope: str
    monitoring_status: str = "active"
    last_successful_scan_id: Optional[str] = None
    last_attempted_scan_id: Optional[str] = None
    created_at: datetime


class ScanScheduleCreate(BaseModel):
    interval: ScheduleInterval = Field(default="daily")
    timezone: str = Field(default="UTC")


class ScanSchedule(BaseModel):
    schedule_id: str
    app_id: str
    interval: ScheduleInterval
    timezone: str
    status: Literal["active", "paused"] = "active"
    last_run_at: Optional[datetime] = None
    next_run_at: datetime
    created_at: datetime


class RegressionEvent(BaseModel):
    regression_id: str
    app_id: str
    previous_scan_id: Optional[str] = None
    current_scan_id: str
    fingerprint: str
    category: str
    title: str
    severity: str
    transition: FindingTransition
    detected_at: datetime


class SecurityPosture(BaseModel):
    app_id: str
    score: Optional[int] = None
    previous_score: Optional[int] = None
    score_change: int = 0
    coverage_status: Literal["SUFFICIENT", "INSUFFICIENT_COVERAGE"] = "SUFFICIENT"
    total_open: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    fixed_count: int = 0
    reintroduced_count: int = 0
    regression_count: int = 0
    trend: str = "stable"
    updated_at: datetime


class ContinuousScanRecord(BaseModel):
    scan_id: str
    app_id: str
    scan_type: Literal["manual", "scheduled", "post_remediation"] = "manual"
    status: Literal["completed", "failed", "cancelled"] = "completed"
    previous_scan_id: Optional[str] = None
    total_findings: int = 0
    transitions: Dict[str, int] = Field(default_factory=dict)
    fingerprints: List[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
