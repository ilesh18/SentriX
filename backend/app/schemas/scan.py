from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

ScanStatus = Literal[
    "queued",
    "running",
    "partially_completed",
    "completed",
    "failed",
    "cancelled",
]

SeverityLevel = Literal[
    "Critical",
    "High",
    "Medium",
    "Low",
    "Informational",
]

ValidationStatus = Literal[
    "Scanner reported",
    "Needs investigation",
    "Validated",
    "False positive",
    "Resolved",
]


class FindingResponse(BaseModel):
    """Unified vulnerability finding schema."""

    finding_id: str
    scan_id: str
    project_id: str
    title: str
    description: str
    severity: SeverityLevel
    scanner: str
    category: str = "sast"
    rule_id: Optional[str] = None
    cwe_ids: List[str] = Field(default_factory=list)
    cve_ids: List[str] = Field(default_factory=list)
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    dependency_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    confidence: Optional[str] = None
    validation_status: ValidationStatus = "Scanner reported"
    first_detected_at: datetime


class RiskSummaryResponse(BaseModel):
    """Deterministic risk aggregation summary."""

    total_findings: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    informational: int = 0
    by_scanner: Dict[str, int] = Field(default_factory=dict)
    by_category: Dict[str, int] = Field(default_factory=dict)
    dependency_vulnerabilities: int = 0
    secret_exposures: int = 0
    configuration_weaknesses: int = 0
    methodology_note: str = (
        "Deterministic count aggregation of scanner-reported findings. "
        "Does not represent a scientifically validated risk score."
    )


class ScanCreate(BaseModel):
    """Request schema for starting a security scan."""

    project_id: str = Field(..., min_length=1)
    scanners: List[str] = Field(default_factory=lambda: ["semgrep", "gitleaks", "trivy"])


class DastScanCreate(BaseModel):
    """Request schema for an explicitly authorised opt-in DAST scan."""

    project_id: str = Field(..., min_length=1)
    target_url: str = Field(..., min_length=8, max_length=512)
    authorized_confirmed: bool = Field(
        ..., description="Explicit confirmation that the user is authorized to test the target"
    )
    enable_active_scan: bool = Field(
        default=False,
        description="Active scanning is disabled by default and requires explicit opt-in",
    )


class ScanResponse(BaseModel):
    """Summary schema for a security scan job."""

    id: str
    project_id: str
    project_name: str
    status: ScanStatus
    scanners_requested: List[str] = Field(default_factory=list)
    scanner_statuses: Dict[str, str] = Field(default_factory=dict)
    risk_summary: RiskSummaryResponse = Field(default_factory=RiskSummaryResponse)
    started_at: datetime
    completed_at: Optional[datetime] = None


class ScanDetailResponse(ScanResponse):
    """Detailed scan metadata including versions and execution errors."""

    scanner_versions: Dict[str, Optional[str]] = Field(default_factory=dict)
    execution_errors: Dict[str, str] = Field(default_factory=dict)


class PaginatedFindingsResponse(BaseModel):
    """Paginated findings response."""

    scan_id: str
    total: int
    limit: int
    offset: int
    items: List[FindingResponse]


class ScannerInfoResponse(BaseModel):
    """Scanner availability and version metadata."""

    name: str
    category: str
    available: bool
    version: Optional[str] = None
    execution_mode: str


class ScanReportResponse(BaseModel):
    """Structured JSON security report."""

    report_version: str = "1.0"
    generated_at: datetime
    project: Dict[str, Any]
    scan: ScanDetailResponse
    risk_summary: RiskSummaryResponse
    findings: List[FindingResponse]
    known_limitations: List[str]
