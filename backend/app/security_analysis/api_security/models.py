from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

ApiValidationStatus = Literal[
    "DETECTED",
    "SUSPECTED",
    "VALIDATED",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
]

ApiSeverity = Literal["Critical", "High", "Medium", "Low", "Informational"]


class ApiSecurityScanRequest(BaseModel):
    """Request to run API Security Analysis against an authorized local target."""

    target_url: str = Field(default="http://127.0.0.1:8081")
    authorized: bool = Field(default=False)


class ApiEndpointInfo(BaseModel):
    """Discovered or declared API endpoint metadata."""

    path: str
    method: str
    parameters: List[str] = Field(default_factory=list)
    auth_required: bool = False
    security_schemes: List[str] = Field(default_factory=list)
    source: str = "openapi"  # openapi | http_probe


class ApiSecurityFinding(BaseModel):
    """Unified API Security finding."""

    finding_id: str
    rule_id: str
    title: str
    description: str
    category: str
    severity: ApiSeverity
    confidence: str
    endpoint: str
    method: str
    parameter: Optional[str] = None
    evidence: str
    detection_method: str
    owasp_api_category: Optional[str] = None
    cwe_id: Optional[str] = None
    remediation: str
    validation_status: ApiValidationStatus = "DETECTED"
    scan_id: str
    timestamp: datetime


class ApiSecurityScanResponse(BaseModel):
    """Complete API Security scan result."""

    scan_id: str
    target_url: str
    status: str  # running | completed | cancelled | failed
    openapi_version: Optional[str] = None
    total_endpoints: int
    unauthenticated_endpoints: int
    total_findings: int
    owasp_distribution: Dict[str, int] = Field(default_factory=dict)
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)
    endpoints: List[ApiEndpointInfo] = Field(default_factory=list)
    findings: List[ApiSecurityFinding] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: Optional[datetime] = None
