from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

ScaValidationStatus = Literal[
    "DETECTED",
    "SUSPECTED",
    "VALIDATED",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
]

ScaSeverity = Literal["Critical", "High", "Medium", "Low", "Informational"]


class ScaScanRequest(BaseModel):
    """Request to run SCA against an authorized local workspace scope."""

    target_scope: Literal["lab_target", "lab_proxy", "frontend"] = Field(
        default="lab_target",
        description="Authorized local workspace scope (never accepts arbitrary host paths)",
    )
    query_external_intel: bool = Field(
        default=True,
        description="Query OSV.dev/NVD for known vulnerabilities when online",
    )


class DependencyItem(BaseModel):
    """Inventory entry for a single declared or locked dependency."""

    name: str
    ecosystem: str
    version: str
    version_constraint: Optional[str] = None
    is_direct: bool = True
    is_pinned: bool = True
    source_file: str
    license: Optional[str] = None


class ScaFinding(BaseModel):
    """Unified SCA or secret detection finding."""

    finding_id: str
    rule_id: str
    category: str
    package_or_secret_type: str
    ecosystem: Optional[str] = None
    installed_version: Optional[str] = None
    affected_range: Optional[str] = None
    fixed_version: Optional[str] = None
    cve_id: Optional[str] = None
    cvss_score: Optional[float] = None
    severity: ScaSeverity
    confidence: str
    file_path: str
    line_number: int = 1
    evidence: str
    references: List[str] = Field(default_factory=list)
    remediation: str
    validation_status: ScaValidationStatus = "DETECTED"


class ScaScanResponse(BaseModel):
    """Complete SCA scan result."""

    scan_id: str
    target_scope: str
    status: str
    ecosystems_detected: List[str] = Field(default_factory=list)
    total_dependencies: int
    direct_dependencies: int
    transitive_dependencies: int
    vulnerable_dependencies: int
    total_findings: int
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)
    dependencies: List[DependencyItem] = Field(default_factory=list)
    findings: List[ScaFinding] = Field(default_factory=list)
    intel_errors: List[str] = Field(default_factory=list)
    started_at: datetime
    completed_at: datetime
