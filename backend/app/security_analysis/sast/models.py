from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

SastValidationStatus = Literal[
    "DETECTED",
    "SUSPECTED",
    "VALIDATED",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
]

SastSeverity = Literal["Critical", "High", "Medium", "Low", "Informational"]


class SastScanRequest(BaseModel):
    """Request to run SAST against an authorized workspace scope."""

    target_scope: Literal["lab_target", "lab_proxy"] = Field(
        default="lab_target",
        description="Authorized local workspace scope (never accepts arbitrary host paths)",
    )
    include_ai_explanations: bool = Field(default=False)


class SastFinding(BaseModel):
    """Unified SAST vulnerability finding."""

    finding_id: str
    rule_id: str
    category: str
    title: str
    description: str
    file_path: str
    start_line: int
    end_line: int
    redacted_snippet: str
    severity: SastSeverity
    confidence: str
    evidence: str
    detection_method: str
    remediation: str
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    validation_status: SastValidationStatus = "DETECTED"


class SastScanResponse(BaseModel):
    """Complete SAST scan result."""

    scan_id: str
    target_scope: str
    status: str
    files_analyzed: int
    unsupported_files: List[str] = Field(default_factory=list)
    languages_detected: List[str] = Field(default_factory=list)
    total_findings: int
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)
    findings: List[SastFinding] = Field(default_factory=list)
    ai_summary: Optional[str] = None
    started_at: datetime
    completed_at: datetime
