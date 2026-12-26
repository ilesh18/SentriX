from datetime import datetime
from typing import Dict, List, Literal, Optional

from pydantic import BaseModel, Field

AiValidationStatus = Literal[
    "DETECTED",
    "SUSPECTED",
    "VALIDATED",
    "FALSE_POSITIVE",
    "INCONCLUSIVE",
]

AiSeverity = Literal["Critical", "High", "Medium", "Low", "Informational"]


class AiSecurityScanRequest(BaseModel):
    """Request to run AI/LLM Security Analysis on an authorized local scope."""

    target_scope: Literal["backend", "lab_target", "lab_proxy"] = Field(
        default="backend",
        description="Authorized local workspace scope (never accepts arbitrary host paths)",
    )


class AiComponentInfo(BaseModel):
    """Detected AI/LLM provider, framework, or vector DB integration."""

    name: str
    category: str  # provider | framework | vector_db | tool
    file_path: str
    confidence: str = "Confirmed"


class AiSecurityFinding(BaseModel):
    """Unified AI/LLM Security finding."""

    finding_id: str
    rule_id: str
    title: str
    description: str
    category: str
    severity: AiSeverity
    confidence: str
    affected_component: str
    file_path: str
    evidence: str
    detection_method: str
    owasp_llm_category: Optional[str] = None
    cwe_id: Optional[str] = None
    remediation: str
    validation_status: AiValidationStatus = "DETECTED"
    scan_id: str
    timestamp: datetime


class AiSecurityScanResponse(BaseModel):
    """Complete AI/LLM Security scan result."""

    scan_id: str
    target_scope: str
    status: str  # completed | cancelled
    components: List[AiComponentInfo] = Field(default_factory=list)
    total_findings: int
    owasp_llm_distribution: Dict[str, int] = Field(default_factory=dict)
    severity_breakdown: Dict[str, int] = Field(default_factory=dict)
    findings: List[AiSecurityFinding] = Field(default_factory=list)
    started_at: datetime
    completed_at: Optional[datetime] = None
