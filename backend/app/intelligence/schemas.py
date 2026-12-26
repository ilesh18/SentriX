from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel, Field


class ExternalIntelligenceResponse(BaseModel):
    """Unified external vulnerability intelligence schema."""

    intelligence_id: str
    finding_id: str
    source: str
    vulnerability_id: str
    aliases: List[str] = Field(default_factory=list)
    description: str = ""
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    cwe_ids: List[str] = Field(default_factory=list)
    affected_versions: List[str] = Field(default_factory=list)
    fixed_versions: List[str] = Field(default_factory=list)
    published_at: Optional[str] = None
    modified_at: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    confidence: str = "High"
    source_url: Optional[str] = None
    enriched_at: datetime


class ProviderStatusResponse(BaseModel):
    """Operational status of an external intelligence provider."""

    name: str
    base_url: str
    configured: bool
    api_key_configured: bool = False
    status: str = "ready"


class EnrichScanResponse(BaseModel):
    """Result of enriching all applicable findings in a scan."""

    scan_id: str
    enriched_findings: int
    records_created: int
    provider_errors: Dict[str, str] = Field(default_factory=dict)
    status: str  # completed | partially_completed | failed


class EnrichmentSummaryResponse(BaseModel):
    """Aggregated external intelligence summary for a scan."""

    scan_id: str
    total_findings: int
    enriched_findings: int
    missing_intelligence: int
    cve_identifiers: List[str] = Field(default_factory=list)
    critical_and_high_count: int = 0
    provider_failures: int = 0
