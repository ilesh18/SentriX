import hashlib
from typing import Dict, List, Tuple

from app.schemas.scan import SeverityLevel
from app.services.scanners.base import RawFinding

SEVERITY_MAP: Dict[str, SeverityLevel] = {
    "CRITICAL": "Critical",
    "ERROR": "High",
    "HIGH": "High",
    "WARNING": "Medium",
    "MEDIUM": "Medium",
    "MODERATE": "Medium",
    "LOW": "Low",
    "INFO": "Informational",
    "INFORMATIONAL": "Informational",
    "NOTE": "Informational",
}


def normalize_severity(raw_severity: str) -> SeverityLevel:
    """Map scanner-specific severity strings to unified SENTRIX severity levels."""
    return SEVERITY_MAP.get(raw_severity.strip().upper(), "Medium")


def compute_finding_fingerprint(finding: RawFinding) -> str:
    """
    Compute a deterministic deduplication key using scanner, rule/CVE,
    file path, line number, and dependency name.
    """
    key_parts = [
        finding.scanner,
        finding.rule_id or "",
        ",".join(sorted(finding.cve_ids)),
        finding.file_path or "",
        str(finding.start_line or ""),
        finding.dependency_name or "",
    ]
    raw = "|".join(key_parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def normalize_and_deduplicate(raw_findings: List[RawFinding]) -> List[Tuple[str, RawFinding, SeverityLevel]]:
    """
    Normalise severities and deterministically deduplicate findings.
    Unrelated findings are never merged merely for similar descriptions.
    """
    seen: Dict[str, Tuple[str, RawFinding, SeverityLevel]] = {}
    for item in raw_findings:
        fingerprint = compute_finding_fingerprint(item)
        if fingerprint not in seen:
            seen[fingerprint] = (fingerprint, item, normalize_severity(item.severity))
    return list(seen.values())
