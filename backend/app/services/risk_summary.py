from collections import Counter
from typing import Iterable

from app.schemas.scan import RiskSummaryResponse


def calculate_risk_summary(findings: Iterable[dict]) -> RiskSummaryResponse:
    """
    Deterministically aggregate finding counts by severity, scanner, and category.
    """
    severity_counts: Counter[str] = Counter()
    scanner_counts: Counter[str] = Counter()
    category_counts: Counter[str] = Counter()
    total = 0

    for item in findings:
        total += 1
        severity_counts[item.get("severity", "Medium")] += 1
        scanner_counts[item.get("scanner", "unknown")] += 1
        category_counts[item.get("category", "sast")] += 1

    return RiskSummaryResponse(
        total_findings=total,
        critical=severity_counts.get("Critical", 0),
        high=severity_counts.get("High", 0),
        medium=severity_counts.get("Medium", 0),
        low=severity_counts.get("Low", 0),
        informational=severity_counts.get("Informational", 0),
        by_scanner=dict(scanner_counts),
        by_category=dict(category_counts),
        dependency_vulnerabilities=category_counts.get("dependency", 0),
        secret_exposures=category_counts.get("secret", 0),
        configuration_weaknesses=category_counts.get("config", 0),
    )
