from datetime import datetime, timezone
from typing import Dict, Optional

from app.continuous_security.models import SecurityPosture


def calculate_security_posture(
    app_id: str,
    severity_counts: Dict[str, int],
    fixed_count: int,
    reintroduced_count: int,
    regression_count: int,
    previous_score: Optional[int],
    scanner_completed: bool = True,
) -> SecurityPosture:
    """Calculate a reproducible, explainable security posture score."""
    now = datetime.now(timezone.utc)
    if not scanner_completed:
        return SecurityPosture(
            app_id=app_id,
            score=None,
            previous_score=previous_score,
            score_change=0,
            coverage_status="INSUFFICIENT_COVERAGE",
            updated_at=now,
        )

    crit = severity_counts.get("Critical", 0)
    high = severity_counts.get("High", 0)
    med = severity_counts.get("Medium", 0)
    low = severity_counts.get("Low", 0)
    total_open = crit + high + med + low

    penalty = (crit * 25) + (high * 15) + (med * 5) + (low * 2) + (reintroduced_count * 10)
    score = max(0, 100 - penalty)
    change = (score - previous_score) if previous_score is not None else 0
    trend = "improving" if change > 0 else "degrading" if change < 0 else "stable"

    return SecurityPosture(
        app_id=app_id,
        score=score,
        previous_score=previous_score,
        score_change=change,
        coverage_status="SUFFICIENT",
        total_open=total_open,
        critical=crit,
        high=high,
        medium=med,
        low=low,
        fixed_count=fixed_count,
        reintroduced_count=reintroduced_count,
        regression_count=regression_count,
        trend=trend,
        updated_at=now,
    )
