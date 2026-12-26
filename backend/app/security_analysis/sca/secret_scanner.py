import hashlib
from typing import List

from app.security_analysis.sast.rules.common_rules import analyze_secrets
from app.security_analysis.sca.models import ScaFinding


def scan_file_for_secrets(source: str, rel_path: str) -> List[ScaFinding]:
    """Reuse SAST secret patterns and map them into ScaFinding records."""
    sast_secrets = analyze_secrets(source, rel_path)
    results: List[ScaFinding] = []
    for s in sast_secrets:
        fid = f"sca-{hashlib.sha256(f'{s.rule_id}|{rel_path}|{s.start_line}'.encode('utf-8')).hexdigest()[:10]}"
        results.append(
            ScaFinding(
                finding_id=fid,
                rule_id=s.rule_id,
                category="Secret Exposure",
                package_or_secret_type=s.title,
                severity=s.severity,
                confidence=s.confidence,
                file_path=rel_path,
                line_number=s.start_line,
                evidence=s.redacted_snippet,
                remediation=s.remediation,
                validation_status="SUSPECTED",
            )
        )
    return results
