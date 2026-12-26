import hashlib
import re
from typing import List

from app.security_analysis.sast.models import SastFinding

SECRET_PATTERNS = [
    ("secret-private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "Private Key Material"),
    ("secret-api-key", re.compile(r"""(?:api_key|apikey|secret_key|password|token)\s*=\s*["']([^"']{8,})["']""", re.IGNORECASE), "Hardcoded Credential / Secret"),
]
PLACEHOLDER_HINTS = ("example", "placeholder", "changeme", "your_", "dummy", "test_key", "xxx")


def _redact_line(line: str) -> str:
    return re.sub(r'(["\'])([^"\']{4,})(["\'])', r"\1[REDACTED]\3", line.strip())[:160]


def analyze_secrets(source: str, rel_path: str) -> List[SastFinding]:
    """Detect likely hardcoded secrets while redacting values and ignoring placeholders."""
    findings: List[SastFinding] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        lowered = line.lower()
        if any(h in lowered for h in PLACEHOLDER_HINTS):
            continue
        for rule_id, pattern, title in SECRET_PATTERNS:
            if pattern.search(line):
                fid = f"sast-{hashlib.sha256(f'{rule_id}|{rel_path}|{idx}'.encode('utf-8')).hexdigest()[:10]}"
                findings.append(
                    SastFinding(
                        finding_id=fid,
                        rule_id=rule_id,
                        category="Secrets",
                        title=title,
                        description="Potential hardcoded secret detected in source code.",
                        file_path=rel_path,
                        start_line=idx,
                        end_line=idx,
                        redacted_snippet=_redact_line(line),
                        severity="High",
                        confidence="Medium",
                        evidence=f"Secret pattern matched on line {idx} (value redacted)",
                        detection_method="pattern",
                        remediation="Move secrets to environment variables or a secrets manager and rotate.",
                        cwe_id="CWE-798",
                        owasp_category="A07:2021-Identification and Authentication Failures",
                        validation_status="SUSPECTED",
                    )
                )
    return findings
