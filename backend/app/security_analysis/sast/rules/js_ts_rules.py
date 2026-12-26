import hashlib
import re
from typing import List, Tuple

from app.security_analysis.sast.models import SastFinding

JS_TS_PATTERNS: List[Tuple[str, str, str, str, str, str, str]] = [
    (
        "js-eval",
        r"\beval\s*\(",
        "Injection",
        "Unsafe Dynamic Code Execution (eval)",
        "High",
        "CWE-95",
        "Avoid eval(); use JSON.parse() or safe structured alternatives.",
    ),
    (
        "js-xss-innerhtml",
        r"\.innerHTML\s*=|dangerouslySetInnerHTML",
        "Web Security",
        "Potential XSS Sink (innerHTML / dangerouslySetInnerHTML)",
        "Medium",
        "CWE-79",
        "Sanitize HTML with DOMPurify or use safe text rendering.",
    ),
    (
        "js-child-exec",
        r"child_process\.exec\s*\(",
        "Injection",
        "Unsafe Shell Execution (child_process.exec)",
        "High",
        "CWE-78",
        "Use execFile/spawn with argument arrays instead of shell-interpolated exec().",
    ),
    (
        "js-tls-disabled",
        r"rejectUnauthorized\s*:\s*false",
        "Web Security",
        "TLS Certificate Verification Disabled",
        "High",
        "CWE-295",
        "Do not disable rejectUnauthorized in TLS connections.",
    ),
]


def analyze_js_ts(source: str, rel_path: str) -> List[SastFinding]:
    """Analyze JavaScript/TypeScript source files for common security sinks."""
    findings: List[SastFinding] = []
    for idx, line in enumerate(source.splitlines(), start=1):
        for rule_id, pattern, cat, title, sev, cwe, rem in JS_TS_PATTERNS:
            if re.search(pattern, line):
                fid = f"sast-{hashlib.sha256(f'{rule_id}|{rel_path}|{idx}'.encode('utf-8')).hexdigest()[:10]}"
                findings.append(
                    SastFinding(
                        finding_id=fid,
                        rule_id=rule_id,
                        category=cat,
                        title=title,
                        description=f"Detected {title} in {rel_path}.",
                        file_path=rel_path,
                        start_line=idx,
                        end_line=idx,
                        redacted_snippet=line.strip()[:160],
                        severity=sev,  # type: ignore[arg-type]
                        confidence="Medium",
                        evidence=f"Pattern matched on line {idx}",
                        detection_method="pattern",
                        remediation=rem,
                        cwe_id=cwe,
                        owasp_category="A03:2021-Injection",
                        validation_status="SUSPECTED",
                    )
                )
    return findings
