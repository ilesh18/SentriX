import hashlib
import os
import re
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from app.security_analysis.ai_security.ai_detector import detect_ai_components
from app.security_analysis.ai_security.models import (
    AiComponentInfo,
    AiSecurityFinding,
    AiSecurityScanResponse,
)

EXCLUDED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "tests",
}

AI_SECURITY_RULES: List[Tuple[str, str, str, str, str, str, str, str]] = [
    (
        "ai-prompt-injection-interp",
        r"""f["'][^"']*\{(?:user_input|query|prompt|message|doc|context)[^}]*\}""",
        "Prompt Injection",
        "Direct/Indirect Prompt Interpolation in Template",
        "High",
        "LLM01: Prompt Injection",
        "CWE-77",
        "Separate system instructions from untrusted user/retrieved content using structured message roles.",
    ),
    (
        "ai-insecure-output-sink",
        r"""(?:eval|exec|os\.system|subprocess\.run)\([^)]*(?:llm|response|completion|model_output)""",
        "Improper Output Handling",
        "LLM Output Passed to Execution Sink",
        "Critical",
        "LLM05: Improper Output Handling",
        "CWE-94",
        "Never pass LLM output directly to eval(), exec(), or shell execution; validate against strict schemas.",
    ),
    (
        "ai-excessive-agency-shell",
        r"""@tool[\s\S]{0,160}(?:os\.system|subprocess|shutil\.rmtree)""",
        "Excessive Agency",
        "AI Tool Grants Unrestricted Shell or Filesystem Access",
        "High",
        "LLM06: Excessive Agency",
        "CWE-250",
        "Restrict tool permissions, validate arguments, and require human approval for consequential actions.",
    ),
    (
        "ai-rag-missing-tenant-filter",
        r"""similarity_search\([^)]*\)(?!.*filter)""",
        "RAG Security",
        "Vector Retrieval Without Tenant/Metadata Filter",
        "Medium",
        "LLM08: Vector and Embedding Weaknesses",
        "CWE-284",
        "Enforce tenant_id / document-level authorization filters on every vector store query.",
    ),
    (
        "ai-unbounded-consumption",
        r"""chat\.completions\.create\((?![\s\S]{0,200}max_tokens)""",
        "Model Configuration",
        "LLM Call Without Explicit max_tokens Limit",
        "Low",
        "LLM10: Unbounded Consumption",
        "CWE-770",
        "Configure explicit max_tokens, request timeouts, and rate limits on all model calls.",
    ),
]

_AI_SCANS: Dict[str, AiSecurityScanResponse] = {}


def get_ai_security_scan(scan_id: str) -> Optional[AiSecurityScanResponse]:
    return _AI_SCANS.get(scan_id)


def cancel_ai_security_scan(scan_id: str) -> Optional[AiSecurityScanResponse]:
    scan = _AI_SCANS.get(scan_id)
    if scan and scan.status == "running":
        scan.status = "cancelled"
        scan.completed_at = datetime.now(timezone.utc)
    return scan


async def run_ai_security_scan(
    target_dir: Path,
    target_scope: str,
) -> AiSecurityScanResponse:
    """
    Scan an authorized local directory for AI/LLM integrations and
    OWASP Top 10 for LLM Applications security weaknesses.
    """
    started_at = datetime.now(timezone.utc)
    scan_id = f"aiscan-{uuid.uuid4().hex[:10]}"
    resolved_root = target_dir.resolve()

    components: List[AiComponentInfo] = []
    findings: List[AiSecurityFinding] = []
    now = datetime.now(timezone.utc)

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            if fpath.is_symlink() or fpath.suffix.lower() not in (".py", ".ts", ".js"):
                continue
            try:
                fpath.resolve().relative_to(resolved_root)
            except ValueError:
                continue
            if fpath.stat().st_size > 512 * 1024:
                continue

            rel_path = fpath.relative_to(resolved_root).as_posix()
            source = fpath.read_text(encoding="utf-8", errors="ignore")
            components.extend(detect_ai_components(source, rel_path))

            for rule_id, pattern, cat, title, sev, owasp, cwe, rem in AI_SECURITY_RULES:
                match = re.search(pattern, source, flags=re.IGNORECASE)
                if match:
                    fid = f"ai-{hashlib.sha256(f'{rule_id}|{rel_path}'.encode('utf-8')).hexdigest()[:10]}"
                    findings.append(
                        AiSecurityFinding(
                            finding_id=fid,
                            rule_id=rule_id,
                            title=title,
                            description=f"Detected {title} in {rel_path}.",
                            category=cat,
                            severity=sev,  # type: ignore[arg-type]
                            confidence="Medium",
                            affected_component=rel_path,
                            file_path=rel_path,
                            evidence=match.group(0).strip()[:140],
                            detection_method="static_ai_analysis",
                            owasp_llm_category=owasp,
                            cwe_id=cwe,
                            remediation=rem,
                            validation_status="SUSPECTED",
                            scan_id=scan_id,
                            timestamp=now,
                        )
                    )

    owasp_dist = Counter(f.owasp_llm_category for f in findings if f.owasp_llm_category)
    sev_dist = Counter(f.severity for f in findings)

    scan = AiSecurityScanResponse(
        scan_id=scan_id,
        target_scope=target_scope,
        status="completed",
        components=components,
        total_findings=len(findings),
        owasp_llm_distribution=dict(owasp_dist),
        severity_breakdown=dict(sev_dist),
        findings=findings,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
    )
    _AI_SCANS[scan_id] = scan
    return scan
