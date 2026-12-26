import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set

from app.core.config import Settings
from app.integrations.groq_service import GroqService
from app.security_analysis.sast.models import SastFinding, SastScanResponse
from app.security_analysis.sast.rules.common_rules import analyze_secrets
from app.security_analysis.sast.rules.js_ts_rules import analyze_js_ts
from app.security_analysis.sast.rules.python_rules import analyze_python_ast

EXCLUDED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
}
SUPPORTED_EXTENSIONS: Dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
}
MAX_FILE_BYTES = 512 * 1024  # 512 KB per file
MAX_FILES_PER_SCAN = 200

_SAST_SCANS: Dict[str, SastScanResponse] = {}


def get_sast_scan(scan_id: str) -> SastScanResponse | None:
    return _SAST_SCANS.get(scan_id)


async def run_sast_scan(
    target_dir: Path,
    target_scope: str,
    settings: Settings,
    include_ai_explanations: bool = False,
) -> SastScanResponse:
    """
    Execute deterministic SAST analysis over an authorized local directory.
    Never executes scanned code or follows symlinks outside the workspace.
    """
    started_at = datetime.now(timezone.utc)
    resolved_root = target_dir.resolve()
    findings: List[SastFinding] = []
    languages: Set[str] = set()
    unsupported: List[str] = []
    files_analyzed = 0

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            if files_analyzed >= MAX_FILES_PER_SCAN:
                break
            fpath = current / fname
            if fpath.is_symlink():
                continue
            try:
                fpath.resolve().relative_to(resolved_root)
            except ValueError:
                continue

            rel_path = fpath.relative_to(resolved_root).as_posix()
            ext = fpath.suffix.lower()
            if ext not in SUPPORTED_EXTENSIONS:
                unsupported.append(rel_path)
                continue

            if fpath.stat().st_size > MAX_FILE_BYTES:
                unsupported.append(f"{rel_path} (oversized)")
                continue

            files_analyzed += 1
            lang = SUPPORTED_EXTENSIONS[ext]
            languages.add(lang)
            source = fpath.read_text(encoding="utf-8", errors="ignore")

            if lang == "Python":
                findings.extend(analyze_python_ast(source, rel_path))
            else:
                findings.extend(analyze_js_ts(source, rel_path))
            findings.extend(analyze_secrets(source, rel_path))

    sev_counts = Counter(f.severity for f in findings)
    ai_summary: str | None = None
    if include_ai_explanations and findings:
        try:
            groq = GroqService(settings)
            res = await groq.complete_json(
                "investigator",
                "You are SENTRIX SAST Analyst. Summarize the provided redacted findings without inventing vulnerabilities. Return JSON with key 'summary'.",
                f"Findings: {[f.model_dump(include={'rule_id', 'title', 'severity', 'file_path', 'start_line'}) for f in findings[:20]]}",
            )
            ai_summary = str(res.get("summary", ""))
        except Exception:
            ai_summary = "AI explanation unavailable; deterministic SAST findings preserved."

    scan = SastScanResponse(
        scan_id=f"sast-{uuid.uuid4().hex[:10]}",
        target_scope=target_scope,
        status="completed",
        files_analyzed=files_analyzed,
        unsupported_files=unsupported[:50],
        languages_detected=sorted(languages),
        total_findings=len(findings),
        severity_breakdown=dict(sev_counts),
        findings=findings,
        ai_summary=ai_summary,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
    )
    _SAST_SCANS[scan.scan_id] = scan
    return scan
