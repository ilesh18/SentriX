import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from app.services.scanners.base import (
    RawFinding,
    ScannerAdapter,
    ScannerExecutionResult,
    run_safe_subprocess,
)


def redact_secret_value(secret: str) -> str:
    """Redact a detected secret value so it is never exposed in logs, DB, or UI."""
    if not secret:
        return "[REDACTED]"
    if len(secret) <= 6:
        return "[REDACTED]"
    return f"{secret[:2]}***{secret[-2:]} [REDACTED]"


class GitleaksAdapter(ScannerAdapter):
    """Gitleaks secret detection adapter with strict secret redaction."""

    name = "gitleaks"
    category = "secret"
    executable = "gitleaks"

    def scan(
        self,
        target_dir: Path,
        intelligence_profile: Dict[str, Any],
        timeout_seconds: int = 120,
    ) -> ScannerExecutionResult:
        exe = shutil.which(self.executable)
        if not exe:
            return ScannerExecutionResult(
                scanner=self.name,
                status="failed",
                error="Gitleaks binary is not installed or not on PATH.",
            )

        version = self.get_version()
        with tempfile.TemporaryDirectory() as tmp_dir:
            report_path = Path(tmp_dir) / "gitleaks-report.json"
            args = [
                exe,
                "detect",
                "--source",
                str(target_dir),
                "--no-git",
                "--report-format",
                "json",
                "--report-path",
                str(report_path),
                "--redact",
            ]

            try:
                proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
            except Exception as exc:
                return ScannerExecutionResult(
                    scanner=self.name,
                    status="failed",
                    version=version,
                    error=f"Gitleaks execution failed: {exc}",
                )

            if proc.returncode not in (0, 1) and not report_path.exists():
                return ScannerExecutionResult(
                    scanner=self.name,
                    status="failed",
                    version=version,
                    error=proc.stderr.strip()[:500] or f"Gitleaks exited with {proc.returncode}",
                )

            raw_json = report_path.read_text(encoding="utf-8", errors="ignore") if report_path.exists() else "[]"
            findings = self.parse_output(raw_json, target_dir)
            return ScannerExecutionResult(
                scanner=self.name,
                status="completed",
                version=version,
                findings=findings,
            )

    def parse_output(self, raw_json: str, target_dir: Path) -> List[RawFinding]:
        if not raw_json.strip():
            return []
        try:
            items = json.loads(raw_json)
        except json.JSONDecodeError:
            return []
        if not isinstance(items, list):
            return []

        results: List[RawFinding] = []
        for item in items:
            raw_path = item.get("File", "")
            try:
                rel_path = Path(raw_path).resolve().relative_to(target_dir.resolve()).as_posix()
            except Exception:
                rel_path = raw_path

            redacted_match = redact_secret_value(str(item.get("Secret", "")))
            results.append(
                RawFinding(
                    title=f"Exposed Secret: {item.get('RuleID', 'generic-secret')}",
                    description=item.get("Description", "Potential hardcoded secret detected."),
                    severity="High",
                    scanner=self.name,
                    category=self.category,
                    rule_id=item.get("RuleID"),
                    cwe_ids=["CWE-798"],
                    file_path=rel_path,
                    start_line=item.get("StartLine"),
                    end_line=item.get("EndLine"),
                    evidence=f"Matched pattern: {redacted_match}",
                    remediation="Remove hardcoded secret from source code and rotate the credential immediately.",
                    confidence="High",
                )
            )
        return results
