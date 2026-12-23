import json
import shutil
from pathlib import Path
from typing import Any, Dict, List

from app.services.scanners.base import (
    RawFinding,
    ScannerAdapter,
    ScannerExecutionResult,
    run_safe_subprocess,
)


class SemgrepAdapter(ScannerAdapter):
    """Semgrep Static Application Security Testing (SAST) adapter."""

    name = "semgrep"
    category = "sast"
    executable = "semgrep"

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
                error="Semgrep binary is not installed or not on PATH.",
            )

        version = self.get_version()
        args = [
            exe,
            "scan",
            "--config",
            "auto",
            "--json",
            "--no-git-ignore",
            str(target_dir),
        ]

        try:
            proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                status="failed",
                version=version,
                error=f"Semgrep execution failed: {exc}",
            )

        if proc.returncode not in (0, 1) and not proc.stdout.strip():
            return ScannerExecutionResult(
                scanner=self.name,
                status="failed",
                version=version,
                error=proc.stderr.strip()[:500] or f"Semgrep exited with {proc.returncode}",
            )

        findings = self.parse_output(proc.stdout, target_dir)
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
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return []

        results: List[RawFinding] = []
        for item in data.get("results", []):
            extra = item.get("extra", {})
            metadata = extra.get("metadata", {})
            cwe_raw = metadata.get("cwe", [])
            if isinstance(cwe_raw, str):
                cwe_raw = [cwe_raw]

            raw_path = item.get("path", "")
            try:
                rel_path = Path(raw_path).resolve().relative_to(target_dir.resolve()).as_posix()
            except Exception:
                rel_path = raw_path

            results.append(
                RawFinding(
                    title=item.get("check_id", "Semgrep Finding"),
                    description=extra.get("message", "Static analysis finding."),
                    severity=extra.get("severity", "MEDIUM"),
                    scanner=self.name,
                    category=self.category,
                    rule_id=item.get("check_id"),
                    cwe_ids=[str(c) for c in cwe_raw],
                    file_path=rel_path,
                    start_line=item.get("start", {}).get("line"),
                    end_line=item.get("end", {}).get("line"),
                    evidence=extra.get("lines"),
                    remediation=metadata.get("fix"),
                    references=[str(r) for r in (metadata.get("references") or [])],
                    confidence=metadata.get("confidence", "MEDIUM"),
                )
            )
        return results
