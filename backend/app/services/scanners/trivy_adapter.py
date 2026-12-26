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


class TrivyAdapter(ScannerAdapter):
    """Trivy dependency vulnerability & misconfiguration scanning adapter."""

    name = "trivy"
    category = "dependency"
    executable = "trivy"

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
                error="Trivy binary is not installed or not on PATH.",
            )

        version = self.get_version()
        args = [
            exe,
            "fs",
            "--scanners",
            "vuln,misconfig",
            "--format",
            "json",
            "--quiet",
            str(target_dir),
        ]

        try:
            proc = run_safe_subprocess(args, timeout_seconds=timeout_seconds)
        except Exception as exc:
            return ScannerExecutionResult(
                scanner=self.name,
                status="failed",
                version=version,
                error=f"Trivy execution failed: {exc}",
            )

        if proc.returncode != 0 and not proc.stdout.strip():
            return ScannerExecutionResult(
                scanner=self.name,
                status="failed",
                version=version,
                error=proc.stderr.strip()[:500] or f"Trivy exited with {proc.returncode}",
            )

        findings = self.parse_output(proc.stdout)
        return ScannerExecutionResult(
            scanner=self.name,
            status="completed",
            version=version,
            findings=findings,
        )

    def parse_output(self, raw_json: str) -> List[RawFinding]:
        if not raw_json.strip():
            return []
        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError:
            return []

        results: List[RawFinding] = []
        for result in data.get("Results", []):
            target = result.get("Target", "")
            for vuln in result.get("Vulnerabilities", []) or []:
                cve_id = vuln.get("VulnerabilityID")
                results.append(
                    RawFinding(
                        title=f"{cve_id}: {vuln.get('PkgName', 'dependency')}",
                        description=vuln.get("Title") or vuln.get("Description") or "Vulnerable dependency.",
                        severity=vuln.get("Severity", "MEDIUM"),
                        scanner=self.name,
                        category="dependency",
                        rule_id=cve_id,
                        cve_ids=[cve_id] if cve_id else [],
                        cwe_ids=[str(c) for c in (vuln.get("CweIDs") or [])],
                        file_path=target,
                        dependency_name=vuln.get("PkgName"),
                        installed_version=vuln.get("InstalledVersion"),
                        fixed_version=vuln.get("FixedVersion"),
                        remediation=(
                            f"Upgrade {vuln.get('PkgName')} to {vuln.get('FixedVersion')}."
                            if vuln.get("FixedVersion")
                            else "Review dependency advisory for mitigation."
                        ),
                        references=[str(r) for r in (vuln.get("References") or [])[:5]],
                        confidence="High",
                    )
                )

            for misconf in result.get("Misconfigurations", []) or []:
                results.append(
                    RawFinding(
                        title=misconf.get("Title", "Configuration Weakness"),
                        description=misconf.get("Description", "Insecure configuration detected."),
                        severity=misconf.get("Severity", "MEDIUM"),
                        scanner=self.name,
                        category="config",
                        rule_id=misconf.get("ID"),
                        file_path=target,
                        remediation=misconf.get("Resolution"),
                        references=[str(r) for r in (misconf.get("References") or [])[:5]],
                        confidence="High",
                    )
                )
        return results
