import hashlib
import os
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Set

from app.core.config import Settings
from app.security_analysis.sca.dependency_parser import parse_manifest_file
from app.security_analysis.sca.license_analyzer import classify_license
from app.security_analysis.sca.models import DependencyItem, ScaFinding, ScaScanResponse
from app.security_analysis.sca.secret_scanner import scan_file_for_secrets
from app.security_analysis.sca.vulnerability_matcher import match_dependencies_against_osv

EXCLUDED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
}
MANIFEST_FILENAMES: Set[str] = {
    "requirements.txt",
    "package.json",
    "package-lock.json",
    "pom.xml",
}
SECRET_SCAN_EXTENSIONS: Set[str] = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".json",
    ".yml",
    ".yaml",
    ".env",
    ".txt",
}
MAX_FILE_BYTES = 512 * 1024

_SCA_SCANS: Dict[str, ScaScanResponse] = {}


def get_sca_scan(scan_id: str) -> ScaScanResponse | None:
    return _SCA_SCANS.get(scan_id)


async def run_sca_scan(
    target_dir: Path,
    target_scope: str,
    settings: Settings,
    query_external_intel: bool = True,
) -> ScaScanResponse:
    """
    Execute deterministic SCA (dependency inventory, unpinned/license checks,
    secret detection, and optional OSV vulnerability matching).
    """
    started_at = datetime.now(timezone.utc)
    resolved_root = target_dir.resolve()
    dependencies: List[DependencyItem] = []
    findings: List[ScaFinding] = []
    intel_errors: List[str] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        current = Path(dirpath)
        for fname in sorted(filenames):
            fpath = current / fname
            if fpath.is_symlink():
                continue
            try:
                fpath.resolve().relative_to(resolved_root)
            except ValueError:
                continue
            if fpath.stat().st_size > MAX_FILE_BYTES:
                continue

            rel_path = fpath.relative_to(resolved_root).as_posix()
            if fname.lower() in MANIFEST_FILENAMES:
                dependencies.extend(parse_manifest_file(fpath, rel_path))

            if fpath.suffix.lower() in SECRET_SCAN_EXTENSIONS or fname.lower().startswith(".env"):
                text = fpath.read_text(encoding="utf-8", errors="ignore")
                findings.extend(scan_file_for_secrets(text, rel_path))

    # Flag unpinned dependencies and copyleft/unknown licenses
    for dep in dependencies:
        if not dep.is_pinned:
            fid = f"sca-{hashlib.sha256(f'unpinned|{dep.name}|{dep.source_file}'.encode('utf-8')).hexdigest()[:10]}"
            findings.append(
                ScaFinding(
                    finding_id=fid,
                    rule_id="sca-unpinned-dependency",
                    category="Dependency Risk",
                    package_or_secret_type=dep.name,
                    ecosystem=dep.ecosystem,
                    installed_version=dep.version,
                    severity="Low",
                    confidence="High",
                    file_path=dep.source_file,
                    evidence=f"Unpinned declaration: {dep.name} {dep.version_constraint or ''}".strip(),
                    remediation=f"Pin {dep.name} to an exact version or use a lockfile.",
                    validation_status="DETECTED",
                )
            )
        if classify_license(dep.license) == "copyleft_review":
            fid = f"sca-{hashlib.sha256(f'license|{dep.name}|{dep.source_file}'.encode('utf-8')).hexdigest()[:10]}"
            findings.append(
                ScaFinding(
                    finding_id=fid,
                    rule_id="sca-copyleft-license",
                    category="License Compliance",
                    package_or_secret_type=dep.name,
                    ecosystem=dep.ecosystem,
                    installed_version=dep.version,
                    severity="Informational",
                    confidence="Medium",
                    file_path=dep.source_file,
                    evidence=f"Declared license '{dep.license}' requires legal compatibility review.",
                    remediation="Review license obligations for commercial distribution.",
                    validation_status="SUSPECTED",
                )
            )

    if query_external_intel and dependencies:
        vuln_findings, intel_errors = await match_dependencies_against_osv(dependencies, settings)
        findings.extend(vuln_findings)

    ecosystems = sorted({d.ecosystem for d in dependencies})
    direct_count = sum(1 for d in dependencies if d.is_direct)
    transitive_count = len(dependencies) - direct_count
    vuln_deps = len({f.package_or_secret_type for f in findings if f.category == "Vulnerable Dependency"})
    sev_counts = Counter(f.severity for f in findings)

    scan = ScaScanResponse(
        scan_id=f"sca-{uuid.uuid4().hex[:10]}",
        target_scope=target_scope,
        status="completed",
        ecosystems_detected=ecosystems,
        total_dependencies=len(dependencies),
        direct_dependencies=direct_count,
        transitive_dependencies=transitive_count,
        vulnerable_dependencies=vuln_deps,
        total_findings=len(findings),
        severity_breakdown=dict(sev_counts),
        dependencies=dependencies,
        findings=findings,
        intel_errors=intel_errors,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
    )
    _SCA_SCANS[scan.scan_id] = scan
    return scan
