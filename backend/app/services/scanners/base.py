import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass
class RawFinding:
    """Intermediate finding structure produced by a scanner adapter."""

    title: str
    description: str
    severity: str
    scanner: str
    category: str
    rule_id: Optional[str] = None
    cwe_ids: List[str] = field(default_factory=list)
    cve_ids: List[str] = field(default_factory=list)
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    dependency_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    references: List[str] = field(default_factory=list)
    confidence: Optional[str] = None


@dataclass
class ScannerExecutionResult:
    """Outcome of running a single scanner adapter."""

    scanner: str
    status: str  # completed | failed | skipped
    version: Optional[str] = None
    findings: List[RawFinding] = field(default_factory=list)
    error: Optional[str] = None


def run_safe_subprocess(
    args: List[str],
    timeout_seconds: int = 120,
    cwd: Optional[Path] = None,
) -> subprocess.CompletedProcess[str]:
    """
    Execute a fixed-argument subprocess without shell=True.
    Never constructs commands from user-controlled strings.
    """
    return subprocess.run(
        args,
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        cwd=str(cwd) if cwd else None,
        check=False,
    )


class ScannerAdapter(ABC):
    """Base interface for all security scanner integrations."""

    name: str
    category: str
    executable: str

    def is_available(self) -> bool:
        """Return True if the scanner binary is available on PATH."""
        return shutil.which(self.executable) is not None

    def get_version(self) -> Optional[str]:
        """Return scanner version string if available."""
        exe = shutil.which(self.executable)
        if not exe:
            return None
        try:
            proc = run_safe_subprocess([exe, "--version"], timeout_seconds=10)
            if proc.returncode == 0 and proc.stdout.strip():
                return proc.stdout.strip().splitlines()[0][:80]
        except Exception:
            return None
        return None

    @abstractmethod
    def scan(
        self,
        target_dir: Path,
        intelligence_profile: Dict[str, Any],
        timeout_seconds: int = 120,
    ) -> ScannerExecutionResult:
        """Execute the scanner against an isolated read-only target directory."""
        raise NotImplementedError
