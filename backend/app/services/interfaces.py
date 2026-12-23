from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict


class RepositoryAnalysisService(ABC):
    """Placeholder interface for future AST/architecture repository analysis."""

    @abstractmethod
    async def analyze_repository(self, staging_path: Path) -> Dict[str, Any]:
        """Analyze an untrusted repository in an isolated staging directory."""
        raise NotImplementedError("Repository analysis is not yet implemented.")


class VulnerabilityScannerService(ABC):
    """Placeholder interface for future static/dynamic vulnerability scanning."""

    @abstractmethod
    async def run_scan(self, project_id: str, staging_path: Path) -> Dict[str, Any]:
        """Execute vulnerability detection against staged source code."""
        raise NotImplementedError("Vulnerability scanning is not yet implemented.")


class AgentOrchestratorService(ABC):
    """Placeholder interface for future LangGraph multi-agent orchestration."""

    @abstractmethod
    async def orchestrate_assessment(self, scan_id: str) -> None:
        """Coordinate autonomous security agents for a given scan."""
        raise NotImplementedError("Agent orchestration is not yet implemented.")


class SecurityReportGeneratorService(ABC):
    """Placeholder interface for future security report generation."""

    @abstractmethod
    async def generate_report(self, scan_id: str) -> bytes:
        """Generate a structured security engineering report."""
        raise NotImplementedError("Security report generation is not yet implemented.")
