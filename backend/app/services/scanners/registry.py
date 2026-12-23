from typing import Dict, List

from app.schemas.scan import ScannerInfoResponse
from app.services.scanners.base import ScannerAdapter
from app.services.scanners.gitleaks_adapter import GitleaksAdapter
from app.services.scanners.semgrep_adapter import SemgrepAdapter
from app.services.scanners.trivy_adapter import TrivyAdapter

SCANNER_ADAPTERS: Dict[str, ScannerAdapter] = {
    "semgrep": SemgrepAdapter(),
    "gitleaks": GitleaksAdapter(),
    "trivy": TrivyAdapter(),
}


def list_scanners_info() -> List[ScannerInfoResponse]:
    """Return availability and version metadata for all registered scanners."""
    items: List[ScannerInfoResponse] = []
    for name, adapter in SCANNER_ADAPTERS.items():
        available = adapter.is_available()
        version = adapter.get_version() if available else None
        items.append(
            ScannerInfoResponse(
                name=name,
                category=adapter.category,
                available=available,
                version=version,
                execution_mode="subprocess_isolated",
            )
        )
    items.append(
        ScannerInfoResponse(
            name="zap",
            category="dast",
            available=False,
            version=None,
            execution_mode="opt_in_api",
        )
    )
    return items
