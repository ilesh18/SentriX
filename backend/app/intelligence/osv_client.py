from typing import Any, Dict, List, Optional

from app.intelligence.base import request_json_with_retry

ECOSYSTEM_BY_MANIFEST: Dict[str, str] = {
    "package.json": "npm",
    "package-lock.json": "npm",
    "yarn.lock": "npm",
    "pnpm-lock.yaml": "npm",
    "requirements.txt": "PyPI",
    "pyproject.toml": "PyPI",
    "pipfile": "PyPI",
    "poetry.lock": "PyPI",
    "pom.xml": "Maven",
    "build.gradle": "Maven",
    "go.mod": "Go",
    "cargo.toml": "crates.io",
    "cargo.lock": "crates.io",
    "gemfile": "RubyGems",
    "gemfile.lock": "RubyGems",
    "composer.json": "Packagist",
    "composer.lock": "Packagist",
}


def infer_osv_ecosystem(file_path: Optional[str]) -> Optional[str]:
    """Infer OSV ecosystem strictly from known manifest filenames. Never guess."""
    if not file_path:
        return None
    filename = file_path.replace("\\", "/").split("/")[-1].lower()
    return ECOSYSTEM_BY_MANIFEST.get(filename)


def parse_osv_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize a single OSV vulnerability object."""
    affected_versions: List[str] = []
    fixed_versions: List[str] = []

    for aff in vuln.get("affected", []) or []:
        for v in aff.get("versions", []) or []:
            affected_versions.append(str(v))
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed_versions.append(str(ev["fixed"]))

    references = [
        str(r["url"])
        for r in (vuln.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ]

    return {
        "vulnerability_id": vuln.get("id", "OSV-UNKNOWN"),
        "aliases": [str(a) for a in (vuln.get("aliases") or [])],
        "description": vuln.get("summary") or vuln.get("details") or "",
        "severity": (vuln.get("database_specific") or {}).get("severity"),
        "affected_versions": affected_versions[:25],
        "fixed_versions": sorted(set(fixed_versions)),
        "published_at": vuln.get("published"),
        "modified_at": vuln.get("modified"),
        "references": references[:10],
        "source_url": f"https://osv.dev/vulnerability/{vuln.get('id', '')}",
    }


class OsvClient:
    """Client for the OSV.dev REST API."""

    def __init__(self, base_url: str = "https://api.osv.dev/v1"):
        self.base_url = base_url.rstrip("/")

    async def query_package(
        self,
        package_name: str,
        version: str,
        ecosystem: str,
    ) -> List[Dict[str, Any]]:
        """Query OSV for vulnerabilities affecting a specific package version."""
        payload = {
            "version": version,
            "package": {"name": package_name, "ecosystem": ecosystem},
        }
        data = await request_json_with_retry(
            "POST",
            f"{self.base_url}/query",
            provider="osv",
            json_body=payload,
        )
        return [parse_osv_vulnerability(v) for v in (data.get("vulns") or [])]

    async def query_batch(
        self,
        queries: List[Dict[str, Any]],
    ) -> List[List[Dict[str, Any]]]:
        """Execute a batch query against OSV /querybatch."""
        if not queries:
            return []
        data = await request_json_with_retry(
            "POST",
            f"{self.base_url}/querybatch",
            provider="osv",
            json_body={"queries": queries},
        )
        results: List[List[Dict[str, Any]]] = []
        for entry in data.get("results", []) or []:
            vulns = entry.get("vulns") or []
            results.append([parse_osv_vulnerability(v) for v in vulns])
        return results
