import re
from typing import Any, Dict, List, Optional

from app.intelligence.base import ProviderError, request_json_with_retry

CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def parse_nvd_cve(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Parse an NVD CVE API v2.0 response into a normalized intelligence dict."""
    vulns = payload.get("vulnerabilities") or []
    if not vulns:
        return None

    cve = vulns[0].get("cve") or {}
    cve_id = cve.get("id")
    if not cve_id:
        return None

    descriptions = cve.get("descriptions") or []
    en_desc = next(
        (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
        descriptions[0].get("value", "") if descriptions else "",
    )

    cvss_score: Optional[float] = None
    cvss_version: Optional[str] = None
    severity: Optional[str] = None

    metrics = cve.get("metrics") or {}
    for key, ver in (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        metric_list = metrics.get(key) or []
        if metric_list:
            cvss_data = metric_list[0].get("cvssData") or {}
            cvss_score = cvss_data.get("baseScore")
            cvss_version = cvss_data.get("version") or ver
            severity = cvss_data.get("baseSeverity") or metric_list[0].get("baseSeverity")
            break

    cwe_ids: List[str] = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            val = desc.get("value", "")
            if val.startswith("CWE-"):
                cwe_ids.append(val)

    references = [
        str(r["url"])
        for r in (cve.get("references") or [])
        if isinstance(r, dict) and r.get("url")
    ]

    return {
        "vulnerability_id": cve_id,
        "aliases": [],
        "description": en_desc,
        "severity": severity,
        "cvss_score": cvss_score,
        "cvss_version": cvss_version,
        "cwe_ids": sorted(set(cwe_ids)),
        "affected_versions": [],
        "fixed_versions": [],
        "published_at": cve.get("published"),
        "modified_at": cve.get("lastModified"),
        "references": references[:10],
        "source_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


class NvdClient:
    """Client for the NIST National Vulnerability Database (NVD) CVE API v2.0."""

    def __init__(
        self,
        base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0",
        api_key: str = "",
    ):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()

    async def lookup_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Lookup a single CVE identifier in NVD."""
        clean_id = cve_id.strip().upper()
        if not CVE_PATTERN.match(clean_id):
            raise ProviderError("nvd", f"Invalid CVE identifier: {cve_id}", 400)

        headers: Dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        data = await request_json_with_retry(
            "GET",
            self.base_url,
            provider="nvd",
            params={"cveId": clean_id},
            headers=headers or None,
        )
        return parse_nvd_cve(data)
