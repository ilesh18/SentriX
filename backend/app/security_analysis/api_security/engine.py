import hashlib
import uuid
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.agents.recon_engine import ReconValidationError, validate_recon_target
from app.security_analysis.api_security.models import (
    ApiEndpointInfo,
    ApiSecurityFinding,
    ApiSecurityScanResponse,
)
from app.security_analysis.api_security.openapi_analyzer import analyze_openapi_spec

_API_SCANS: Dict[str, ApiSecurityScanResponse] = {}


def get_api_security_scan(scan_id: str) -> Optional[ApiSecurityScanResponse]:
    return _API_SCANS.get(scan_id)


def cancel_api_security_scan(scan_id: str) -> Optional[ApiSecurityScanResponse]:
    scan = _API_SCANS.get(scan_id)
    if scan and scan.status == "running":
        scan.status = "cancelled"
        scan.completed_at = datetime.now(timezone.utc)
    return scan


async def run_api_security_scan(
    target_url: str,
    authorized: bool,
    timeout_seconds: float = 5.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> ApiSecurityScanResponse:
    """
    Discover API specifications and perform safe, non-destructive
    configuration, header, CORS, and OWASP API Top 10 checks.
    """
    clean_url = validate_recon_target(target_url, authorized)
    scan_id = f"apiscan-{uuid.uuid4().hex[:10]}"
    started_at = datetime.now(timezone.utc)

    endpoints: List[ApiEndpointInfo] = []
    findings: List[ApiSecurityFinding] = []
    errors: List[str] = []
    openapi_version: Optional[str] = None

    client_kwargs: Dict[str, Any] = {
        "timeout": timeout_seconds,
        "follow_redirects": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        # 1. Attempt OpenAPI / Swagger discovery
        for spec_path in ("/openapi.json", "/swagger.json"):
            try:
                resp = await client.get(f"{clean_url}{spec_path}")
                if resp.status_code == 200:
                    spec = resp.json()
                    openapi_version, spec_eps, spec_findings = analyze_openapi_spec(spec, scan_id)
                    endpoints.extend(spec_eps)
                    findings.extend(spec_findings)
                    break
            except Exception as exc:
                errors.append(f"OpenAPI probe {spec_path} failed: {exc}")

        # 2. Safe CORS & Security Header inspection on root
        try:
            root_resp = await client.get(
                f"{clean_url}/",
                headers={"Origin": "https://untrusted.example.com"},
            )
            hdrs = {k.lower(): v for k, v in root_resp.headers.items()}
            acao = hdrs.get("access-control-allow-origin", "")
            if acao == "*" or "untrusted.example.com" in acao:
                findings.append(
                    ApiSecurityFinding(
                        finding_id=f"api-{hashlib.sha256(b'cors-wildcard').hexdigest()[:10]}",
                        rule_id="api-permissive-cors",
                        title="Permissive CORS Configuration",
                        description="API returned wildcard or reflected untrusted Access-Control-Allow-Origin.",
                        category="Configuration",
                        severity="Medium",
                        confidence="High",
                        endpoint="/",
                        method="GET",
                        evidence=f"Access-Control-Allow-Origin: {acao}",
                        detection_method="http_probe",
                        owasp_api_category="API8: Security Misconfiguration",
                        cwe_id="CWE-942",
                        remediation="Restrict CORS origins to explicitly trusted frontend domains.",
                        validation_status="DETECTED",
                        scan_id=scan_id,
                        timestamp=datetime.now(timezone.utc),
                    )
                )
        except httpx.HTTPError as exc:
            errors.append(f"Root probe failed: {exc}")

    unauth_count = sum(1 for e in endpoints if not e.auth_required)
    owasp_dist = Counter(f.owasp_api_category for f in findings if f.owasp_api_category)
    sev_dist = Counter(f.severity for f in findings)

    scan = ApiSecurityScanResponse(
        scan_id=scan_id,
        target_url=clean_url,
        status="completed",
        openapi_version=openapi_version,
        total_endpoints=len(endpoints),
        unauthenticated_endpoints=unauth_count,
        total_findings=len(findings),
        owasp_distribution=dict(owasp_dist),
        severity_breakdown=dict(sev_dist),
        endpoints=endpoints,
        findings=findings,
        errors=errors,
        started_at=started_at,
        completed_at=datetime.now(timezone.utc),
    )
    _API_SCANS[scan_id] = scan
    return scan
