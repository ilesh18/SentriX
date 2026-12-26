import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.security_analysis.api_security.models import ApiEndpointInfo, ApiSecurityFinding

HTTP_METHODS = {"get", "post", "put", "delete", "patch", "options", "head"}
SENSITIVE_ADMIN_HINTS = ("/admin", "/internal", "/debug", "/config", "/users")


def _fid(rule_id: str, endpoint: str, method: str) -> str:
    return f"api-{hashlib.sha256(f'{rule_id}|{endpoint}|{method}'.encode('utf-8')).hexdigest()[:10]}"


def analyze_openapi_spec(
    spec: Dict[str, Any],
    scan_id: str,
) -> Tuple[Optional[str], List[ApiEndpointInfo], List[ApiSecurityFinding]]:
    """
    Parse OpenAPI 3.x or Swagger 2.0 specifications and identify
    endpoint inventory, authentication coverage, and OWASP API Top 10 risks.
    """
    version = spec.get("openapi") or spec.get("swagger")
    global_security = spec.get("security") or []
    endpoints: List[ApiEndpointInfo] = []
    findings: List[ApiSecurityFinding] = []
    now = datetime.now(timezone.utc)

    paths = spec.get("paths") or {}
    if not isinstance(paths, dict):
        return version, endpoints, findings

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue
        for method_lower, op in path_item.items():
            if method_lower.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            method = method_lower.upper()
            op_security = op.get("security")
            effective_sec = op_security if op_security is not None else global_security
            auth_required = bool(effective_sec)
            schemes = [
                list(s.keys())[0]
                for s in (effective_sec or [])
                if isinstance(s, dict) and s
            ]

            params = [
                str(p.get("name"))
                for p in (op.get("parameters") or [])
                if isinstance(p, dict) and p.get("name")
            ]

            endpoints.append(
                ApiEndpointInfo(
                    path=str(path),
                    method=method,
                    parameters=params,
                    auth_required=auth_required,
                    security_schemes=schemes,
                    source="openapi",
                )
            )

            # API2: Missing authentication on non-health/non-login endpoints
            lowered_path = str(path).lower()
            if not auth_required and not any(
                h in lowered_path for h in ("/health", "/login", "/openapi", "/docs")
            ):
                is_admin = any(h in lowered_path for h in SENSITIVE_ADMIN_HINTS)
                findings.append(
                    ApiSecurityFinding(
                        finding_id=_fid(
                            "api-missing-auth", str(path), method
                        ),
                        rule_id="api-missing-auth",
                        title="Endpoint Lacks Declared Authentication",
                        description=f"{method} {path} has no security scheme declared in the API specification.",
                        category="Authorization" if is_admin else "Authentication",
                        severity="High" if is_admin else "Medium",
                        confidence="Medium",
                        endpoint=str(path),
                        method=method,
                        evidence=f"OpenAPI operation {method} {path} has empty security requirement",
                        detection_method="openapi_spec",
                        owasp_api_category=(
                            "API5: Broken Function Level Authorization"
                            if is_admin
                            else "API2: Broken Authentication"
                        ),
                        cwe_id="CWE-306",
                        remediation="Enforce authentication and role-based access control on this endpoint.",
                        validation_status="SUSPECTED",
                        scan_id=scan_id,
                        timestamp=now,
                    )
                )

            # API1: Potential BOLA/IDOR when path contains resource ID parameter
            if "{" in str(path) and "}" in str(path):
                findings.append(
                    ApiSecurityFinding(
                        finding_id=_fid("api-bola-candidate", str(path), method),
                        rule_id="api-bola-candidate",
                        title="Object-Level Authorization Review Recommended (BOLA/IDOR)",
                        description=f"{method} {path} accepts an object identifier parameter; verify object ownership checks.",
                        category="Authorization",
                        severity="Medium",
                        confidence="Low",
                        endpoint=str(path),
                        method=method,
                        parameter=params[0] if params else None,
                        evidence=f"Path parameter detected in {path}",
                        detection_method="openapi_spec",
                        owasp_api_category="API1: Broken Object Level Authorization",
                        cwe_id="CWE-639",
                        remediation="Verify object-level ownership on every request using server-side session identity.",
                        validation_status="INCONCLUSIVE",
                        scan_id=scan_id,
                        timestamp=now,
                    )
                )

    return str(version) if version else None, endpoints, findings
