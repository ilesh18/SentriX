import hashlib
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

from app.agents.recon_engine import ReconValidationError, validate_recon_target
from app.core.config import Settings
from app.integrations.groq_service import GroqService
from app.services.telemetry import record_telemetry_event

REQUIRED_SECURITY_HEADERS = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


def _finding_id(rule: str, endpoint: str, method: str) -> str:
    raw = f"{rule}|{endpoint}|{method}"
    return f"atk-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:12]}"


def _add_finding(
    findings_map: Dict[str, Dict[str, Any]],
    *,
    rule: str,
    title: str,
    description: str,
    severity: str,
    confidence: str,
    endpoint: str,
    method: str,
    evidence: str,
    status_code: Optional[int],
    validation_status: str,
    remediation: str,
) -> str:
    fid = _finding_id(rule, endpoint, method)
    if fid not in findings_map:
        findings_map[fid] = {
            "finding_id": fid,
            "title": title,
            "description": description,
            "severity": severity,
            "confidence": confidence,
            "endpoint": endpoint,
            "method": method,
            "evidence": evidence,
            "response_status": status_code,
            "detected_at": datetime.now(timezone.utc).isoformat(),
            "validation_status": validation_status,
            "detection_source": "attack_agent",
            "remediation": remediation,
        }
    return fid


async def run_real_attack_validation(
    target_url: str,
    authorized: bool,
    recon_report: Dict[str, Any],
    settings: Settings,
    max_requests: int = 25,
    timeout_seconds: float = 5.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """
    Execute controlled, non-destructive security validation checks against
    endpoints discovered by the Recon Agent.
    """
    start_time = time.monotonic()
    clean_url = validate_recon_target(target_url, authorized)
    endpoints = recon_report.get("endpoints", []) or []

    findings_map: Dict[str, Dict[str, Any]] = {}
    tests_executed = 0
    endpoints_tested = set()
    errors: List[str] = []

    client_kwargs: Dict[str, Any] = {
        "timeout": timeout_seconds,
        "follow_redirects": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        for ep in endpoints:
            if tests_executed >= max_requests:
                break

            path = ep.get("path", "/")
            full_url = urljoin(clean_url + "/", path.lstrip("/"))
            endpoints_tested.add(path)

            # 1. Security Headers & Information Disclosure (GET)
            try:
                tests_executed += 1
                resp = await client.get(full_url)
                headers_lower = {k.lower(): v for k, v in resp.headers.items()}
                record_telemetry_event("GET", path, resp.status_code, suspicious=False)

                if path == "/":
                    missing = [h for h in REQUIRED_SECURITY_HEADERS if h not in headers_lower]
                    if missing:
                        _add_finding(
                            findings_map,
                            rule="missing_security_headers",
                            title="Missing Recommended Security Headers",
                            description=f"Response is missing: {', '.join(missing)}.",
                            severity="Low",
                            confidence="High",
                            endpoint=path,
                            method="GET",
                            evidence=f"Missing headers on HTTP {resp.status_code}: {', '.join(missing)}",
                            status_code=resp.status_code,
                            validation_status="Confirmed",
                            remediation="Configure standard security headers (CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy).",
                        )

                    if "server" in headers_lower or "x-powered-by" in headers_lower:
                        disclosed = {
                            k: headers_lower[k]
                            for k in ("server", "x-powered-by")
                            if k in headers_lower
                        }
                        _add_finding(
                            findings_map,
                            rule="server_banner_disclosure",
                            title="Server / Framework Version Disclosure",
                            description="HTTP response headers expose server or framework details.",
                            severity="Informational",
                            confidence="High",
                            endpoint=path,
                            method="GET",
                            evidence=f"Headers observed: {disclosed}",
                            status_code=resp.status_code,
                            validation_status="Confirmed",
                            remediation="Suppress or generalize Server and X-Powered-By headers.",
                        )

                if "openapi" in path.lower() or "swagger" in path.lower():
                    if resp.status_code == 200:
                        _add_finding(
                            findings_map,
                            rule="exposed_api_docs",
                            title="Publicly Accessible API Documentation",
                            description="OpenAPI/Swagger specification is accessible without authentication.",
                            severity="Informational",
                            confidence="High",
                            endpoint=path,
                            method="GET",
                            evidence=f"GET {path} returned HTTP 200",
                            status_code=resp.status_code,
                            validation_status="Confirmed",
                            remediation="Restrict API documentation endpoints in production environments.",
                        )

                # Authentication surface inspection (no credential submission)
                if ep.get("is_auth_route") and resp.status_code == 200:
                    _add_finding(
                        findings_map,
                        rule="auth_surface_exposed",
                        title="Authentication Endpoint Identified",
                        description="Authentication endpoint is reachable; verify rate limiting and brute-force protections.",
                        severity="Informational",
                        confidence="High",
                        endpoint=path,
                        method="GET",
                        evidence=f"GET {path} returned HTTP {resp.status_code}",
                        status_code=resp.status_code,
                        validation_status="Confirmed",
                        remediation="Ensure rate limiting, account lockout, and MFA where appropriate.",
                    )

            except httpx.TimeoutException:
                errors.append(f"Timeout testing GET {path}")
            except httpx.HTTPError as exc:
                errors.append(f"HTTP error testing GET {path}: {exc}")

            # 2. HTTP Method Validation (OPTIONS)
            if tests_executed < max_requests:
                try:
                    tests_executed += 1
                    opt_resp = await client.options(full_url)
                    record_telemetry_event("OPTIONS", path, opt_resp.status_code, suspicious=False)
                    allow_hdr = opt_resp.headers.get("allow", "")
                    if "TRACE" in allow_hdr.upper() or "DELETE" in allow_hdr.upper():
                        _add_finding(
                            findings_map,
                            rule="permissive_http_methods",
                            title="Potentially Unnecessary HTTP Methods Allowed",
                            description=f"OPTIONS advertised methods: {allow_hdr}",
                            severity="Medium",
                            confidence="Medium",
                            endpoint=path,
                            method="OPTIONS",
                            evidence=f"Allow: {allow_hdr}",
                            status_code=opt_resp.status_code,
                            validation_status="Suspected",
                            remediation="Disable unnecessary HTTP methods such as TRACE or unauthenticated DELETE.",
                        )
                except httpx.HTTPError:
                    pass

            # 3. Harmless Input Validation Probe
            if ep.get("query_params") and tests_executed < max_requests:
                try:
                    tests_executed += 1
                    probe_token = "sentrix_probe_check"
                    probe_resp = await client.get(full_url, params={ep["query_params"][0]: probe_token})
                    record_telemetry_event("GET", f"{path}?{ep['query_params'][0]}=...", probe_resp.status_code, suspicious=True)
                    if probe_token in probe_resp.text:
                        _add_finding(
                            findings_map,
                            rule="reflected_input_observed",
                            title="Unescaped Input Reflection Observed",
                            description="Harmless probe parameter was reflected in the HTTP response body.",
                            severity="Medium",
                            confidence="Medium",
                            endpoint=path,
                            method="GET",
                            evidence=f"Probe token '{probe_token}' reflected in HTTP {probe_resp.status_code} response",
                            status_code=probe_resp.status_code,
                            validation_status="Suspected",
                            remediation="Apply context-aware output encoding and strict input validation.",
                        )
                except httpx.HTTPError:
                    pass

    findings = list(findings_map.values())
    duration_ms = round((time.monotonic() - start_time) * 1000, 1)

    groq_summary: Dict[str, Any]
    try:
        groq = GroqService(settings)
        groq_summary = await groq.complete_json(
            "attack",
            "You are SENTRIX Attack Agent. Summarize the verified validation findings without inventing any evidence. Return JSON with keys: summary, top_risks (list).",
            f"Verified findings: {findings}",
        )
        groq_summary["ai_available"] = True
    except Exception as exc:
        groq_summary = {
            "ai_available": False,
            "summary": "AI analysis unavailable; deterministic validation findings preserved.",
            "error": str(exc),
        }

    return {
        "tests_executed": tests_executed,
        "endpoints_tested": len(endpoints_tested),
        "duration_ms": duration_ms,
        "findings": findings,
        "groq_summary": groq_summary,
        "errors": errors,
    }
