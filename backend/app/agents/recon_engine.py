import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import parse_qs, urljoin, urlparse

import httpx

from app.core.config import Settings
from app.integrations.groq_service import GroqService
from app.services.telemetry import record_telemetry_event

ALLOWED_HOSTS: Set[str] = {"127.0.0.1", "localhost", "target", "reverse-proxy"}
BLOCKED_METADATA_HOSTS: Set[str] = {"169.254.169.254", "metadata.google.internal"}
COMMON_PATHS: List[str] = [
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/openapi.json",
    "/swagger.json",
    "/health",
    "/api/health",
    "/login",
]
SECURITY_HEADERS: Tuple[str, ...] = (
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


class ReconValidationError(Exception):
    """Raised when target URL fails authorization or SSRF validation."""


def validate_recon_target(target_url: str, authorized: bool) -> str:
    """Validate that the target URL is explicitly authorized and local/lab-scoped."""
    if not authorized:
        raise ReconValidationError("Target reconnaissance requires explicit authorization.")

    parsed = urlparse(target_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ReconValidationError("Target URL must be a valid http:// or https:// URL.")

    hostname = (parsed.hostname or "").lower()
    if hostname in BLOCKED_METADATA_HOSTS:
        raise ReconValidationError("Access to cloud metadata endpoints is strictly prohibited.")

    if hostname not in ALLOWED_HOSTS:
        raise ReconValidationError(
            f"Target host '{hostname}' is not in the authorized local/lab allowlist."
        )

    return target_url.strip().rstrip("/")


def _extract_links_and_forms(html: str, base_url: str) -> Tuple[List[str], List[Dict[str, str]]]:
    links: List[str] = []
    forms: List[Dict[str, str]] = []

    for match in re.findall(r'href=["\']([^"\']+)["\']', html, flags=re.IGNORECASE):
        links.append(urljoin(base_url + "/", match))

    for match in re.findall(r'<form[^>]*action=["\']([^"\']*)["\'][^>]*>', html, flags=re.IGNORECASE):
        forms.append({"action": urljoin(base_url + "/", match or "/"), "method": "POST"})

    return links, forms


def _extract_robots_paths(text: str) -> List[str]:
    paths: List[str] = []
    for line in text.splitlines():
        line = line.strip()
        if line.lower().startswith(("allow:", "disallow:")):
            val = line.split(":", 1)[1].strip()
            if val and val.startswith("/"):
                paths.append(val)
    return paths


def _extract_sitemap_urls(xml_text: str) -> List[str]:
    return re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", xml_text, flags=re.IGNORECASE)


def _fingerprint_technologies(headers: Dict[str, str], body: str) -> List[Dict[str, Any]]:
    techs: List[Dict[str, Any]] = []
    lowered_headers = {k.lower(): v for k, v in headers.items()}

    if "server" in lowered_headers:
        techs.append(
            {"name": lowered_headers["server"], "category": "web_server", "confidence": "High"}
        )
    if "x-powered-by" in lowered_headers:
        techs.append(
            {"name": lowered_headers["x-powered-by"], "category": "framework", "confidence": "High"}
        )

    body_lower = body.lower()
    if "react" in body_lower or "__next" in body_lower:
        techs.append({"name": "React / Next.js", "category": "frontend", "confidence": "Medium"})
    if "fastapi" in body_lower or "swagger-ui" in body_lower:
        techs.append({"name": "FastAPI / OpenAPI", "category": "backend", "confidence": "Medium"})

    return techs


async def run_real_reconnaissance(
    target_url: str,
    authorized: bool,
    settings: Settings,
    max_requests: int = 20,
    timeout_seconds: float = 5.0,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """
    Execute real, non-destructive HTTP reconnaissance against an authorized local target.
    """
    clean_url = validate_recon_target(target_url, authorized)
    base_parsed = urlparse(clean_url)

    discovered_endpoints: Dict[str, Dict[str, Any]] = {}
    technologies: List[Dict[str, Any]] = []
    security_headers_observed: Dict[str, Optional[str]] = {}
    forms_discovered: List[Dict[str, str]] = []
    errors: List[str] = []
    requests_made = 0
    target_available = False

    queue: List[Tuple[str, str]] = [(urljoin(clean_url + "/", p.lstrip("/")), "common_path") for p in COMMON_PATHS]
    visited: Set[str] = set()

    client_kwargs: Dict[str, Any] = {
        "timeout": timeout_seconds,
        "follow_redirects": False,
    }
    if transport is not None:
        client_kwargs["transport"] = transport

    async with httpx.AsyncClient(**client_kwargs) as client:
        while queue and requests_made < max_requests:
            url, source = queue.pop(0)
            if url in visited:
                continue

            parsed = urlparse(url)
            if (parsed.hostname or "").lower() != (base_parsed.hostname or "").lower():
                continue

            visited.add(url)
            requests_made += 1

            try:
                resp = await client.get(url)
                target_available = True
                record_telemetry_event("GET", parsed.path or "/", resp.status_code, suspicious=False)

                # Handle redirects strictly within authorized host
                if resp.status_code in (301, 302, 303, 307, 308):
                    loc = resp.headers.get("location", "")
                    redir_url = urljoin(url, loc)
                    redir_host = (urlparse(redir_url).hostname or "").lower()
                    if redir_host == (base_parsed.hostname or "").lower():
                        queue.append((redir_url, "redirect"))
                    else:
                        errors.append(f"Blocked external redirect to '{redir_host}'.")

                path_key = parsed.path or "/"
                query_params = list(parse_qs(parsed.query).keys())
                is_auth = any(k in path_key.lower() for k in ("login", "auth", "token", "session"))
                is_api = path_key.startswith("/api") or "openapi" in path_key.lower()

                if resp.status_code < 404:
                    discovered_endpoints[path_key] = {
                        "path": path_key,
                        "method": "GET",
                        "status_code": resp.status_code,
                        "query_params": query_params,
                        "is_auth_route": is_auth,
                        "is_api_route": is_api,
                        "discovery_source": source,
                        "confidence": 0.95 if resp.status_code < 400 else 0.7,
                    }

                if path_key == "/":
                    for h in SECURITY_HEADERS:
                        security_headers_observed[h] = resp.headers.get(h)
                    technologies.extend(_fingerprint_technologies(dict(resp.headers), resp.text))

                content_type = resp.headers.get("content-type", "").lower()
                if "text/html" in content_type and resp.status_code == 200:
                    links, forms = _extract_links_and_forms(resp.text, clean_url)
                    forms_discovered.extend(forms)
                    for link in links:
                        queue.append((link, "html_link"))
                elif path_key == "/robots.txt" and resp.status_code == 200:
                    for rp in _extract_robots_paths(resp.text):
                        queue.append((urljoin(clean_url + "/", rp.lstrip("/")), "robots_txt"))
                elif path_key == "/sitemap.xml" and resp.status_code == 200:
                    for sm in _extract_sitemap_urls(resp.text):
                        queue.append((sm, "sitemap_xml"))

            except httpx.TimeoutException:
                errors.append(f"Timeout requesting {url}")
            except httpx.HTTPError as exc:
                errors.append(f"HTTP error requesting {url}: {exc}")

    # Deduplicate technologies
    unique_techs = list({(t["name"], t["category"]): t for t in technologies}.values())

    attack_surface = {
        "target_url": clean_url,
        "target_available": target_available,
        "requests_made": requests_made,
        "endpoints": list(discovered_endpoints.values()),
        "forms": forms_discovered,
        "technologies": unique_techs,
        "security_headers": security_headers_observed,
        "errors": errors,
        "collected_at": datetime.now(timezone.utc).isoformat(),
    }

    # Groq intelligence analysis (never fabricates endpoints; preserves collected data if unavailable)
    groq_analysis: Dict[str, Any]
    try:
        groq = GroqService(settings)
        groq_analysis = await groq.complete_json(
            "recon",
            "You are SENTRIX Recon Agent. Analyze the provided real attack surface observations. Return JSON with keys: summary, priority_endpoints (list), recommended_checks (list).",
            f"Observed attack surface: {attack_surface}",
        )
        groq_analysis["ai_available"] = True
    except Exception as exc:
        groq_analysis = {
            "ai_available": False,
            "summary": "AI analysis unavailable; raw technical reconnaissance preserved.",
            "error": str(exc),
        }

    return {
        "target_url": clean_url,
        "target_available": target_available,
        "endpoints": list(discovered_endpoints.values()),
        "technologies": unique_techs,
        "attack_surface": attack_surface,
        "groq_analysis": groq_analysis,
        "errors": errors,
    }
