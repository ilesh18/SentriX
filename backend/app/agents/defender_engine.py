import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import httpx

from app.core.logging import get_logger

logger = get_logger(__name__)

CATEGORY_TO_ACTION: Dict[str, str] = {
    "Authentication abuse": "rate_limit",
    "Suspicious endpoint discovery": "endpoint_protection",
    "Abnormal request behaviour": "rate_limit",
    "Potential application misconfiguration": "security_headers",
    "Input validation anomalies": "rate_limit",
}


def _action_id(incident_id: str, action_type: str, endpoint: str) -> str:
    raw = f"{incident_id}|{action_type}|{endpoint}"
    return f"def-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:10]}"


def propose_defensive_actions(investigation_report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Generate structured, non-destructive defensive action proposals from Investigator output."""
    incidents = investigation_report.get("incidents", []) or []
    proposals: List[Dict[str, Any]] = []
    seen_keys = set()

    for inc in incidents:
        inc_id = inc.get("incident_id", "inc-unknown")
        category = inc.get("category", "Other suspicious activity")
        endpoints = inc.get("affected_endpoints", ["/"])
        endpoint = endpoints[0] if endpoints else "/"
        action_type = CATEGORY_TO_ACTION.get(category, "rate_limit")

        key = (action_type, endpoint)
        if key in seen_keys:
            continue
        seen_keys.add(key)

        now = datetime.now(timezone.utc)
        proposals.append(
            {
                "action_id": _action_id(inc_id, action_type, endpoint),
                "incident_id": inc_id,
                "target_endpoint": endpoint,
                "action_type": action_type,
                "reason": inc.get("root_cause", f"Mitigate {category}"),
                "supporting_evidence": inc.get("evidence_references", []),
                "expected_effect": f"Enforce {action_type} policy on {endpoint}",
                "potential_impact": "May throttle automated or repeated requests to this endpoint.",
                "expires_at": (now + timedelta(minutes=30)).isoformat(),
                "rollback_instructions": f"Remove {action_type} rule for {endpoint}",
                "status": "awaiting_approval",
                "verification_status": "PENDING",
                "proposed_at": now.isoformat(),
            }
        )
    return proposals


async def apply_and_verify_defence(
    action: Dict[str, Any],
    target_url: str,
    proxy_admin_url: Optional[str] = None,
    proxy_admin_token: Optional[str] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """
    Apply an approved defensive policy to an authorized local reverse proxy
    and verify its effect with controlled HTTP requests.
    Never claims success if no enforcement backend is available.
    """
    if not proxy_admin_url:
        logger.warning(
            "Defender enforcement skipped: Settings.proxy_admin_url (PROXY_ADMIN_URL) is not configured."
        )
        return {
            **action,
            "status": "failed",
            "verification_status": "FAILED",
            "error": "No authorized local reverse-proxy enforcement backend configured.",
            "applied_at": datetime.now(timezone.utc).isoformat(),
        }

    logger.info("Defender applying %s via proxy %s", action["action_type"], proxy_admin_url)
    client_kwargs: Dict[str, Any] = {"timeout": 5.0}
    if transport is not None:
        client_kwargs["transport"] = transport

    headers: Dict[str, str] = {}
    if proxy_admin_token:
        headers["Authorization"] = f"Bearer {proxy_admin_token}"

    async with httpx.AsyncClient(**client_kwargs) as client:
        try:
            apply_resp = await client.post(
                f"{proxy_admin_url.rstrip('/')}/policies",
                headers=headers,
                json={
                    "action_id": action["action_id"],
                    "endpoint": action["target_endpoint"],
                    "action_type": action["action_type"],
                    "expires_at": action["expires_at"],
                },
            )
            if apply_resp.status_code >= 400:
                return {
                    **action,
                    "status": "failed",
                    "verification_status": "FAILED",
                    "error": f"Enforcement backend returned HTTP {apply_resp.status_code}.",
                }
        except httpx.HTTPError as exc:
            logger.warning("Defender failed to reach proxy %s: %s", proxy_admin_url, exc)
            return {
                **action,
                "status": "failed",
                "verification_status": "FAILED",
                "error": f"Enforcement backend unreachable: {exc}",
            }

        # Controlled verification request(s)
        try:
            verify_url = f"{target_url.rstrip('/')}{action['target_endpoint']}"
            if action["action_type"] == "rate_limit":
                seq: List[int] = []
                for _ in range(4):
                    r = await client.get(verify_url)
                    seq.append(r.status_code)
                    if r.status_code == 429:
                        break
                verified = 429 in seq
                return {
                    **action,
                    "status": "applied",
                    "verification_status": "APPLIED_AND_VERIFIED" if verified else "APPLIED_BUT_UNVERIFIED",
                    "verification_http_status": 429 if verified else seq[-1],
                    "verification_sequence": seq,
                    "applied_at": datetime.now(timezone.utc).isoformat(),
                }

            verify_resp = await client.get(verify_url)
            verified = verify_resp.status_code in (403, 429) or (
                action["action_type"] == "security_headers"
                and "x-frame-options" in {k.lower() for k in verify_resp.headers.keys()}
            )
            return {
                **action,
                "status": "applied",
                "verification_status": "APPLIED_AND_VERIFIED" if verified else "APPLIED_BUT_UNVERIFIED",
                "verification_http_status": verify_resp.status_code,
                "applied_at": datetime.now(timezone.utc).isoformat(),
            }
        except httpx.HTTPError as exc:
            logger.warning("Defender failed to reach proxy %s: %s", proxy_admin_url, exc)
            return {
                **action,
                "status": "applied",
                "verification_status": "APPLIED_BUT_UNVERIFIED",
                "error": f"Verification request failed: {exc}",
                "applied_at": datetime.now(timezone.utc).isoformat(),
            }


async def rollback_defence(
    action: Dict[str, Any],
    proxy_admin_url: Optional[str] = None,
    proxy_admin_token: Optional[str] = None,
    transport: Optional[httpx.AsyncBaseTransport] = None,
) -> Dict[str, Any]:
    """Roll back a previously applied defensive policy."""
    if proxy_admin_url:
        logger.info("Defender rolling back %s via proxy %s", action["action_type"], proxy_admin_url)
        client_kwargs: Dict[str, Any] = {"timeout": 5.0}
        if transport is not None:
            client_kwargs["transport"] = transport
        headers: Dict[str, str] = {}
        if proxy_admin_token:
            headers["Authorization"] = f"Bearer {proxy_admin_token}"
        async with httpx.AsyncClient(**client_kwargs) as client:
            try:
                await client.delete(
                    f"{proxy_admin_url.rstrip('/')}/policies/{action['action_id']}",
                    headers=headers,
                )
            except httpx.HTTPError:
                pass

    return {
        **action,
        "status": "rolled_back",
        "verification_status": "ROLLED_BACK",
        "rolled_back_at": datetime.now(timezone.utc).isoformat(),
    }
