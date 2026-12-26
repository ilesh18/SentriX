import hashlib
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List

from app.core.config import Settings
from app.integrations.groq_service import GroqService

AUTH_ROUTE_KEYWORDS = ("/login", "/auth", "/token", "/session")
SENSITIVE_PATHS = ("/admin", "/.env", "/config", "/debug", "/phpinfo")
UNEXPECTED_METHODS = {"TRACE", "DELETE", "CONNECT"}
SUSPICIOUS_INPUT_PATTERNS = ("sentrix_probe", "<script", "../", "union select", "%3c")


def _alert_id(rule: str, endpoint: str) -> str:
    return f"alt-{hashlib.sha256(f'{rule}|{endpoint}'.encode('utf-8')).hexdigest()[:12]}"


def _add_alert(
    alerts_map: Dict[str, Dict[str, Any]],
    *,
    rule: str,
    title: str,
    description: str,
    severity: str,
    confidence: float,
    endpoint: str,
    event_ids: List[str],
) -> None:
    aid = _alert_id(rule, endpoint)
    if aid not in alerts_map:
        alerts_map[aid] = {
            "alert_id": aid,
            "title": title,
            "description": description,
            "severity": severity,
            "confidence": confidence,
            "detection_rule": rule,
            "endpoint": endpoint,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "related_event_ids": event_ids[:20],
            "status": "open",
        }


async def run_sentinel_detection(
    telemetry_events: List[Dict[str, Any]],
    settings: Settings,
) -> Dict[str, Any]:
    """
    Independently analyze observable target telemetry events.
    Never consumes Attack Agent private findings.
    """
    alerts_map: Dict[str, Dict[str, Any]] = {}
    if not telemetry_events:
        return {
            "total_events": 0,
            "suspicious_events": 0,
            "alerts": [],
            "groq_summary": {
                "ai_available": False,
                "summary": "No telemetry events observed.",
            },
        }

    auth_failures: Dict[str, List[str]] = defaultdict(list)
    endpoint_counts: Counter[str] = Counter()
    endpoint_events: Dict[str, List[str]] = defaultdict(list)
    server_errors: Dict[str, List[str]] = defaultdict(list)
    suspicious_count = 0

    for ev in telemetry_events:
        eid = ev.get("event_id", "unknown")
        path = str(ev.get("path", "/"))
        base_path = path.split("?", 1)[0]
        method = str(ev.get("method", "GET")).upper()
        status_code = int(ev.get("status_code", 200))

        endpoint_counts[base_path] += 1
        endpoint_events[base_path].append(eid)

        if ev.get("suspicious"):
            suspicious_count += 1

        # A. Authentication Anomalies
        if any(k in base_path.lower() for k in AUTH_ROUTE_KEYWORDS) and status_code in (401, 403):
            auth_failures[base_path].append(eid)

        # B. Unexpected HTTP Methods
        if method in UNEXPECTED_METHODS:
            _add_alert(
                alerts_map,
                rule="unexpected_http_method",
                title=f"Unexpected HTTP Method ({method})",
                description=f"Observed {method} request on {base_path}.",
                severity="Medium",
                confidence=0.85,
                endpoint=base_path,
                event_ids=[eid],
            )

        # B2. Server 5xx errors
        if status_code >= 500:
            server_errors[base_path].append(eid)

        # C. Sensitive Endpoint Monitoring
        if any(sp in base_path.lower() for sp in SENSITIVE_PATHS):
            _add_alert(
                alerts_map,
                rule="sensitive_endpoint_access",
                title="Sensitive / Administrative Path Accessed",
                description=f"Observed request to sensitive path {base_path} (HTTP {status_code}).",
                severity="Medium" if status_code < 400 else "Low",
                confidence=0.9,
                endpoint=base_path,
                event_ids=[eid],
            )

        # D. Input Anomalies
        lowered_path = path.lower()
        if any(pat in lowered_path for pat in SUSPICIOUS_INPUT_PATTERNS):
            _add_alert(
                alerts_map,
                rule="suspicious_input_pattern",
                title="Suspicious Query Parameter Pattern",
                description=f"Observed potentially anomalous input pattern in request to {base_path}.",
                severity="Medium",
                confidence=0.8,
                endpoint=base_path,
                event_ids=[eid],
            )

    # Aggregate threshold rules
    for ep, eids in auth_failures.items():
        if len(eids) >= 3:
            _add_alert(
                alerts_map,
                rule="repeated_auth_failures",
                title="Repeated Failed Authentication Attempts",
                description=f"Observed {len(eids)} failed authentication responses (401/403) on {ep}.",
                severity="High",
                confidence=0.95,
                endpoint=ep,
                event_ids=eids,
            )

    for ep, count in endpoint_counts.items():
        if count >= 10:
            _add_alert(
                alerts_map,
                rule="request_burst_detected",
                title="Unusual Request Burst Detected",
                description=f"Observed {count} requests to {ep} in the current telemetry window.",
                severity="Medium",
                confidence=0.85,
                endpoint=ep,
                event_ids=endpoint_events[ep],
            )

    for ep, eids in server_errors.items():
        if len(eids) >= 2:
            _add_alert(
                alerts_map,
                rule="abnormal_5xx_responses",
                title="Abnormal 5xx Server Error Pattern",
                description=f"Observed {len(eids)} HTTP 5xx responses on {ep}.",
                severity="High",
                confidence=0.9,
                endpoint=ep,
                event_ids=eids,
            )

    alerts = list(alerts_map.values())

    groq_summary: Dict[str, Any]
    try:
        groq = GroqService(settings)
        groq_summary = await groq.complete_json(
            "sentinel",
            "You are SENTRIX Sentinel Agent. Summarize the observed security alerts without inventing telemetry. Return JSON with keys: summary, priority_actions (list).",
            f"Observed alerts: {alerts}",
        )
        groq_summary["ai_available"] = True
    except Exception as exc:
        groq_summary = {
            "ai_available": False,
            "summary": "AI analysis unavailable; deterministic Sentinel alerts preserved.",
            "error": str(exc),
        }

    return {
        "total_events": len(telemetry_events),
        "suspicious_events": suspicious_count,
        "alerts": alerts,
        "groq_summary": groq_summary,
    }
