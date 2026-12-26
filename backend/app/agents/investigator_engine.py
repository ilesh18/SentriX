import hashlib
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List

from app.core.config import Settings
from app.integrations.groq_service import GroqService

RULE_TO_CATEGORY: Dict[str, str] = {
    "repeated_auth_failures": "Authentication abuse",
    "sensitive_endpoint_access": "Suspicious endpoint discovery",
    "suspicious_input_pattern": "Input validation anomalies",
    "request_burst_detected": "Abnormal request behaviour",
    "unexpected_http_method": "Potential application misconfiguration",
    "abnormal_5xx_responses": "Abnormal request behaviour",
}

SEVERITY_RANK: Dict[str, int] = {
    "Informational": 0,
    "Low": 1,
    "Medium": 2,
    "High": 3,
    "Critical": 4,
}


def _incident_id(category: str, endpoint: str) -> str:
    return f"inc-{hashlib.sha256(f'{category}|{endpoint}'.encode('utf-8')).hexdigest()[:10]}"


def _max_severity(severities: List[str]) -> str:
    if not severities:
        return "Informational"
    return max(severities, key=lambda s: SEVERITY_RANK.get(s, 0))


async def run_investigator_analysis(
    sentinel_alerts: List[Dict[str, Any]],
    telemetry_events: List[Dict[str, Any]],
    attack_results: List[Dict[str, Any]],
    settings: Settings,
) -> Dict[str, Any]:
    """
    Correlate Sentinel alerts and observable telemetry into evidence-backed incidents.
    """
    if not sentinel_alerts:
        return {
            "total_incidents": 0,
            "incidents": [],
            "highest_severity": "Informational",
            "groq_narrative": {
                "ai_available": False,
                "summary": "No Sentinel alerts to investigate.",
            },
        }

    events_by_id = {ev.get("event_id"): ev for ev in telemetry_events if ev.get("event_id")}
    grouped: Dict[tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)

    for alert in sentinel_alerts:
        rule = str(alert.get("detection_rule", "other"))
        category = RULE_TO_CATEGORY.get(rule, "Other suspicious activity")
        endpoint = str(alert.get("endpoint", "/"))
        grouped[(category, endpoint)].append(alert)

    incidents: List[Dict[str, Any]] = []
    for (category, endpoint), alerts in grouped.items():
        related_eids: List[str] = []
        for a in alerts:
            for eid in a.get("related_event_ids", []) or []:
                if eid not in related_eids:
                    related_eids.append(eid)

        observed_sequence = [
            events_by_id[eid] for eid in related_eids if eid in events_by_id
        ]
        observed_sequence.sort(key=lambda e: str(e.get("timestamp", "")))

        first_ts = observed_sequence[0]["timestamp"] if observed_sequence else alerts[0].get("timestamp")
        last_ts = observed_sequence[-1]["timestamp"] if observed_sequence else alerts[-1].get("timestamp")

        severity = _max_severity([str(a.get("severity", "Medium")) for a in alerts])
        avg_conf = round(
            sum(float(a.get("confidence", 0.7)) for a in alerts) / len(alerts), 2
        )

        matching_attack_findings = [
            f for f in attack_results if f.get("endpoint") == endpoint
        ]

        incidents.append(
            {
                "incident_id": _incident_id(category, endpoint),
                "title": f"{category} on {endpoint}",
                "category": category,
                "severity": severity,
                "confidence": avg_conf,
                "affected_endpoints": [endpoint],
                "associated_alerts": [a.get("alert_id") for a in alerts],
                "correlated_alert_count": len(alerts),
                "evidence_references": related_eids,
                "observed_sequence": observed_sequence,
                "separate_attack_findings": matching_attack_findings,
                "first_observed_at": first_ts,
                "last_observed_at": last_ts,
                "root_cause": f"Observed {len(alerts)} correlated Sentinel alert(s) matching {category.lower()} on {endpoint}.",
                "potential_impact": f"Potential {severity.lower()}-severity exposure on {endpoint} if unmitigated.",
                "recommended_action": (
                    f"Apply rate limiting or access controls on {endpoint}"
                    if severity in ("High", "Critical")
                    else f"Monitor {endpoint} and review configuration"
                ),
                "status": "investigated",
                "investigated_at": datetime.now(timezone.utc).isoformat(),
            }
        )

    highest_sev = _max_severity([i["severity"] for i in incidents])

    groq_narrative: Dict[str, Any]
    try:
        groq = GroqService(settings)
        groq_narrative = await groq.complete_json(
            "investigator",
            "You are SENTRIX Investigator Agent. Analyze the correlated incidents without inventing events. Label hypotheses clearly. Return JSON with keys: summary, ai_hypothesis, recommended_priority.",
            f"Correlated incidents: {incidents}",
        )
        groq_narrative["ai_available"] = True
    except Exception as exc:
        groq_narrative = {
            "ai_available": False,
            "summary": "AI narrative unavailable; deterministic incident correlation preserved.",
            "error": str(exc),
        }

    return {
        "total_incidents": len(incidents),
        "incidents": incidents,
        "highest_severity": highest_sev,
        "groq_narrative": groq_narrative,
    }
