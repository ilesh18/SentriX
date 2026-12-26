import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from app.core.config import Settings
from app.integrations.groq_service import GroqService


def _compute_sha256(payload: Any) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def verify_evidence_integrity(record: Dict[str, Any]) -> bool:
    """Verify that an evidence record's content matches its stored SHA-256 hash."""
    expected = record.get("integrity_hash")
    if not expected:
        return False
    return _compute_sha256(record.get("content")) == expected


def _add_evidence(
    evidence_map: Dict[str, Dict[str, Any]],
    *,
    source_agent: str,
    evidence_type: str,
    original_id: str,
    occurred_at: str,
    content: Any,
) -> str:
    eid = f"evd-{hashlib.sha256(f'{source_agent}|{evidence_type}|{original_id}'.encode('utf-8')).hexdigest()[:12]}"
    if eid not in evidence_map:
        evidence_map[eid] = {
            "evidence_id": eid,
            "source_agent": source_agent,
            "evidence_type": evidence_type,
            "original_id": original_id,
            "occurred_at": occurred_at,
            "collected_at": datetime.now(timezone.utc).isoformat(),
            "content": content,
            "integrity_hash": _compute_sha256(content),
        }
    return eid


def render_markdown_report(report: Dict[str, Any]) -> str:
    """Render a 14-section Markdown incident report from stored forensic evidence."""
    lines = [
        f"# SENTRIX Forensic Incident Report — {report['simulation_id']}",
        "",
        f"**Generated At:** {report['generated_at']}  ",
        f"**Target:** `{report['target_url']}`  ",
        f"**Evidence Records:** {report['evidence_count']} (Integrity Verified: {report['integrity_verified']})",
        "",
        "## 1. Executive Summary",
        report.get("ai_narrative", {}).get("summary", "Deterministic forensic report generated from observed simulation evidence."),
        "",
        "## 2. Incident Overview",
        f"- Total Correlated Incidents: {len(report.get('incidents', []))}",
        f"- Highest Severity: {report.get('highest_severity', 'Informational')}",
        "",
        "## 3. Scope and Affected Assets",
        *[f"- `{ep}`" for ep in (report.get("affected_endpoints") or ["None observed"])],
        "",
        "## 4. Timeline of Events",
        *[
            f"- `{t.get('ts', '')}` **[{t.get('agent', '')}]** {t.get('event', '')}"
            for t in (report.get("timeline") or [])
        ],
        "",
        "## 5. Reconnaissance Findings",
        f"- Target Available: {report.get('recon_summary', {}).get('target_available', False)}",
        f"- Discovered Endpoints: {report.get('recon_summary', {}).get('endpoint_count', 0)}",
        "",
        "## 6. Security Testing Findings",
        f"- Attack Agent Findings: {len(report.get('attack_findings', []))}",
        "",
        "## 7. Detection and Alert Analysis",
        f"- Sentinel Alerts: {len(report.get('sentinel_alerts', []))}",
        "",
        "## 8. Investigation Results",
        f"- Correlated Incidents: {len(report.get('incidents', []))}",
        "",
        "## 9. Defensive Actions",
        f"- Defender Status: {report.get('defender_outcome', {}).get('status', 'unknown')}",
        "",
        "## 10. Verification Results",
        *[
            f"- `{a.get('action_type')}` on `{a.get('target_endpoint')}`: **{a.get('verification_status')}**"
            for a in (report.get("defender_outcome", {}).get("actions") or [])
        ],
        "",
        "## 11. Evidence Register",
        *[
            f"- `{e['evidence_id']}` ({e['source_agent']} / {e['evidence_type']}) — SHA-256: `{e['integrity_hash'][:16]}...`"
            for e in (report.get("evidence_records") or [])
        ],
        "",
        "## 12. Root Cause Assessment",
        *[f"- {i.get('root_cause', '')}" for i in (report.get("incidents") or [])],
        "",
        "## 13. Remaining Risks & Missing Evidence",
        *[f"- {m}" for m in (report.get("missing_evidence") or ["No missing evidence gaps recorded."])],
        "",
        "## 14. Recommendations",
        "- Review all confirmed findings and apply approved defensive controls.",
    ]
    return "\n".join(lines)


async def run_forensics_collection(
    state: Dict[str, Any],
    settings: Settings,
) -> Dict[str, Any]:
    """
    Collect, hash, deduplicate, and organize forensic evidence from all preceding agents.
    """
    evidence_map: Dict[str, Dict[str, Any]] = {}
    missing_evidence: List[str] = []
    now_iso = datetime.now(timezone.utc).isoformat()

    recon = state.get("recon_report") or {}
    if recon:
        _add_evidence(
            evidence_map,
            source_agent="recon",
            evidence_type="attack_surface",
            original_id=state["simulation_id"],
            occurred_at=recon.get("attack_surface", {}).get("collected_at", now_iso),
            content={
                "target_url": recon.get("target_url"),
                "endpoint_count": len(recon.get("endpoints", [])),
                "technologies": recon.get("technologies", []),
            },
        )
    else:
        missing_evidence.append("Reconnaissance report unavailable.")

    attack_findings = state.get("attack_results") or []
    for f in attack_findings:
        _add_evidence(
            evidence_map,
            source_agent="attack",
            evidence_type="validation_finding",
            original_id=str(f.get("finding_id", "unknown")),
            occurred_at=str(f.get("detected_at", now_iso)),
            content=f,
        )

    sentinel_alerts = state.get("sentinel_alerts") or []
    for a in sentinel_alerts:
        _add_evidence(
            evidence_map,
            source_agent="sentinel",
            evidence_type="security_alert",
            original_id=str(a.get("alert_id", "unknown")),
            occurred_at=str(a.get("timestamp", now_iso)),
            content=a,
        )

    inv = state.get("investigation_report") or {}
    incidents = inv.get("incidents", []) or []
    for inc in incidents:
        _add_evidence(
            evidence_map,
            source_agent="investigator",
            evidence_type="correlated_incident",
            original_id=str(inc.get("incident_id", "unknown")),
            occurred_at=str(inc.get("investigated_at", now_iso)),
            content=inc,
        )

    defender_outcome = state.get("defender_outcome") or {}
    for act in defender_outcome.get("actions", []) or []:
        _add_evidence(
            evidence_map,
            source_agent="defender",
            evidence_type="defensive_action",
            original_id=str(act.get("action_id", "unknown")),
            occurred_at=str(act.get("applied_at") or act.get("proposed_at") or now_iso),
            content=act,
        )

    evidence_records = list(evidence_map.values())
    integrity_ok = all(verify_evidence_integrity(r) for r in evidence_records)

    timeline = sorted(
        list(state.get("timeline", [])),
        key=lambda t: str(t.get("ts", "")),
    )

    affected_endpoints = sorted(
        {
            ep.get("path", "/")
            for ep in recon.get("endpoints", [])
            if isinstance(ep, dict)
        }
    )

    groq_narrative: Dict[str, Any]
    try:
        groq = GroqService(settings)
        groq_narrative = await groq.complete_json(
            "forensics",
            "You are SENTRIX Forensics Agent. Summarize the forensic evidence without inventing events or claiming unverified defence. Return JSON with keys: summary, recommendations (list).",
            f"Evidence count: {len(evidence_records)}, Incidents: {len(incidents)}, Missing: {missing_evidence}",
        )
        groq_narrative["ai_available"] = True
    except Exception as exc:
        groq_narrative = {
            "ai_available": False,
            "summary": "AI executive summary unavailable; deterministic forensic evidence preserved.",
            "error": str(exc),
        }

    return {
        "simulation_id": state["simulation_id"],
        "target_url": state["target_url"],
        "generated_at": now_iso,
        "evidence_count": len(evidence_records),
        "integrity_verified": integrity_ok,
        "evidence_records": evidence_records,
        "missing_evidence": missing_evidence,
        "timeline": timeline,
        "affected_endpoints": affected_endpoints,
        "highest_severity": inv.get("highest_severity", "Informational"),
        "recon_summary": {
            "target_available": recon.get("target_available", False),
            "endpoint_count": len(recon.get("endpoints", [])),
        },
        "attack_findings": attack_findings,
        "sentinel_alerts": sentinel_alerts,
        "incidents": incidents,
        "defender_outcome": defender_outcome,
        "ai_narrative": groq_narrative,
        "report_status": "completed",
    }
