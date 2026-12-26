from datetime import datetime, timezone
from typing import Any, Dict
from urllib.parse import urlparse

from langgraph.graph import END, StateGraph

from app.agents.attack_engine import run_real_attack_validation
from app.agents.defender_engine import apply_and_verify_defence, propose_defensive_actions
from app.agents.forensics_engine import run_forensics_collection
from app.agents.investigator_engine import run_investigator_analysis
from app.agents.recon_engine import ReconValidationError, run_real_reconnaissance
from app.agents.sentinel_engine import run_sentinel_detection
from app.agents.state import AgentSimulationState
from app.core.config import Settings
from app.integrations.groq_service import GroqService
from app.services.telemetry import get_recent_telemetry


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_authorized_local_target(target_url: str, authorized: bool) -> bool:
    if not authorized:
        return False
    parsed = urlparse(target_url.strip())
    return parsed.scheme in ("http", "https") and parsed.hostname in (
        "127.0.0.1",
        "localhost",
        "target",
    )


def build_sentrix_graph(settings: Settings):
    """Build and compile the 6-agent LangGraph attack-and-defence workflow."""
    groq = GroqService(settings)

    async def recon_node(state: AgentSimulationState) -> Dict[str, Any]:
        statuses = dict(state.get("agent_statuses", {}))
        statuses["recon"] = "running"
        timeline = list(state.get("timeline", []))

        if not _is_authorized_local_target(state["target_url"], state["authorized"]):
            statuses["recon"] = "blocked"
            return {
                "agent_statuses": statuses,
                "errors": state.get("errors", []) + ["Target URL is not an authorized local/isolated target."],
                "timeline": timeline + [{"ts": _now_iso(), "agent": "recon", "event": "Blocked unauthorized target"}],
            }

        try:
            report = await run_real_reconnaissance(
                target_url=state["target_url"],
                authorized=state["authorized"],
                settings=settings,
            )
        except ReconValidationError as exc:
            statuses["recon"] = "blocked"
            return {
                "agent_statuses": statuses,
                "errors": state.get("errors", []) + [str(exc)],
                "timeline": timeline + [{"ts": _now_iso(), "agent": "recon", "event": f"Blocked: {exc}"}],
            }

        statuses["recon"] = "completed"
        timeline.append(
            {
                "ts": _now_iso(),
                "agent": "recon",
                "event": f"Discovered {len(report.get('endpoints', []))} endpoint(s)",
            }
        )
        return {"recon_report": report, "agent_statuses": statuses, "timeline": timeline}

    async def attack_node(state: AgentSimulationState) -> Dict[str, Any]:
        statuses = dict(state.get("agent_statuses", {}))
        statuses["attack"] = "running"
        timeline = list(state.get("timeline", []))

        if statuses.get("recon") != "completed":
            statuses["attack"] = "skipped"
            return {"agent_statuses": statuses}

        try:
            attack_res = await run_real_attack_validation(
                target_url=state["target_url"],
                authorized=state["authorized"],
                recon_report=state.get("recon_report", {}),
                settings=settings,
            )
            attacks = attack_res.get("findings", [])
        except Exception as exc:
            statuses["attack"] = "failed"
            return {
                "agent_statuses": statuses,
                "errors": state.get("errors", []) + [f"Attack Agent error: {exc}"],
                "timeline": timeline + [{"ts": _now_iso(), "agent": "attack", "event": f"Failed: {exc}"}],
            }

        statuses["attack"] = "completed"
        timeline.append(
            {
                "ts": _now_iso(),
                "agent": "attack",
                "event": f"Executed {attack_res.get('tests_executed', 0)} check(s), {len(attacks)} finding(s)",
            }
        )
        return {"attack_results": attacks, "agent_statuses": statuses, "timeline": timeline}

    async def sentinel_node(state: AgentSimulationState) -> Dict[str, Any]:
        statuses = dict(state.get("agent_statuses", {}))
        statuses["sentinel"] = "running"
        timeline = list(state.get("timeline", []))
        telemetry = get_recent_telemetry(limit=100) or state.get("telemetry_events", [])

        sentinel_res = await run_sentinel_detection(
            telemetry_events=telemetry,
            settings=settings,
        )
        alerts = sentinel_res.get("alerts", [])

        statuses["sentinel"] = "completed"
        timeline.append(
            {
                "ts": _now_iso(),
                "agent": "sentinel",
                "event": f"Analyzed {sentinel_res.get('total_events', 0)} telemetry event(s), generated {len(alerts)} alert(s)",
            }
        )
        return {
            "telemetry_events": telemetry,
            "sentinel_alerts": alerts,
            "agent_statuses": statuses,
            "timeline": timeline,
        }

    async def investigator_node(state: AgentSimulationState) -> Dict[str, Any]:
        statuses = dict(state.get("agent_statuses", {}))
        statuses["investigator"] = "running"
        timeline = list(state.get("timeline", []))

        report = await run_investigator_analysis(
            sentinel_alerts=state.get("sentinel_alerts", []),
            telemetry_events=state.get("telemetry_events", []),
            attack_results=state.get("attack_results", []),
            settings=settings,
        )

        statuses["investigator"] = "completed"
        timeline.append(
            {
                "ts": _now_iso(),
                "agent": "investigator",
                "event": f"Correlated {report.get('total_incidents', 0)} incident(s) (highest: {report.get('highest_severity', 'Informational')})",
            }
        )
        return {"investigation_report": report, "agent_statuses": statuses, "timeline": timeline}

    async def defender_node(state: AgentSimulationState) -> Dict[str, Any]:
        statuses = dict(state.get("agent_statuses", {}))
        statuses["defender"] = "running"
        timeline = list(state.get("timeline", []))

        proposals = propose_defensive_actions(state.get("investigation_report", {}))
        plan = {"proposals": proposals, "requires_approval": True}

        if not proposals:
            statuses["defender"] = "completed"
            outcome = {"executed": False, "status": "no_action_required", "actions": []}
            timeline.append({"ts": _now_iso(), "agent": "defender", "event": "No defensive actions required"})
            return {
                "defender_plan": plan,
                "defender_outcome": outcome,
                "agent_statuses": statuses,
                "timeline": timeline,
            }

        approved = state.get("defender_approved", False)
        if not approved:
            statuses["defender"] = "awaiting_approval"
            outcome = {"executed": False, "status": "awaiting_human_approval", "actions": proposals}
            timeline.append(
                {
                    "ts": _now_iso(),
                    "agent": "defender",
                    "event": f"Proposed {len(proposals)} defensive action(s); awaiting human approval",
                }
            )
            return {
                "defender_plan": plan,
                "defender_outcome": outcome,
                "agent_statuses": statuses,
                "timeline": timeline,
            }

        applied = [
            await apply_and_verify_defence(
                action=p,
                target_url=state["target_url"],
                proxy_admin_url=settings.proxy_admin_url or None,
                proxy_admin_token=settings.proxy_admin_token or None,
            )
            for p in proposals
        ]
        statuses["defender"] = "completed"
        outcome = {"executed": True, "status": "processed", "actions": applied}
        timeline.append(
            {
                "ts": _now_iso(),
                "agent": "defender",
                "event": f"Processed {len(applied)} approved defensive action(s)",
            }
        )
        return {
            "defender_plan": plan,
            "defender_outcome": outcome,
            "agent_statuses": statuses,
            "timeline": timeline,
        }

    async def forensics_node(state: AgentSimulationState) -> Dict[str, Any]:
        statuses = dict(state.get("agent_statuses", {}))
        statuses["forensics"] = "running"
        timeline = list(state.get("timeline", []))

        report = await run_forensics_collection(state=dict(state), settings=settings)
        statuses["forensics"] = "completed"
        timeline.append(
            {
                "ts": _now_iso(),
                "agent": "forensics",
                "event": f"Collected {report.get('evidence_count', 0)} evidence record(s) (integrity={report.get('integrity_verified')})",
            }
        )
        report["timeline"] = sorted(timeline, key=lambda t: str(t.get("ts", "")))
        return {"forensics_report": report, "agent_statuses": statuses, "timeline": timeline}

    graph = StateGraph(AgentSimulationState)
    graph.add_node("recon", recon_node)
    graph.add_node("attack", attack_node)
    graph.add_node("sentinel", sentinel_node)
    graph.add_node("investigator", investigator_node)
    graph.add_node("defender", defender_node)
    graph.add_node("forensics", forensics_node)

    graph.set_entry_point("recon")
    graph.add_edge("recon", "attack")
    graph.add_edge("attack", "sentinel")
    graph.add_edge("sentinel", "investigator")
    graph.add_edge("investigator", "defender")
    graph.add_edge("defender", "forensics")
    graph.add_edge("forensics", END)

    return graph.compile()
