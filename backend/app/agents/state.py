from typing import Any, Dict, List, TypedDict


class AgentSimulationState(TypedDict):
    """Shared structured state across the 6-agent LangGraph workflow."""

    simulation_id: str
    target_url: str
    authorized: bool
    recon_report: Dict[str, Any]
    attack_results: List[Dict[str, Any]]
    telemetry_events: List[Dict[str, Any]]
    sentinel_alerts: List[Dict[str, Any]]
    investigation_report: Dict[str, Any]
    defender_plan: Dict[str, Any]
    defender_approved: bool
    defender_outcome: Dict[str, Any]
    forensics_report: Dict[str, Any]
    agent_statuses: Dict[str, str]
    timeline: List[Dict[str, Any]]
    errors: List[str]
