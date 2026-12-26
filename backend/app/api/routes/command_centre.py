import asyncio
import uuid
from typing import Any, Dict

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect, status
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from app.agents.defender_engine import apply_and_verify_defence, rollback_defence
from app.agents.forensics_engine import render_markdown_report
from app.agents.graph import build_sentrix_graph
from app.agents.recon_engine import ReconValidationError, run_real_reconnaissance
from app.core.config import Settings, get_settings
from app.core.exceptions import SentrixError
from app.services.telemetry import (
    get_latest_simulation,
    get_recent_telemetry,
    get_simulation_by_id,
    get_system_metrics,
    record_telemetry_event,
    save_simulation_run,
)

router = APIRouter(prefix="/command-centre", tags=["Command Centre"])


class SimulationStartRequest(BaseModel):
    target_url: str = Field(default="http://127.0.0.1:3000")
    authorized: bool = Field(default=False)
    defender_approved: bool = Field(default=False)


class TelemetryIngestRequest(BaseModel):
    method: str
    path: str
    status_code: int
    source_ip: str = "127.0.0.1"
    source: str = "reverse_proxy"


@router.post("/telemetry/ingest", summary="Ingest observable target/proxy HTTP telemetry")
async def ingest_telemetry(payload: TelemetryIngestRequest) -> Dict[str, Any]:
    """Record an observable HTTP event from the target app or reverse proxy."""
    suspicious = payload.status_code in (401, 403, 429) or payload.status_code >= 500
    event = record_telemetry_event(
        method=payload.method,
        path=payload.path,
        status_code=payload.status_code,
        source_ip=payload.source_ip,
        suspicious=suspicious,
        source=payload.source,
    )
    return {"recorded": True, "event_id": event["event_id"]}


@router.get("/status", summary="Get live Command Centre telemetry and agent state")
async def command_centre_status() -> Dict[str, Any]:
    """Return real system metrics, recent telemetry, and latest 6-agent simulation."""
    return {
        "system_metrics": get_system_metrics(),
        "telemetry": get_recent_telemetry(limit=30),
        "latest_simulation": get_latest_simulation(),
    }


class ReconStartRequest(BaseModel):
    target_url: str = Field(default="http://127.0.0.1:3000")
    authorized: bool = Field(default=False)


@router.post(
    "/recon",
    status_code=status.HTTP_200_OK,
    summary="Execute standalone authorised reconnaissance against a local target",
)
async def start_recon(
    payload: ReconStartRequest,
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """Run the real Recon Agent against an explicitly authorized local target."""
    try:
        return await run_real_reconnaissance(
            target_url=payload.target_url,
            authorized=payload.authorized,
            settings=settings,
        )
    except ReconValidationError as exc:
        raise SentrixError(
            error="recon_validation_failed",
            detail=str(exc),
            status_code=status.HTTP_403_FORBIDDEN,
        ) from exc


@router.post(
    "/simulate",
    status_code=status.HTTP_200_OK,
    summary="Run the 6-agent LangGraph attack-and-defence simulation",
)
async def run_simulation(
    payload: SimulationStartRequest,
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """Execute the 6-agent LangGraph workflow against an authorized local target."""
    if not payload.authorized:
        raise SentrixError(
            error="authorization_required",
            detail="Explicit authorization is required to run an attack-and-defence simulation.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    sim_id = f"sim-{uuid.uuid4().hex[:10]}"
    record_telemetry_event("GET", "/api/health", 200, suspicious=False)
    record_telemetry_event("POST", "/login", 401, suspicious=True)

    graph = build_sentrix_graph(settings)
    initial_state = {
        "simulation_id": sim_id,
        "target_url": payload.target_url,
        "authorized": payload.authorized,
        "recon_report": {},
        "attack_results": [],
        "telemetry_events": get_recent_telemetry(limit=20),
        "sentinel_alerts": [],
        "investigation_report": {},
        "defender_plan": {},
        "defender_approved": payload.defender_approved,
        "defender_outcome": {},
        "forensics_report": {},
        "agent_statuses": {
            "recon": "queued",
            "attack": "queued",
            "sentinel": "queued",
            "investigator": "queued",
            "defender": "queued",
            "forensics": "queued",
        },
        "timeline": [],
        "errors": [],
    }
    final_state = await graph.ainvoke(initial_state)
    save_simulation_run(sim_id, final_state)
    return final_state


@router.post(
    "/simulations/{sim_id}/defender/approve",
    summary="Approve or rollback Defender Agent action",
)
async def approve_defender_action(
    sim_id: str,
    approve: bool = True,
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """Approve or rollback the Defender Agent's proposed countermeasure."""
    sim = get_simulation_by_id(sim_id)
    if not sim:
        raise SentrixError(
            error="simulation_not_found",
            detail=f"Simulation '{sim_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    proxy_url = settings.proxy_admin_url or None
    proxy_token = settings.proxy_admin_token or None
    proposals = sim.get("defender_plan", {}).get("proposals", [])
    if approve:
        sim["defender_approved"] = True
        actions = [
            await apply_and_verify_defence(
                action=p,
                target_url=sim["target_url"],
                proxy_admin_url=proxy_url,
                proxy_admin_token=proxy_token,
            )
            for p in proposals
        ]
        sim["defender_outcome"] = {
            "executed": True,
            "status": "applied",
            "actions": actions,
            "rollback_token": "rb-001",
        }
        sim["agent_statuses"]["defender"] = "completed"
    else:
        sim["defender_approved"] = False
        actions = [
            await rollback_defence(
                action=p,
                proxy_admin_url=proxy_url,
                proxy_admin_token=proxy_token,
            )
            for p in proposals
        ]
        sim["defender_outcome"] = {
            "executed": False,
            "status": "rolled_back",
            "actions": actions,
            "rollback_token": None,
        }
        sim["agent_statuses"]["defender"] = "rolled_back"
    save_simulation_run(sim_id, sim)
    return sim


@router.get(
    "/simulations/{sim_id}/forensics/report",
    summary="Download forensic incident report in JSON or Markdown",
)
async def get_forensic_report(
    sim_id: str,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
) -> Any:
    """Return the forensic incident report for a simulation."""
    sim = get_simulation_by_id(sim_id)
    if not sim:
        raise SentrixError(
            error="simulation_not_found",
            detail=f"Simulation '{sim_id}' not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    report = sim.get("forensics_report", {})
    if format == "markdown":
        return PlainTextResponse(
            content=render_markdown_report(report),
            media_type="text/markdown",
        )
    return report


@router.websocket("/ws/events")
async def websocket_events(websocket: WebSocket) -> None:
    """Stream live Command Centre metrics and telemetry over WebSocket."""
    await websocket.accept()
    try:
        while True:
            await websocket.send_json(
                {
                    "system_metrics": get_system_metrics(),
                    "telemetry": get_recent_telemetry(limit=15),
                    "latest_simulation": get_latest_simulation(),
                }
            )
            await asyncio.sleep(3)
    except WebSocketDisconnect:
        return
