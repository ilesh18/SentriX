from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List
import uuid

import psutil

# In-memory ring buffer for live target telemetry events
_TELEMETRY_EVENTS: Deque[Dict[str, Any]] = deque(maxlen=200)
_SIMULATION_RUNS: Dict[str, Dict[str, Any]] = {}


def record_telemetry_event(
    method: str,
    path: str,
    status_code: int,
    source_ip: str = "127.0.0.1",
    suspicious: bool = False,
    source: str = "target_app",
) -> Dict[str, Any]:
    """Record an observable HTTP telemetry event."""
    event = {
        "event_id": f"evt-{uuid.uuid4().hex[:10]}",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "method": method,
        "path": path,
        "status_code": status_code,
        "source_ip": source_ip,
        "suspicious": suspicious,
        "source": source,
    }
    _TELEMETRY_EVENTS.appendleft(event)
    return event


def get_recent_telemetry(limit: int = 50) -> List[Dict[str, Any]]:
    """Return recent observable telemetry events."""
    return list(_TELEMETRY_EVENTS)[:limit]


def get_system_metrics() -> Dict[str, Any]:
    """Return real host CPU and memory metrics via psutil."""
    try:
        cpu = psutil.cpu_percent(interval=0.1)
        mem = psutil.virtual_memory()
        return {
            "available": True,
            "cpu_percent": cpu,
            "memory_percent": mem.percent,
            "memory_used_mb": round(mem.used / (1024 * 1024), 1),
            "memory_total_mb": round(mem.total / (1024 * 1024), 1),
        }
    except Exception:
        return {"available": False}


def save_simulation_run(sim_id: str, state: Dict[str, Any]) -> None:
    _SIMULATION_RUNS[sim_id] = state


def get_latest_simulation() -> Dict[str, Any] | None:
    if not _SIMULATION_RUNS:
        return None
    latest_key = list(_SIMULATION_RUNS.keys())[-1]
    return _SIMULATION_RUNS[latest_key]


def get_simulation_by_id(sim_id: str) -> Dict[str, Any] | None:
    return _SIMULATION_RUNS.get(sim_id)
