from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, status

from app.continuous_security.engine import (
    get_history,
    get_posture,
    get_regressions,
    list_applications,
    register_application,
    run_continuous_scan,
)
from app.continuous_security.models import (
    ContinuousScanRecord,
    MonitoredAppCreate,
    MonitoredApplication,
    RegressionEvent,
    ScanSchedule,
    ScanScheduleCreate,
    SecurityPosture,
)
from app.continuous_security.scheduler import (
    create_schedule,
    delete_schedule,
    list_schedules_for_app,
    set_schedule_status,
)
from app.core.config import Settings, get_settings
from app.core.exceptions import SentrixError

router = APIRouter(prefix="/continuous-security", tags=["Continuous Security"])
_REPO_ROOT = Path(__file__).resolve().parents[4]


@router.post("/applications", response_model=MonitoredApplication, status_code=status.HTTP_201_CREATED)
async def create_app(payload: MonitoredAppCreate) -> MonitoredApplication:
    return register_application(name=payload.name, target_scope=payload.target_scope)


@router.get("/applications", response_model=List[MonitoredApplication])
async def get_apps() -> List[MonitoredApplication]:
    return list_applications()


@router.get("/applications/{app_id}/posture", response_model=SecurityPosture)
async def read_posture(app_id: str) -> SecurityPosture:
    posture = get_posture(app_id)
    if not posture:
        raise SentrixError("posture_not_found", f"No posture recorded for '{app_id}'.", status.HTTP_404_NOT_FOUND)
    return posture


@router.get("/applications/{app_id}/history", response_model=List[ContinuousScanRecord])
async def read_history(app_id: str) -> List[ContinuousScanRecord]:
    return get_history(app_id)


@router.get("/applications/{app_id}/regressions", response_model=List[RegressionEvent])
async def read_regressions(app_id: str) -> List[RegressionEvent]:
    return get_regressions(app_id)


@router.post("/applications/{app_id}/scan", response_model=ContinuousScanRecord, status_code=status.HTTP_201_CREATED)
async def trigger_scan(
    app_id: str,
    settings: Settings = Depends(get_settings),
) -> ContinuousScanRecord:
    try:
        return await run_continuous_scan(
            app_id=app_id,
            target_dir=_REPO_ROOT / "lab" / "target_app",
            settings=settings,
        )
    except KeyError as exc:
        raise SentrixError("app_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc
    except RuntimeError as exc:
        raise SentrixError("scan_conflict", str(exc), status.HTTP_409_CONFLICT) from exc


@router.post("/applications/{app_id}/schedules", response_model=ScanSchedule, status_code=status.HTTP_201_CREATED)
async def add_schedule(app_id: str, payload: ScanScheduleCreate) -> ScanSchedule:
    try:
        return create_schedule(app_id=app_id, interval=payload.interval, tz=payload.timezone)
    except ValueError as exc:
        raise SentrixError("duplicate_schedule", str(exc), status.HTTP_409_CONFLICT) from exc


@router.get("/applications/{app_id}/schedules", response_model=List[ScanSchedule])
async def get_schedules(app_id: str) -> List[ScanSchedule]:
    return list_schedules_for_app(app_id)


@router.post("/schedules/{schedule_id}/pause", response_model=ScanSchedule)
async def pause_schedule(schedule_id: str) -> ScanSchedule:
    sched = set_schedule_status(schedule_id, "paused")
    if not sched:
        raise SentrixError("schedule_not_found", f"Schedule '{schedule_id}' not found.", status.HTTP_404_NOT_FOUND)
    return sched


@router.post("/schedules/{schedule_id}/resume", response_model=ScanSchedule)
async def resume_schedule(schedule_id: str) -> ScanSchedule:
    sched = set_schedule_status(schedule_id, "active")
    if not sched:
        raise SentrixError("schedule_not_found", f"Schedule '{schedule_id}' not found.", status.HTTP_404_NOT_FOUND)
    return sched


@router.delete("/schedules/{schedule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_schedule(schedule_id: str) -> None:
    if not delete_schedule(schedule_id):
        raise SentrixError("schedule_not_found", f"Schedule '{schedule_id}' not found.", status.HTTP_404_NOT_FOUND)
