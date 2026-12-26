import uuid
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

from app.continuous_security.models import ScanSchedule, ScheduleInterval

INTERVAL_DELTAS: Dict[ScheduleInterval, timedelta] = {
    "hourly": timedelta(hours=1),
    "daily": timedelta(days=1),
    "weekly": timedelta(weeks=1),
    "monthly": timedelta(days=30),
}

_SCHEDULES: Dict[str, ScanSchedule] = {}


def create_schedule(app_id: str, interval: ScheduleInterval, tz: str = "UTC") -> ScanSchedule:
    for existing in _SCHEDULES.values():
        if existing.app_id == app_id and existing.interval == interval:
            raise ValueError(f"Duplicate schedule for app '{app_id}' with interval '{interval}'.")

    now = datetime.now(timezone.utc)
    sched = ScanSchedule(
        schedule_id=f"sched-{uuid.uuid4().hex[:10]}",
        app_id=app_id,
        interval=interval,
        timezone=tz,
        status="active",
        next_run_at=now + INTERVAL_DELTAS[interval],
        created_at=now,
    )
    _SCHEDULES[sched.schedule_id] = sched
    return sched


def list_schedules_for_app(app_id: str) -> List[ScanSchedule]:
    return [s for s in _SCHEDULES.values() if s.app_id == app_id]


def set_schedule_status(schedule_id: str, status: str) -> Optional[ScanSchedule]:
    sched = _SCHEDULES.get(schedule_id)
    if not sched:
        return None
    sched.status = status  # type: ignore[assignment]
    return sched


def delete_schedule(schedule_id: str) -> bool:
    return _SCHEDULES.pop(schedule_id, None) is not None
