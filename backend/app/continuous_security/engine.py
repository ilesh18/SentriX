import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

from app.core.config import Settings
from app.continuous_security.models import (
    ContinuousScanRecord,
    MonitoredApplication,
    RegressionEvent,
    SecurityPosture,
)
from app.continuous_security.posture_engine import calculate_security_posture
from app.continuous_security.scan_comparator import (
    compare_scan_fingerprints,
    stable_fingerprint,
)
from app.security_analysis.sast.engine import run_sast_scan

_APPS: Dict[str, MonitoredApplication] = {}
_HISTORY: Dict[str, List[ContinuousScanRecord]] = {}
_POSTURES: Dict[str, SecurityPosture] = {}
_REGRESSIONS: Dict[str, List[RegressionEvent]] = {}
_FIXED_FPS: Dict[str, Set[str]] = {}
_ACTIVE_SCANS: Set[str] = set()


def register_application(name: str, target_scope: str) -> MonitoredApplication:
    app_id = f"app-{uuid.uuid4().hex[:10]}"
    app = MonitoredApplication(
        app_id=app_id,
        name=name,
        target_scope=target_scope,
        created_at=datetime.now(timezone.utc),
    )
    _APPS[app_id] = app
    _HISTORY[app_id] = []
    _REGRESSIONS[app_id] = []
    _FIXED_FPS[app_id] = set()
    return app


def list_applications() -> List[MonitoredApplication]:
    return list(_APPS.values())


def get_posture(app_id: str) -> Optional[SecurityPosture]:
    return _POSTURES.get(app_id)


def get_history(app_id: str) -> List[ContinuousScanRecord]:
    return _HISTORY.get(app_id, [])


def get_regressions(app_id: str) -> List[RegressionEvent]:
    return _REGRESSIONS.get(app_id, [])


async def run_continuous_scan(
    app_id: str,
    target_dir: Path,
    settings: Settings,
    scan_type: str = "manual",
    scanner_completed: bool = True,
) -> ContinuousScanRecord:
    """Execute a continuous security scan, compare against previous scan, and update posture."""
    app = _APPS.get(app_id)
    if not app:
        raise KeyError(f"Application '{app_id}' not found.")
    if app_id in _ACTIVE_SCANS:
        raise RuntimeError(f"A scan is already running for application '{app_id}'.")

    _ACTIVE_SCANS.add(app_id)
    started_at = datetime.now(timezone.utc)
    scan_id = f"cscan-{uuid.uuid4().hex[:10]}"
    try:
        prev_history = _HISTORY.get(app_id, [])
        prev_scan = prev_history[-1] if prev_history else None
        prev_fps = set(prev_scan.fingerprints) if prev_scan else set()

        if not scanner_completed:
            record = ContinuousScanRecord(
                scan_id=scan_id,
                app_id=app_id,
                scan_type=scan_type,  # type: ignore[arg-type]
                status="failed",
                previous_scan_id=prev_scan.scan_id if prev_scan else None,
                transitions={"INCONCLUSIVE": len(prev_fps)},
                fingerprints=list(prev_fps),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            _HISTORY[app_id].append(record)
            app.last_attempted_scan_id = scan_id
            return record

        sast_res = await run_sast_scan(
            target_dir=target_dir,
            target_scope=app.target_scope,
            settings=settings,
            include_ai_explanations=False,
        )

        fp_to_finding = {}
        for f in sast_res.findings:
            fp = stable_fingerprint(f.rule_id, f.file_path, f.category)
            fp_to_finding[fp] = f

        current_fps = set(fp_to_finding.keys())
        transitions = compare_scan_fingerprints(
            previous_fps=prev_fps,
            current_fps=current_fps,
            previously_fixed_fps=_FIXED_FPS[app_id],
            scanner_completed=True,
        )

        for fp, tr in transitions.items():
            if tr == "FIXED":
                _FIXED_FPS[app_id].add(fp)
            elif tr in ("NEW", "REINTRODUCED") and prev_scan is not None:
                f = fp_to_finding[fp]
                _REGRESSIONS[app_id].append(
                    RegressionEvent(
                        regression_id=f"reg-{uuid.uuid4().hex[:8]}",
                        app_id=app_id,
                        previous_scan_id=prev_scan.scan_id,
                        current_scan_id=scan_id,
                        fingerprint=fp,
                        category=f.category,
                        title=f.title,
                        severity=f.severity,
                        transition=tr,
                        detected_at=datetime.now(timezone.utc),
                    )
                )

        tr_counts = Counter(transitions.values())
        prev_posture = _POSTURES.get(app_id)
        _POSTURES[app_id] = calculate_security_posture(
            app_id=app_id,
            severity_counts=sast_res.severity_breakdown,
            fixed_count=tr_counts.get("FIXED", 0),
            reintroduced_count=tr_counts.get("REINTRODUCED", 0),
            regression_count=len(_REGRESSIONS[app_id]),
            previous_score=prev_posture.score if prev_posture else None,
            scanner_completed=True,
        )

        record = ContinuousScanRecord(
            scan_id=scan_id,
            app_id=app_id,
            scan_type=scan_type,  # type: ignore[arg-type]
            status="completed",
            previous_scan_id=prev_scan.scan_id if prev_scan else None,
            total_findings=len(current_fps),
            transitions=dict(tr_counts),
            fingerprints=sorted(current_fps),
            started_at=started_at,
            completed_at=datetime.now(timezone.utc),
        )
        _HISTORY[app_id].append(record)
        app.last_successful_scan_id = scan_id
        app.last_attempted_scan_id = scan_id
        return record
    finally:
        _ACTIVE_SCANS.discard(app_id)
