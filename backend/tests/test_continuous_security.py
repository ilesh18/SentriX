from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.continuous_security.engine import (
    get_posture,
    get_regressions,
    register_application,
    run_continuous_scan,
)
from app.continuous_security.scan_comparator import compare_scan_fingerprints
from app.core.config import Settings
from app.main import app

client = TestClient(app)


def test_scan_comparator_transitions_and_incomplete_scanner() -> None:
    tr1 = compare_scan_fingerprints({"fp1", "fp2"}, {"fp2", "fp3"}, set(), scanner_completed=True)
    assert tr1["fp1"] == "FIXED"
    assert tr1["fp2"] == "PERSISTING"
    assert tr1["fp3"] == "NEW"

    tr2 = compare_scan_fingerprints(set(), {"fp1"}, {"fp1"}, scanner_completed=True)
    assert tr2["fp1"] == "REINTRODUCED"

    tr_inc = compare_scan_fingerprints({"fp1"}, set(), set(), scanner_completed=False)
    assert tr_inc["fp1"] == "INCONCLUSIVE"


@pytest.mark.anyio
async def test_continuous_lifecycle_new_fixed_reintroduced_and_outage(tmp_path: Path) -> None:
    app_rec = register_application("test-continuous-app", "lab_target")
    target_file = tmp_path / "app.py"

    # 1. Baseline clean scan
    target_file.write_text("x = 1\n", encoding="utf-8")
    s1 = await run_continuous_scan(app_rec.app_id, tmp_path, Settings())
    assert s1.total_findings == 0
    assert get_posture(app_rec.app_id).score == 100

    # 2. Introduce vulnerable code -> NEW
    target_file.write_text("import requests\nrequests.get('https://a.com', verify=False)\n", encoding="utf-8")
    s2 = await run_continuous_scan(app_rec.app_id, tmp_path, Settings())
    assert s2.transitions.get("NEW") == 1
    assert len(get_regressions(app_rec.app_id)) == 1
    assert get_posture(app_rec.app_id).score < 100

    # 3. Fix code -> FIXED
    target_file.write_text("import requests\nrequests.get('https://a.com', verify=True)\n", encoding="utf-8")
    s3 = await run_continuous_scan(app_rec.app_id, tmp_path, Settings())
    assert s3.transitions.get("FIXED") == 1
    assert get_posture(app_rec.app_id).score == 100

    # 4. Reintroduce vulnerability -> REINTRODUCED
    target_file.write_text("import requests\nrequests.get('https://a.com', verify=False)\n", encoding="utf-8")
    s4 = await run_continuous_scan(app_rec.app_id, tmp_path, Settings())
    assert s4.transitions.get("REINTRODUCED") == 1

    # 5. Simulate scanner outage -> INCONCLUSIVE, must not overwrite last_successful_scan_id
    s5 = await run_continuous_scan(app_rec.app_id, tmp_path, Settings(), scanner_completed=False)
    assert s5.status == "failed"
    assert s5.transitions.get("INCONCLUSIVE") == 1
    assert app_rec.last_successful_scan_id == s4.scan_id


def test_continuous_api_and_schedule_lifecycle() -> None:
    app_resp = client.post(
        "/api/v1/continuous-security/applications",
        json={"name": "lab-api-app", "target_scope": "lab_target"},
    )
    assert app_resp.status_code == 201
    app_id = app_resp.json()["app_id"]

    sched_resp = client.post(
        f"/api/v1/continuous-security/applications/{app_id}/schedules",
        json={"interval": "daily", "timezone": "UTC"},
    )
    assert sched_resp.status_code == 201
    sched_id = sched_resp.json()["schedule_id"]

    # Duplicate schedule rejected
    dup_resp = client.post(
        f"/api/v1/continuous-security/applications/{app_id}/schedules",
        json={"interval": "daily", "timezone": "UTC"},
    )
    assert dup_resp.status_code == 409

    assert client.post(f"/api/v1/continuous-security/schedules/{sched_id}/pause").json()["status"] == "paused"
    assert client.post(f"/api/v1/continuous-security/schedules/{sched_id}/resume").json()["status"] == "active"
    assert client.delete(f"/api/v1/continuous-security/schedules/{sched_id}").status_code == 204
