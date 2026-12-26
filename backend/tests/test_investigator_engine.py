import pytest

from app.agents.investigator_engine import run_investigator_analysis
from app.core.config import Settings


@pytest.mark.anyio
async def test_investigator_correlates_related_alerts_and_separates_unrelated() -> None:
    alerts = [
        {
            "alert_id": "alt-1",
            "detection_rule": "repeated_auth_failures",
            "endpoint": "/login",
            "severity": "High",
            "confidence": 0.95,
            "related_event_ids": ["e1", "e2"],
            "timestamp": "2026-12-25T10:00:00Z",
        },
        {
            "alert_id": "alt-2",
            "detection_rule": "sensitive_endpoint_access",
            "endpoint": "/admin",
            "severity": "Medium",
            "confidence": 0.9,
            "related_event_ids": ["e3"],
            "timestamp": "2026-12-25T10:01:00Z",
        },
    ]
    telemetry = [
        {"event_id": "e1", "timestamp": "2026-12-25T10:00:00Z", "method": "POST", "path": "/login", "status_code": 401},
        {"event_id": "e2", "timestamp": "2026-12-25T10:00:05Z", "method": "POST", "path": "/login", "status_code": 401},
        {"event_id": "e3", "timestamp": "2026-12-25T10:01:00Z", "method": "GET", "path": "/admin", "status_code": 403},
    ]
    res = await run_investigator_analysis(
        sentinel_alerts=alerts,
        telemetry_events=telemetry,
        attack_results=[],
        settings=Settings(groq_api_key_blue_2=""),
    )
    assert res["total_incidents"] == 2
    assert res["highest_severity"] == "High"
    assert res["groq_narrative"]["ai_available"] is False

    categories = {i["category"] for i in res["incidents"]}
    assert "Authentication abuse" in categories
    assert "Suspicious endpoint discovery" in categories


@pytest.mark.anyio
async def test_investigator_handles_empty_alerts() -> None:
    res = await run_investigator_analysis([], [], [], Settings())
    assert res["total_incidents"] == 0
    assert res["incidents"] == []
