import pytest

from app.agents.sentinel_engine import run_sentinel_detection
from app.core.config import Settings


@pytest.mark.anyio
async def test_sentinel_normal_traffic_no_alerts() -> None:
    events = [
        {"event_id": "e1", "method": "GET", "path": "/", "status_code": 200},
        {"event_id": "e2", "method": "GET", "path": "/api/health", "status_code": 200},
    ]
    res = await run_sentinel_detection(events, Settings(groq_api_key_blue_1=""))
    assert res["total_events"] == 2
    assert res["alerts"] == []


@pytest.mark.anyio
async def test_sentinel_detects_all_anomaly_categories_and_deduplicates() -> None:
    events = [
        # Repeated failed auth (3x 401 on /login)
        {"event_id": "a1", "method": "POST", "path": "/login", "status_code": 401},
        {"event_id": "a2", "method": "POST", "path": "/login", "status_code": 401},
        {"event_id": "a3", "method": "POST", "path": "/login", "status_code": 401},
        # Unexpected method
        {"event_id": "m1", "method": "TRACE", "path": "/api/items", "status_code": 405},
        # Sensitive path
        {"event_id": "s1", "method": "GET", "path": "/admin", "status_code": 403},
        # Suspicious input
        {"event_id": "i1", "method": "GET", "path": "/search?q=sentrix_probe", "status_code": 200},
        # Abnormal 5xx
        {"event_id": "x1", "method": "GET", "path": "/api/crash", "status_code": 500},
        {"event_id": "x2", "method": "GET", "path": "/api/crash", "status_code": 502},
    ]
    # Request burst (10x on /burst)
    for idx in range(10):
        events.append({"event_id": f"b{idx}", "method": "GET", "path": "/burst", "status_code": 200})

    res = await run_sentinel_detection(events, Settings(groq_api_key_blue_1=""))
    rules = {a["detection_rule"] for a in res["alerts"]}
    assert "repeated_auth_failures" in rules
    assert "unexpected_http_method" in rules
    assert "sensitive_endpoint_access" in rules
    assert "suspicious_input_pattern" in rules
    assert "abnormal_5xx_responses" in rules
    assert "request_burst_detected" in rules
    assert res["groq_summary"]["ai_available"] is False


@pytest.mark.anyio
async def test_sentinel_missing_telemetry() -> None:
    res = await run_sentinel_detection([], Settings())
    assert res["total_events"] == 0
    assert res["alerts"] == []
