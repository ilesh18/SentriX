import httpx
import pytest

from app.agents.defender_engine import (
    apply_and_verify_defence,
    propose_defensive_actions,
    rollback_defence,
)


def test_propose_defensive_actions_deduplicates() -> None:
    report = {
        "incidents": [
            {
                "incident_id": "inc-1",
                "category": "Authentication abuse",
                "affected_endpoints": ["/login"],
                "root_cause": "Repeated 401s",
                "evidence_references": ["e1"],
            },
            {
                "incident_id": "inc-2",
                "category": "Authentication abuse",
                "affected_endpoints": ["/login"],
                "root_cause": "Duplicate",
                "evidence_references": ["e2"],
            },
        ]
    }
    proposals = propose_defensive_actions(report)
    assert len(proposals) == 1
    assert proposals[0]["action_type"] == "rate_limit"
    assert proposals[0]["status"] == "awaiting_approval"


@pytest.mark.anyio
async def test_apply_verify_and_rollback_with_mock_proxy() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path == "/policies":
            return httpx.Response(201, json={"ok": True})
        if request.method == "DELETE":
            return httpx.Response(200, json={"deleted": True})
        if request.method == "GET" and request.url.path == "/login":
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200)

    transport = httpx.MockTransport(handler)
    action = {
        "action_id": "def-123",
        "incident_id": "inc-1",
        "target_endpoint": "/login",
        "action_type": "rate_limit",
        "expires_at": "2026-12-25T12:00:00Z",
    }

    applied = await apply_and_verify_defence(
        action=action,
        target_url="http://127.0.0.1:3000",
        proxy_admin_url="http://127.0.0.1:9000",
        transport=transport,
    )
    assert applied["verification_status"] == "APPLIED_AND_VERIFIED"

    rolled = await rollback_defence(
        action=applied,
        proxy_admin_url="http://127.0.0.1:9000",
        transport=transport,
    )
    assert rolled["verification_status"] == "ROLLED_BACK"


@pytest.mark.anyio
async def test_apply_fails_when_enforcement_backend_unavailable() -> None:
    action = {
        "action_id": "def-123",
        "incident_id": "inc-1",
        "target_endpoint": "/login",
        "action_type": "rate_limit",
        "expires_at": "2026-12-25T12:00:00Z",
    }
    res = await apply_and_verify_defence(
        action=action,
        target_url="http://127.0.0.1:3000",
        proxy_admin_url=None,
    )
    assert res["verification_status"] == "FAILED"


def test_settings_loads_proxy_admin_url_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.core.config import Settings

    monkeypatch.setenv("PROXY_ADMIN_URL", "http://reverse-proxy:8081")
    s = Settings()
    assert s.proxy_admin_url == "http://reverse-proxy:8081"


@pytest.mark.anyio
async def test_rate_limit_verification_sequence_and_threshold_not_reached() -> None:
    calls = 0

    def handler_reaches_429(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        if request.method == "POST":
            return httpx.Response(201, json={"ok": True})
        calls += 1
        return httpx.Response(429 if calls >= 4 else 401)

    action = {
        "action_id": "def-rl-1",
        "incident_id": "inc-1",
        "target_endpoint": "/login",
        "action_type": "rate_limit",
        "expires_at": "2026-12-26T12:00:00Z",
    }
    ok_res = await apply_and_verify_defence(
        action=action,
        target_url="http://127.0.0.1:8081",
        proxy_admin_url="http://127.0.0.1:8081",
        transport=httpx.MockTransport(handler_reaches_429),
    )
    assert ok_res["verification_status"] == "APPLIED_AND_VERIFIED"
    assert 429 in ok_res["verification_sequence"]

    def handler_never_429(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(201, json={"ok": True})
        return httpx.Response(200)

    fail_res = await apply_and_verify_defence(
        action=action,
        target_url="http://127.0.0.1:8081",
        proxy_admin_url="http://127.0.0.1:8081",
        transport=httpx.MockTransport(handler_never_429),
    )
    assert fail_res["verification_status"] == "APPLIED_BUT_UNVERIFIED"


@pytest.mark.anyio
async def test_defender_sends_bearer_token_and_handles_unauthorized() -> None:
    seen_auth: list[str | None] = []

    def auth_handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            seen_auth.append(request.headers.get("authorization"))
            if request.headers.get("authorization") != "Bearer secret-tok":
                return httpx.Response(401, json={"detail": "Unauthorized"})
            return httpx.Response(201, json={"ok": True})
        return httpx.Response(403)

    action = {
        "action_id": "def-auth-1",
        "incident_id": "inc-1",
        "target_endpoint": "/admin",
        "action_type": "endpoint_protection",
        "expires_at": "2026-12-26T12:00:00Z",
    }
    unauth = await apply_and_verify_defence(
        action=action,
        target_url="http://127.0.0.1:8081",
        proxy_admin_url="http://127.0.0.1:8081",
        proxy_admin_token="wrong-tok",
        transport=httpx.MockTransport(auth_handler),
    )
    assert unauth["verification_status"] == "FAILED"

    authed = await apply_and_verify_defence(
        action=action,
        target_url="http://127.0.0.1:8081",
        proxy_admin_url="http://127.0.0.1:8081",
        proxy_admin_token="secret-tok",
        transport=httpx.MockTransport(auth_handler),
    )
    assert authed["verification_status"] == "APPLIED_AND_VERIFIED"
    assert "Bearer secret-tok" in seen_auth
