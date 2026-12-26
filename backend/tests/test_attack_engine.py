import httpx
import pytest

from app.agents.attack_engine import run_real_attack_validation
from app.agents.recon_engine import ReconValidationError
from app.core.config import Settings
from app.services.telemetry import get_recent_telemetry


@pytest.mark.anyio
async def test_attack_agent_validation_and_telemetry() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "OPTIONS":
            return httpx.Response(200, headers={"Allow": "GET, POST, TRACE"})
        if request.url.path == "/":
            return httpx.Response(200, headers={"Server": "nginx/1.25"}, text="home")
        if request.url.path == "/login":
            return httpx.Response(200, text="login page")
        if request.url.path == "/openapi.json":
            return httpx.Response(200, text="{}")
        if request.url.path == "/search":
            q = request.url.params.get("q", "")
            return httpx.Response(200, text=f"Results for {q}")
        return httpx.Response(404)

    recon_report = {
        "endpoints": [
            {"path": "/", "query_params": [], "is_auth_route": False},
            {"path": "/login", "query_params": [], "is_auth_route": True},
            {"path": "/openapi.json", "query_params": [], "is_auth_route": False},
            {"path": "/search", "query_params": ["q"], "is_auth_route": False},
        ]
    }

    res = await run_real_attack_validation(
        target_url="http://127.0.0.1:3000",
        authorized=True,
        recon_report=recon_report,
        settings=Settings(groq_api_key_red_2=""),
        max_requests=20,
        transport=httpx.MockTransport(handler),
    )

    assert res["tests_executed"] > 0
    assert res["endpoints_tested"] == 4
    titles = {f["title"] for f in res["findings"]}
    assert "Missing Recommended Security Headers" in titles
    assert "Server / Framework Version Disclosure" in titles
    assert "Publicly Accessible API Documentation" in titles
    assert "Authentication Endpoint Identified" in titles
    assert "Potentially Unnecessary HTTP Methods Allowed" in titles
    assert "Unescaped Input Reflection Observed" in titles
    assert res["groq_summary"]["ai_available"] is False
    assert len(get_recent_telemetry(limit=10)) > 0


@pytest.mark.anyio
async def test_attack_agent_rejects_unauthorized_target() -> None:
    with pytest.raises(ReconValidationError):
        await run_real_attack_validation(
            target_url="https://example.com",
            authorized=True,
            recon_report={"endpoints": []},
            settings=Settings(),
        )


@pytest.mark.anyio
async def test_attack_agent_respects_request_limit_and_timeout() -> None:
    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout")

    res = await run_real_attack_validation(
        target_url="http://127.0.0.1:3000",
        authorized=True,
        recon_report={"endpoints": [{"path": "/"}, {"path": "/a"}, {"path": "/b"}]},
        settings=Settings(),
        max_requests=2,
        transport=httpx.MockTransport(timeout_handler),
    )
    assert res["tests_executed"] == 2
    assert len(res["errors"]) >= 1
