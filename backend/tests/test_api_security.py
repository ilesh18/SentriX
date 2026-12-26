import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.recon_engine import ReconValidationError
from app.main import app
from app.security_analysis.api_security.engine import run_api_security_scan

client = TestClient(app)


@pytest.mark.anyio
async def test_api_security_openapi_cors_and_owasp_mapping() -> None:
    sample_spec = {
        "openapi": "3.0.3",
        "paths": {
            "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/admin/users": {"get": {"responses": {"200": {"description": "admin"}}}},
            "/items/{item_id}": {
                "get": {
                    "parameters": [{"name": "item_id", "in": "path"}],
                    "security": [{"BearerAuth": []}],
                    "responses": {"200": {"description": "item"}},
                }
            },
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/openapi.json":
            return httpx.Response(200, json=sample_spec)
        if request.url.path == "/":
            return httpx.Response(
                200,
                headers={"Access-Control-Allow-Origin": "*"},
                text="ok",
            )
        return httpx.Response(404)

    res = await run_api_security_scan(
        target_url="http://127.0.0.1:8081",
        authorized=True,
        transport=httpx.MockTransport(handler),
    )
    assert res.openapi_version == "3.0.3"
    assert res.total_endpoints == 3
    assert res.unauthenticated_endpoints == 2

    rules = {f.rule_id for f in res.findings}
    assert "api-missing-auth" in rules
    assert "api-bola-candidate" in rules
    assert "api-permissive-cors" in rules


@pytest.mark.anyio
async def test_api_security_rejects_public_and_unauthorized_targets() -> None:
    with pytest.raises(ReconValidationError):
        await run_api_security_scan(target_url="https://example.com", authorized=True)

    resp = client.post(
        "/api/v1/security-analysis/api/scan",
        json={"target_url": "http://127.0.0.1:8081", "authorized": False},
    )
    assert resp.status_code == 403
