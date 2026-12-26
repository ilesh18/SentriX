import httpx
import pytest
from fastapi.testclient import TestClient

from app.agents.recon_engine import (
    ReconValidationError,
    run_real_reconnaissance,
    validate_recon_target,
)
from app.core.config import Settings
from app.main import app

client = TestClient(app)


def test_target_validation_and_ssrf_prevention() -> None:
    assert validate_recon_target("http://127.0.0.1:3000/", True) == "http://127.0.0.1:3000"
    assert validate_recon_target("http://localhost:8000", True) == "http://localhost:8000"

    with pytest.raises(ReconValidationError):
        validate_recon_target("http://127.0.0.1:3000", False)

    with pytest.raises(ReconValidationError):
        validate_recon_target("https://example.com", True)

    with pytest.raises(ReconValidationError):
        validate_recon_target("http://169.254.169.254/latest/meta-data/", True)


@pytest.mark.anyio
async def test_real_recon_discovery_and_groq_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/":
            return httpx.Response(
                200,
                headers={"Server": "nginx/1.25", "X-Frame-Options": "DENY", "content-type": "text/html"},
                text='<html><body><a href="/about">About</a><form action="/login"></form></body></html>',
            )
        if path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /admin\n")
        if path == "/sitemap.xml":
            return httpx.Response(
                200,
                text="<urlset><url><loc>http://127.0.0.1:3000/api/v1/items</loc></url></urlset>",
            )
        if path == "/redirect-ext":
            return httpx.Response(302, headers={"location": "https://evil.example.com"})
        if path in ("/about", "/admin", "/api/v1/items", "/login"):
            return httpx.Response(200, text="ok")
        return httpx.Response(404, text="not found")

    transport = httpx.MockTransport(handler)
    settings = Settings(groq_api_key_red_1="", groq_api_key_blue_1="")
    result = await run_real_reconnaissance(
        target_url="http://127.0.0.1:3000",
        authorized=True,
        settings=settings,
        max_requests=15,
        transport=transport,
    )

    assert result["target_available"] is True
    paths = {ep["path"] for ep in result["endpoints"]}
    assert {"/", "/about", "/admin", "/api/v1/items", "/login"}.issubset(paths)
    assert any(t["name"] == "nginx/1.25" for t in result["technologies"])
    assert result["groq_analysis"]["ai_available"] is False


@pytest.mark.anyio
async def test_recon_timeout_and_request_limit() -> None:
    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("Simulated timeout")

    result = await run_real_reconnaissance(
        target_url="http://127.0.0.1:3000",
        authorized=True,
        settings=Settings(),
        max_requests=3,
        transport=httpx.MockTransport(timeout_handler),
    )
    assert result["attack_surface"]["requests_made"] == 3
    assert len(result["errors"]) == 3


def test_recon_endpoint_rejects_unauthorized_target() -> None:
    resp = client.post(
        "/api/v1/command-centre/recon",
        json={"target_url": "https://example.com", "authorized": True},
    )
    assert resp.status_code == 403
