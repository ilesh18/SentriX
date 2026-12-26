from __future__ import annotations

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.core.audit import AuditLogger
from app.core.auth import AuthContext, Role, require_role
from app.main import app


def test_readiness_endpoint_returns_ready() -> None:
    client = TestClient(app)
    resp = client.get("/api/v1/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["service"] == "SENTRIX"


def test_audit_logger_redacts_secrets() -> None:
    audit = AuditLogger()
    event = audit.record(
        actor="analyst-1",
        action="apply_policy",
        resource="/policies/p-1",
        result="success",
        metadata={
            "api_key": "super-secret-key",
            "password": "my-password",
            "nested": {"token": "abc123", "safe": "ok"},
        },
    )
    assert event.metadata["api_key"] == "[REDACTED]"
    assert event.metadata["password"] == "[REDACTED]"
    assert event.metadata["nested"]["token"] == "[REDACTED]"
    assert event.metadata["nested"]["safe"] == "ok"
    assert len(audit.list_events()) == 1


def test_rbac_enforcement_when_auth_enabled(monkeypatch) -> None:
    test_app = FastAPI()

    @test_app.get("/admin-only")
    def admin_only(auth: AuthContext = Depends(require_role(Role.ADMINISTRATOR))):
        return {"actor": auth.actor, "role": auth.role.value}

    monkeypatch.setenv("AUTH_ENABLED", "true")
    monkeypatch.setenv("SENTRIX_ADMIN_TOKEN", "admin-tok")
    monkeypatch.setenv("SENTRIX_VIEWER_TOKEN", "viewer-tok")

    client = TestClient(test_app)

    # Missing token -> 401
    assert client.get("/admin-only").status_code == 401

    # Invalid token -> 403
    assert (
        client.get(
            "/admin-only", headers={"Authorization": "Bearer wrong"}
        ).status_code
        == 403
    )

    # Insufficient role -> 403
    assert (
        client.get(
            "/admin-only", headers={"Authorization": "Bearer viewer-tok"}
        ).status_code
        == 403
    )

    # Admin token -> 200
    resp = client.get(
        "/admin-only", headers={"Authorization": "Bearer admin-tok"}
    )
    assert resp.status_code == 200
    assert resp.json()["role"] == "Administrator"
