from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_command_centre_status() -> None:
    resp = client.get("/api/v1/command-centre/status")
    assert resp.status_code == 200
    data = resp.json()
    assert "system_metrics" in data
    assert "telemetry" in data


def test_simulation_requires_authorization() -> None:
    resp = client.post(
        "/api/v1/command-centre/simulate",
        json={"target_url": "http://127.0.0.1:3000", "authorized": False},
    )
    assert resp.status_code == 403


def test_six_agent_simulation_and_defender_approval_rollback() -> None:
    resp = client.post(
        "/api/v1/command-centre/simulate",
        json={
            "target_url": "http://127.0.0.1:3000",
            "authorized": True,
            "defender_approved": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    sim_id = data["simulation_id"]
    assert data["agent_statuses"]["recon"] == "completed"
    assert data["agent_statuses"]["attack"] == "completed"
    assert data["agent_statuses"]["sentinel"] == "completed"
    assert data["agent_statuses"]["investigator"] == "completed"
    assert data["agent_statuses"]["defender"] in ("awaiting_approval", "completed")
    assert data["agent_statuses"]["forensics"] == "completed"

    # Approve defender action
    approve_resp = client.post(
        f"/api/v1/command-centre/simulations/{sim_id}/defender/approve?approve=true"
    )
    assert approve_resp.status_code == 200
    assert approve_resp.json()["defender_outcome"]["status"] == "applied"

    # Rollback defender action
    rb_resp = client.post(
        f"/api/v1/command-centre/simulations/{sim_id}/defender/approve?approve=false"
    )
    assert rb_resp.status_code == 200
    assert rb_resp.json()["defender_outcome"]["status"] == "rolled_back"
