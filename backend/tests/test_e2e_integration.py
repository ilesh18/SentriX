from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_telemetry_ingest_and_websocket_stream() -> None:
    ingest_resp = client.post(
        "/api/v1/command-centre/telemetry/ingest",
        json={
            "method": "POST",
            "path": "/login",
            "status_code": 401,
            "source_ip": "127.0.0.1",
            "source": "reverse_proxy",
        },
    )
    assert ingest_resp.status_code == 200
    assert ingest_resp.json()["recorded"] is True

    with client.websocket_connect("/api/v1/command-centre/ws/events") as ws:
        msg = ws.receive_json()
        assert "system_metrics" in msg
        assert "telemetry" in msg


def test_e2e_simulation_and_forensic_report_downloads() -> None:
    sim_resp = client.post(
        "/api/v1/command-centre/simulate",
        json={
            "target_url": "http://127.0.0.1:8081",
            "authorized": True,
            "defender_approved": False,
        },
    )
    assert sim_resp.status_code == 200
    sim_id = sim_resp.json()["simulation_id"]

    json_report = client.get(
        f"/api/v1/command-centre/simulations/{sim_id}/forensics/report?format=json"
    )
    assert json_report.status_code == 200
    assert json_report.json()["simulation_id"] == sim_id

    md_report = client.get(
        f"/api/v1/command-centre/simulations/{sim_id}/forensics/report?format=markdown"
    )
    assert md_report.status_code == 200
    assert f"# SENTRIX Forensic Incident Report — {sim_id}" in md_report.text
