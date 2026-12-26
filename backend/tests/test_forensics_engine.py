import pytest

from app.agents.forensics_engine import (
    render_markdown_report,
    run_forensics_collection,
    verify_evidence_integrity,
)
from app.core.config import Settings


@pytest.mark.anyio
async def test_forensics_evidence_integrity_and_markdown_export() -> None:
    state = {
        "simulation_id": "sim-forensic-01",
        "target_url": "http://127.0.0.1:3000",
        "recon_report": {
            "target_url": "http://127.0.0.1:3000",
            "target_available": True,
            "endpoints": [{"path": "/login"}],
            "technologies": [{"name": "nginx"}],
            "attack_surface": {"collected_at": "2026-12-25T10:00:00Z"},
        },
        "attack_results": [
            {
                "finding_id": "atk-1",
                "title": "Missing Security Headers",
                "detected_at": "2026-12-25T10:00:05Z",
            }
        ],
        "sentinel_alerts": [
            {
                "alert_id": "alt-1",
                "title": "Repeated Auth Failures",
                "timestamp": "2026-12-25T10:00:10Z",
            }
        ],
        "investigation_report": {
            "highest_severity": "High",
            "incidents": [
                {
                    "incident_id": "inc-1",
                    "root_cause": "Brute force probe",
                    "investigated_at": "2026-12-25T10:00:15Z",
                }
            ],
        },
        "defender_outcome": {
            "status": "applied",
            "actions": [
                {
                    "action_id": "def-1",
                    "action_type": "rate_limit",
                    "target_endpoint": "/login",
                    "verification_status": "APPLIED_AND_VERIFIED",
                    "applied_at": "2026-12-25T10:00:20Z",
                }
            ],
        },
        "timeline": [
            {"ts": "2026-12-25T10:00:20Z", "agent": "defender", "event": "Applied"},
            {"ts": "2026-12-25T10:00:00Z", "agent": "recon", "event": "Started"},
        ],
    }

    report = await run_forensics_collection(state, Settings(groq_api_key_blue_4=""))
    assert report["evidence_count"] == 5
    assert report["integrity_verified"] is True
    assert report["ai_narrative"]["ai_available"] is False
    assert report["timeline"][0]["agent"] == "recon"
    assert report["timeline"][1]["agent"] == "defender"

    # Tamper detection
    tampered = dict(report["evidence_records"][0])
    tampered["content"] = {"tampered": True}
    assert verify_evidence_integrity(tampered) is False

    md = render_markdown_report(report)
    assert "# SENTRIX Forensic Incident Report — sim-forensic-01" in md
    assert "## 11. Evidence Register" in md


@pytest.mark.anyio
async def test_forensics_records_missing_evidence() -> None:
    report = await run_forensics_collection(
        {"simulation_id": "sim-empty", "target_url": "http://127.0.0.1:3000"},
        Settings(),
    )
    assert report["evidence_count"] == 0
    assert "Reconnaissance report unavailable." in report["missing_evidence"]
