import json
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.core.database import SessionLocal, init_db
from app.main import app
from app.models.project import ProjectRecord
from app.models.scan import FindingRecord, ScanRecord
from app.services.finding_normalizer import normalize_and_deduplicate, normalize_severity
from app.services.risk_summary import calculate_risk_summary
from app.services.scanners.base import RawFinding
from app.services.scanners.gitleaks_adapter import GitleaksAdapter, redact_secret_value
from app.services.scanners.semgrep_adapter import SemgrepAdapter
from app.services.scanners.trivy_adapter import TrivyAdapter

client = TestClient(app)


def test_list_scanners_endpoint() -> None:
    resp = client.get("/api/v1/scanners")
    assert resp.status_code == 200
    names = {item["name"] for item in resp.json()}
    assert {"semgrep", "gitleaks", "trivy", "zap"}.issubset(names)


def test_secret_redaction() -> None:
    assert "super_secret" not in redact_secret_value("super_secret_token_999")
    assert "[REDACTED]" in redact_secret_value("super_secret_token_999")


def test_severity_mapping_and_deduplication() -> None:
    assert normalize_severity("ERROR") == "High"
    assert normalize_severity("WARNING") == "Medium"
    assert normalize_severity("CRITICAL") == "Critical"

    f1 = RawFinding(
        title="SQL Injection",
        description="Unsafe query",
        severity="ERROR",
        scanner="semgrep",
        category="sast",
        rule_id="python.sql.injection",
        file_path="app/db.py",
        start_line=12,
    )
    f2 = RawFinding(
        title="SQL Injection",
        description="Unsafe query duplicate",
        severity="ERROR",
        scanner="semgrep",
        category="sast",
        rule_id="python.sql.injection",
        file_path="app/db.py",
        start_line=12,
    )
    deduped = normalize_and_deduplicate([f1, f2])
    assert len(deduped) == 1
    assert deduped[0][2] == "High"


def test_semgrep_gitleaks_trivy_parsers(tmp_path: Path) -> None:
    semgrep_json = json.dumps(
        {
            "results": [
                {
                    "check_id": "python.lang.security.audit.exec-detected",
                    "path": str(tmp_path / "app.py"),
                    "start": {"line": 10},
                    "end": {"line": 10},
                    "extra": {
                        "message": "Avoid exec()",
                        "severity": "WARNING",
                        "lines": "exec(user_input)",
                        "metadata": {"cwe": ["CWE-95"], "confidence": "HIGH"},
                    },
                }
            ]
        }
    )
    s_findings = SemgrepAdapter().parse_output(semgrep_json, tmp_path)
    assert len(s_findings) == 1
    assert s_findings[0].cwe_ids == ["CWE-95"]

    gitleaks_json = json.dumps(
        [
            {
                "RuleID": "generic-api-key",
                "Description": "Generic API Key",
                "File": str(tmp_path / "config.py"),
                "StartLine": 4,
                "EndLine": 4,
                "Secret": "sk_live_1234567890abcdef",
            }
        ]
    )
    g_findings = GitleaksAdapter().parse_output(gitleaks_json, tmp_path)
    assert len(g_findings) == 1
    assert "sk_live_1234567890abcdef" not in (g_findings[0].evidence or "")

    trivy_json = json.dumps(
        {
            "Results": [
                {
                    "Target": "requirements.txt",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-0001",
                            "PkgName": "requests",
                            "InstalledVersion": "2.25.0",
                            "FixedVersion": "2.32.0",
                            "Severity": "HIGH",
                            "Title": "SSRF in requests",
                        }
                    ],
                }
            ]
        }
    )
    t_findings = TrivyAdapter().parse_output(trivy_json)
    assert len(t_findings) == 1
    assert t_findings[0].cve_ids == ["CVE-2024-0001"]


def test_risk_summary_calculation() -> None:
    summary = calculate_risk_summary(
        [
            {"severity": "Critical", "scanner": "trivy", "category": "dependency"},
            {"severity": "High", "scanner": "gitleaks", "category": "secret"},
            {"severity": "Low", "scanner": "semgrep", "category": "sast"},
        ]
    )
    assert summary.total_findings == 3
    assert summary.critical == 1
    assert summary.high == 1
    assert summary.low == 1
    assert summary.dependency_vulnerabilities == 1
    assert summary.secret_exposures == 1


def test_scan_lifecycle_filtering_and_dast_restrictions() -> None:
    init_db()
    db = SessionLocal()
    proj_id = "proj-test-scan-01"
    scan_id = "scan-test-01"
    try:
        if not db.query(ProjectRecord).filter(ProjectRecord.id == proj_id).first():
            db.add(
                ProjectRecord(
                    id=proj_id,
                    name="test-scan-project",
                    source_type="zip_upload",
                    analysis_status="completed",
                )
            )
            db.commit()

        # DAST without authorization must be rejected
        dast_unauth = client.post(
            "/api/v1/dast/scans",
            json={
                "project_id": proj_id,
                "target_url": "http://127.0.0.1:3000",
                "authorized_confirmed": False,
            },
        )
        assert dast_unauth.status_code == 403

        # Start scan with mocked background execution
        with patch("app.api.routes.scans.execute_scan_job"):
            start_resp = client.post(
                "/api/v1/scans",
                json={"project_id": proj_id, "scanners": ["semgrep", "trivy"]},
            )
            assert start_resp.status_code == 202
            created_scan_id = start_resp.json()["id"]

        # Cancel queued scan
        cancel_resp = client.post(f"/api/v1/scans/{created_scan_id}/cancel")
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["status"] == "cancelled"

        # Seed findings for filtering & pagination test
        if not db.query(ScanRecord).filter(ScanRecord.id == scan_id).first():
            db.add(
                ScanRecord(
                    id=scan_id,
                    project_id=proj_id,
                    project_name="test-scan-project",
                    status="completed",
                    scanners_requested=["semgrep"],
                    scanner_statuses={"semgrep": "completed"},
                    risk_summary=calculate_risk_summary(
                        [{"severity": "High", "scanner": "semgrep", "category": "sast"}]
                    ).model_dump(),
                    started_at=datetime.now(timezone.utc),
                )
            )
            db.add(
                FindingRecord(
                    finding_id="find-test-01",
                    scan_id=scan_id,
                    project_id=proj_id,
                    title="Hardcoded JWT Secret",
                    description="Secret in code",
                    severity="High",
                    scanner="semgrep",
                    category="sast",
                    validation_status="Scanner reported",
                )
            )
            db.commit()

        findings_resp = client.get(
            f"/api/v1/scans/{scan_id}/findings?severity=High&search=JWT&limit=10&offset=0"
        )
        assert findings_resp.status_code == 200
        assert findings_resp.json()["total"] == 1
        assert findings_resp.json()["items"][0]["validation_status"] == "Scanner reported"

        report_resp = client.get(f"/api/v1/scans/{scan_id}/report")
        assert report_resp.status_code == 200
        assert "known_limitations" in report_resp.json()
    finally:
        db.query(FindingRecord).filter(FindingRecord.scan_id == scan_id).delete()
        db.query(ScanRecord).filter(ScanRecord.project_id == proj_id).delete()
        db.query(ProjectRecord).filter(ProjectRecord.id == proj_id).delete()
        db.commit()
        db.close()
