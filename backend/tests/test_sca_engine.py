import json
from pathlib import Path
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import app
from app.security_analysis.sca.engine import run_sca_scan
from app.security_analysis.sca.license_analyzer import classify_license

client = TestClient(app)


@pytest.mark.anyio
async def test_sca_parsers_osv_matching_licenses_and_secrets(tmp_path: Path) -> None:
    (tmp_path / "requirements.txt").write_text(
        "requests==2.25.0\nflask>=2.0.0\n",
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        json.dumps({"license": "GPL-3.0", "dependencies": {"lodash": "4.17.20"}}),
        encoding="utf-8",
    )
    (tmp_path / "pom.xml").write_text(
        "<project><dependencies><dependency><groupId>org.apache.logging.log4j</groupId>"
        "<artifactId>log4j-core</artifactId><version>2.14.1</version></dependency></dependencies></project>",
        encoding="utf-8",
    )
    (tmp_path / ".env.sample").write_text(
        'DB_PASSWORD="prod_db_password_12345"\n'
        'API_KEY="your_placeholder_key_here"\n',
        encoding="utf-8",
    )

    mock_vulns = [
        {
            "vulnerability_id": "PYSEC-2023-1",
            "aliases": ["CVE-2023-32681"],
            "severity": "HIGH",
            "fixed_versions": ["2.31.0"],
            "references": ["https://osv.dev/PYSEC-2023-1"],
        }
    ]
    with patch(
        "app.intelligence.osv_client.OsvClient.query_package",
        new=AsyncMock(return_value=mock_vulns),
    ):
        res = await run_sca_scan(
            target_dir=tmp_path,
            target_scope="lab_target",
            settings=Settings(),
            query_external_intel=True,
        )

    assert set(res.ecosystems_detected) == {"Maven", "PyPI", "npm"}
    assert res.total_dependencies == 4
    assert res.vulnerable_dependencies >= 1
    assert classify_license("MIT") == "permissive"
    assert classify_license("GPL-3.0") == "copyleft_review"
    assert classify_license(None) == "unknown"

    categories = {f.category for f in res.findings}
    assert "Vulnerable Dependency" in categories
    assert "Dependency Risk" in categories
    assert "License Compliance" in categories
    assert "Secret Exposure" in categories

    secret_findings = [f for f in res.findings if f.category == "Secret Exposure"]
    assert len(secret_findings) == 1
    assert "prod_db_password_12345" not in secret_findings[0].evidence
    assert "[REDACTED]" in secret_findings[0].evidence


def test_sca_api_endpoints() -> None:
    resp = client.post(
        "/api/v1/security-analysis/sca/scan",
        json={"target_scope": "lab_target", "query_external_intel": False},
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]

    assert client.get(f"/api/v1/security-analysis/sca/{scan_id}").status_code == 200
    assert client.get(f"/api/v1/security-analysis/sca/{scan_id}/dependencies").status_code == 200
    assert client.get(f"/api/v1/security-analysis/sca/{scan_id}/findings").status_code == 200
