from datetime import datetime, timezone
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

from app.core.database import SessionLocal, init_db
from app.intelligence.base import ProviderError
from app.intelligence.cache import get_cached_payload, set_cached_payload
from app.intelligence.nvd_client import NvdClient, parse_nvd_cve
from app.intelligence.osv_client import OsvClient, infer_osv_ecosystem
from app.main import app
from app.models.intelligence import ExternalIntelligenceRecord, IntelligenceCacheRecord
from app.models.project import ProjectRecord
from app.models.scan import FindingRecord, ScanRecord

client = TestClient(app)


def test_list_intelligence_providers() -> None:
    resp = client.get("/api/v1/intelligence/providers")
    assert resp.status_code == 200
    names = {p["name"] for p in resp.json()}
    assert {"osv", "nvd"}.issubset(names)


def test_osv_ecosystem_inference() -> None:
    assert infer_osv_ecosystem("frontend/package.json") == "npm"
    assert infer_osv_ecosystem("backend/requirements.txt") == "PyPI"
    assert infer_osv_ecosystem("go.mod") == "Go"
    assert infer_osv_ecosystem("unknown.txt") is None


def test_nvd_cvss_and_cwe_parsing() -> None:
    sample = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-9999",
                    "published": "2024-01-10T00:00:00.000",
                    "lastModified": "2024-01-12T00:00:00.000",
                    "descriptions": [{"lang": "en", "value": "Sample RCE vulnerability."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "version": "3.1",
                                    "baseScore": 9.8,
                                    "baseSeverity": "CRITICAL",
                                }
                            }
                        ]
                    },
                    "weaknesses": [
                        {"description": [{"lang": "en", "value": "CWE-94"}]}
                    ],
                    "references": [{"url": "https://example.com/advisory"}],
                }
            }
        ]
    }
    parsed = parse_nvd_cve(sample)
    assert parsed is not None
    assert parsed["vulnerability_id"] == "CVE-2024-9999"
    assert parsed["cvss_score"] == 9.8
    assert parsed["cvss_version"] == "3.1"
    assert parsed["severity"] == "CRITICAL"
    assert parsed["cwe_ids"] == ["CWE-94"]


@pytest.mark.anyio
async def test_nvd_invalid_cve_rejected() -> None:
    nvd = NvdClient()
    with pytest.raises(ProviderError) as exc_info:
        await nvd.lookup_cve("NOT-A-CVE")
    assert exc_info.value.status_code == 400


@pytest.mark.anyio
async def test_osv_query_and_batch_mocked() -> None:
    osv = OsvClient()
    mock_resp = {
        "vulns": [
            {
                "id": "GHSA-xxxx-yyyy",
                "aliases": ["CVE-2024-1111"],
                "summary": "Prototype pollution",
                "affected": [
                    {
                        "versions": ["1.0.0"],
                        "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.0.1"}]}],
                    }
                ],
                "references": [{"url": "https://osv.dev/GHSA-xxxx-yyyy"}],
            }
        ]
    }
    with patch("app.intelligence.osv_client.request_json_with_retry", new=AsyncMock(return_value=mock_resp)):
        vulns = await osv.query_package("lodash", "1.0.0", "npm")
        assert len(vulns) == 1
        assert vulns[0]["fixed_versions"] == ["1.0.1"]
        assert vulns[0]["aliases"] == ["CVE-2024-1111"]


def test_cache_hit_and_miss() -> None:
    init_db()
    db = SessionLocal()
    key = "test:cache:key"
    try:
        assert get_cached_payload(db, key) is None
        set_cached_payload(db, key, "osv", {"vulns": [{"id": "OSV-1"}]}, ttl_hours=1)
        cached = get_cached_payload(db, key)
        assert cached is not None
        assert cached["vulns"][0]["id"] == "OSV-1"
    finally:
        db.query(IntelligenceCacheRecord).filter(IntelligenceCacheRecord.cache_key == key).delete()
        db.commit()
        db.close()


def test_enrich_scan_preserves_provenance_and_prevents_duplicates() -> None:
    init_db()
    db = SessionLocal()
    proj_id = "proj-intel-01"
    scan_id = "scan-intel-01"
    finding_id = "find-intel-01"
    try:
        if not db.query(ProjectRecord).filter(ProjectRecord.id == proj_id).first():
            db.add(ProjectRecord(id=proj_id, name="intel-proj", source_type="zip_upload"))
            db.commit()
        if not db.query(ScanRecord).filter(ScanRecord.id == scan_id).first():
            db.add(
                ScanRecord(
                    id=scan_id,
                    project_id=proj_id,
                    project_name="intel-proj",
                    status="completed",
                    started_at=datetime.now(timezone.utc),
                )
            )
            db.commit()
        if not db.query(FindingRecord).filter(FindingRecord.finding_id == finding_id).first():
            db.add(
                FindingRecord(
                    finding_id=finding_id,
                    scan_id=scan_id,
                    project_id=proj_id,
                    title="CVE-2024-2222: requests",
                    description="Original scanner description",
                    severity="High",
                    scanner="trivy",
                    category="dependency",
                    cve_ids=["CVE-2024-2222"],
                    file_path="requirements.txt",
                    dependency_name="requests",
                    installed_version="2.25.0",
                )
            )
            db.commit()

        mock_osv = [
            {
                "vulnerability_id": "PYSEC-2024-1",
                "aliases": ["CVE-2024-2222"],
                "description": "OSV description",
                "severity": "HIGH",
                "affected_versions": ["2.25.0"],
                "fixed_versions": ["2.32.0"],
                "references": [],
                "source_url": "https://osv.dev/vulnerability/PYSEC-2024-1",
            }
        ]
        mock_nvd = {
            "vulnerability_id": "CVE-2024-2222",
            "aliases": [],
            "description": "NVD description",
            "severity": "HIGH",
            "cvss_score": 7.5,
            "cvss_version": "3.1",
            "cwe_ids": ["CWE-918"],
            "affected_versions": [],
            "fixed_versions": [],
            "references": [],
            "source_url": "https://nvd.nist.gov/vuln/detail/CVE-2024-2222",
        }

        with patch("app.intelligence.osv_client.OsvClient.query_package", new=AsyncMock(return_value=mock_osv)), \
             patch("app.intelligence.nvd_client.NvdClient.lookup_cve", new=AsyncMock(return_value=mock_nvd)):
            resp1 = client.post(f"/api/v1/intelligence/enrich/{scan_id}")
            assert resp1.status_code == 200
            assert resp1.json()["records_created"] == 2

            # Second call must not create duplicate records
            resp2 = client.post(f"/api/v1/intelligence/enrich/{scan_id}")
            assert resp2.status_code == 200
            assert resp2.json()["records_created"] == 0

        intel_resp = client.get(f"/api/v1/intelligence/findings/{finding_id}")
        assert intel_resp.status_code == 200
        assert len(intel_resp.json()) == 2

        summary_resp = client.get(f"/api/v1/intelligence/summary/{scan_id}")
        assert summary_resp.status_code == 200
        assert summary_resp.json()["enriched_findings"] == 1
        assert "CVE-2024-2222" in summary_resp.json()["cve_identifiers"]
    finally:
        db.query(IntelligenceCacheRecord).filter(
            IntelligenceCacheRecord.cache_key.in_(["osv:PyPI:requests:2.25.0", "nvd:CVE-2024-2222"])
        ).delete(synchronize_session=False)
        db.query(ExternalIntelligenceRecord).filter(
            ExternalIntelligenceRecord.finding_id == finding_id
        ).delete()
        db.query(FindingRecord).filter(FindingRecord.finding_id == finding_id).delete()
        db.query(ScanRecord).filter(ScanRecord.id == scan_id).delete()
        db.query(ProjectRecord).filter(ProjectRecord.id == proj_id).delete()
        db.commit()
        db.close()
