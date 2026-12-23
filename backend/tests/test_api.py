from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.core.exceptions import SentrixError
from app.security.upload_guard import safe_resolve_path, validate_archive_upload

client = TestClient(app)


def test_health_check() -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "SENTRIX"


def test_list_projects() -> None:
    response = client.get("/api/v1/projects")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_list_scans() -> None:
    response = client.get("/api/v1/scans")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_safe_resolve_path_blocks_traversal(tmp_path: Path) -> None:
    with pytest.raises(SentrixError) as exc_info:
        safe_resolve_path(tmp_path, "../../etc/passwd")
    assert exc_info.value.error == "path_traversal_detected"


def test_validate_archive_upload_rejects_non_zip() -> None:
    with pytest.raises(SentrixError) as exc_info:
        validate_archive_upload("payload.exe", 1024, 50)
    assert exc_info.value.error == "unsupported_file_type"
