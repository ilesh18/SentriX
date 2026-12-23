import io
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, get_settings
from app.core.exceptions import SentrixError
from app.main import app
from app.security.zip_extractor import ExtractionLimits, safe_extract_zip


def _build_zip_bytes(files: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path, content in files.items():
            zf.writestr(path, content)
    return buf.getvalue()


@pytest.fixture
def isolated_client(tmp_path: Path):
    test_settings = Settings(
        upload_staging_dir=str(tmp_path / "uploads"),
        max_upload_size_mb=1,
        max_extracted_size_mb=2,
        max_file_count=50,
        max_directory_depth=10,
    )
    app.dependency_overrides[get_settings] = lambda: test_settings
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()


def test_valid_zip_upload_and_intelligence_profile(isolated_client: TestClient) -> None:
    archive = _build_zip_bytes(
        {
            "frontend/package.json": json.dumps(
                {"dependencies": {"react": "^19.0.0", "next": "^15.0.0"}}
            ),
            "frontend/src/App.tsx": "export function App() { return null; }",
            "backend/requirements.txt": "fastapi==0.115.0\nsqlalchemy==2.0.35\n",
            "backend/app/routes.py": '@router.get("/api/v1/items")\ndef items(): pass\n',
            ".env": "SECRET_KEY=super_secret_do_not_expose_12345\n",
        }
    )

    resp = isolated_client.post(
        "/api/v1/projects/upload",
        files={"file": ("sample-app.zip", archive, "application/zip")},
        data={"project_name": "Sample Fullstack App"},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["name"] == "Sample Fullstack App"
    assert data["analysis_status"] == "completed"
    assert data["file_count"] == 5
    assert "Python" in data["languages"]
    assert "TypeScript" in data["languages"]
    assert "React" in data["frameworks"]
    assert "FastAPI" in data["frameworks"]
    assert "frontend/package.json" in data["intelligence_profile"]["manifests"]
    assert "backend/requirements.txt" in data["intelligence_profile"]["manifests"]
    assert ".env" in data["intelligence_profile"]["components"]["env_files"]
    # Ensure secret value is never leaked in response
    assert "super_secret_do_not_expose_12345" not in resp.text

    project_id = data["id"]

    # Retrieve project details
    get_resp = isolated_client.get(f"/api/v1/projects/{project_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == project_id

    # Retrieve structure tree
    tree_resp = isolated_client.get(f"/api/v1/projects/{project_id}/structure")
    assert tree_resp.status_code == 200
    tree = tree_resp.json()["structure_tree"]
    assert tree["type"] == "directory"

    # Delete project
    del_resp = isolated_client.delete(f"/api/v1/projects/{project_id}")
    assert del_resp.status_code == 204
    assert isolated_client.get(f"/api/v1/projects/{project_id}").status_code == 404


def test_reject_non_zip_upload(isolated_client: TestClient) -> None:
    resp = isolated_client.post(
        "/api/v1/projects/upload",
        files={"file": ("malware.exe", b"MZ...", "application/octet-stream")},
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "unsupported_file_type"


def test_reject_malformed_zip(isolated_client: TestClient) -> None:
    resp = isolated_client.post(
        "/api/v1/projects/upload",
        files={"file": ("broken.zip", b"not-a-zip-archive", "application/zip")},
    )
    assert resp.status_code == 400
    assert resp.json()["error"] == "malformed_archive"


def test_reject_oversized_upload(isolated_client: TestClient) -> None:
    oversized = b"0" * (1024 * 1024 + 100)
    resp = isolated_client.post(
        "/api/v1/projects/upload",
        files={"file": ("huge.zip", oversized, "application/zip")},
    )
    assert resp.status_code == 413
    assert resp.json()["error"] == "invalid_file_size"


def test_reject_zip_slip_attack(tmp_path: Path) -> None:
    zip_path = tmp_path / "slip.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        zf.writestr("../../evil.txt", "pwned")

    with pytest.raises(SentrixError) as exc_info:
        safe_extract_zip(
            zip_path,
            tmp_path / "out",
            ExtractionLimits(
                max_extracted_bytes=1024 * 1024,
                max_file_count=100,
                max_directory_depth=10,
            ),
        )
    assert exc_info.value.error == "path_traversal_detected"


def test_reject_excessive_file_count(tmp_path: Path) -> None:
    zip_path = tmp_path / "many.zip"
    with zipfile.ZipFile(zip_path, "w") as zf:
        for i in range(15):
            zf.writestr(f"file_{i}.txt", "ok")

    with pytest.raises(SentrixError) as exc_info:
        safe_extract_zip(
            zip_path,
            tmp_path / "out",
            ExtractionLimits(
                max_extracted_bytes=1024 * 1024,
                max_file_count=10,
                max_directory_depth=10,
            ),
        )
    assert exc_info.value.error == "file_count_exceeded"
