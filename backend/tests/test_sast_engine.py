from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import app
from app.security_analysis.sast.engine import run_sast_scan

client = TestClient(app)


@pytest.mark.anyio
async def test_sast_detects_python_js_ts_and_redacts_secrets(tmp_path: Path) -> None:
    (tmp_path / "vuln.py").write_text(
        'import os, hashlib, pickle\n'
        'user_input = request.args.get("cmd")\n'
        'os.system(user_input)\n'
        'eval(user_input)\n'
        'cursor.execute(f"SELECT * FROM users WHERE name = {user_input}")\n'
        'hashlib.md5(b"data")\n'
        'pickle.loads(b"data")\n'
        'api_key = "sk_live_1234567890abcdef"\n',
        encoding="utf-8",
    )
    (tmp_path / "app.ts").write_text(
        'const x = eval("1+1");\n'
        'document.body.innerHTML = userInput;\n',
        encoding="utf-8",
    )
    (tmp_path / "safe.py").write_text(
        'import hashlib\n'
        'api_key = "your_placeholder_key_here"\n'
        'digest = hashlib.sha256(b"ok").hexdigest()\n',
        encoding="utf-8",
    )
    (tmp_path / "notes.md").write_text("# readme\n", encoding="utf-8")

    res = await run_sast_scan(
        target_dir=tmp_path,
        target_scope="lab_target",
        settings=Settings(groq_api_key_blue_2=""),
        include_ai_explanations=True,
    )
    assert res.files_analyzed == 3
    assert set(res.languages_detected) == {"Python", "TypeScript"}
    assert "notes.md" in res.unsupported_files

    rule_ids = {f.rule_id for f in res.findings}
    assert "py-cmd-exec" in rule_ids
    assert "py-dynamic-exec" in rule_ids
    assert "py-sql-injection" in rule_ids
    assert "py-weak-hash" in rule_ids
    assert "py-unsafe-deserial" in rule_ids
    assert "js-eval" in rule_ids
    assert "js-xss-innerhtml" in rule_ids
    assert "secret-api-key" in rule_ids

    # Ensure secret is redacted and placeholder in safe.py is ignored
    secret_findings = [f for f in res.findings if f.rule_id == "secret-api-key"]
    assert len(secret_findings) == 1
    assert "sk_live_1234567890abcdef" not in secret_findings[0].redacted_snippet
    assert "[REDACTED]" in secret_findings[0].redacted_snippet
    assert all(f.file_path != "safe.py" for f in res.findings)


def test_sast_api_endpoints() -> None:
    resp = client.post(
        "/api/v1/security-analysis/sast/scan",
        json={"target_scope": "lab_target", "include_ai_explanations": False},
    )
    assert resp.status_code == 201
    data = resp.json()
    scan_id = data["scan_id"]

    get_resp = client.get(f"/api/v1/security-analysis/sast/{scan_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id

    findings_resp = client.get(f"/api/v1/security-analysis/sast/{scan_id}/findings")
    assert findings_resp.status_code == 200
    assert isinstance(findings_resp.json(), list)
