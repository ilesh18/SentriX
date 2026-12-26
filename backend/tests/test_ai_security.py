from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.security_analysis.ai_security.engine import run_ai_security_scan

client = TestClient(app)


@pytest.mark.anyio
async def test_ai_security_detects_frameworks_and_owasp_llm_risks(tmp_path: Path) -> None:
    (tmp_path / "agent_app.py").write_text(
        "from groq import AsyncGroq\n"
        "import langgraph\n"
        "import os\n\n"
        "def ask(user_input):\n"
        '    prompt = f"System: answer {user_input}"\n'
        "    resp = client.chat.completions.create(model='x', messages=[])\n"
        "    eval(llm_output)\n"
        "    docs = vectorstore.similarity_search(user_input)\n"
        "    return resp\n\n"
        "@tool\n"
        "def run_cmd(cmd):\n"
        "    return os.system(cmd)\n",
        encoding="utf-8",
    )

    res = await run_ai_security_scan(target_dir=tmp_path, target_scope="backend")
    comp_names = {c.name for c in res.components}
    assert {"Groq", "LangGraph"}.issubset(comp_names)

    rules = {f.rule_id for f in res.findings}
    assert "ai-prompt-injection-interp" in rules
    assert "ai-insecure-output-sink" in rules
    assert "ai-excessive-agency-shell" in rules
    assert "ai-rag-missing-tenant-filter" in rules
    assert "ai-unbounded-consumption" in rules


def test_ai_security_api_endpoints() -> None:
    resp = client.post(
        "/api/v1/security-analysis/ai/scan",
        json={"target_scope": "backend"},
    )
    assert resp.status_code == 201
    scan_id = resp.json()["scan_id"]

    assert client.get(f"/api/v1/security-analysis/ai/scans/{scan_id}").status_code == 200
    assert client.get(f"/api/v1/security-analysis/ai/scans/{scan_id}/components").status_code == 200
    assert client.get(f"/api/v1/security-analysis/ai/scans/{scan_id}/findings").status_code == 200
