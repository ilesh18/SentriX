from pathlib import Path

import pytest

from app.core.config import Settings
from app.remediation.patch_validator import validate_patch_target
from app.remediation.remediation_engine import (
    apply_approved_patch,
    approve_patch,
    generate_remediation_patch,
    reject_patch,
    rollback_applied_patch,
    verify_applied_patch,
)
from app.security_analysis.sast.engine import run_sast_scan


def test_patch_validator_blocks_traversal_and_protected_files(tmp_path: Path) -> None:
    (tmp_path / ".env").write_text("SECRET=123\n", encoding="utf-8")
    ok_env, msg_env, _ = validate_patch_target(tmp_path, ".env", "abc")
    assert ok_env is False
    assert "protected" in msg_env.lower()

    ok_trav, msg_trav, _ = validate_patch_target(tmp_path, "../../etc/passwd", "abc")
    assert ok_trav is False
    assert "traversal" in msg_trav.lower()


@pytest.mark.anyio
async def test_full_remediation_lifecycle_approve_apply_verify_rollback(tmp_path: Path) -> None:
    vuln_file = tmp_path / "client.py"
    original_code = "import requests\nrequests.get('https://example.com', verify=False)\n"
    vuln_file.write_text(original_code, encoding="utf-8")

    sast_res = await run_sast_scan(
        target_dir=tmp_path,
        target_scope="lab_target",
        settings=Settings(),
        include_ai_explanations=False,
    )
    tls_finding = next(f for f in sast_res.findings if f.rule_id == "py-tls-disabled")

    patch = await generate_remediation_patch(
        scan_id=sast_res.scan_id,
        finding_id=tls_finding.finding_id,
        source_engine="sast",
        project_root=tmp_path,
        settings=Settings(groq_api_key_blue_3=""),
    )
    assert patch.state == "AWAITING_APPROVAL"
    assert "-requests.get('https://example.com', verify=False)" in patch.unified_diff
    assert "+requests.get('https://example.com', verify=True)" in patch.unified_diff

    # Unapproved patch cannot be applied
    with pytest.raises(PermissionError):
        apply_approved_patch(patch.patch_id)

    # Wrong hash invalidates approval
    with pytest.raises(ValueError):
        approve_patch(patch.patch_id, "wrong-hash")

    # Approve with exact hash, apply, verify, then rollback
    approve_patch(patch.patch_id, patch.patch_hash)
    apply_approved_patch(patch.patch_id)
    assert "verify=True" in vuln_file.read_text(encoding="utf-8")

    verified = await verify_applied_patch(patch.patch_id, Settings())
    assert verified.verification_outcome == "VERIFIED"
    assert verified.state == "VERIFIED"

    rolled = rollback_applied_patch(patch.patch_id)
    assert rolled.state == "ROLLED_BACK"
    assert vuln_file.read_text(encoding="utf-8") == original_code


@pytest.mark.anyio
async def test_rejected_patch_cannot_be_approved(tmp_path: Path) -> None:
    vuln_file = tmp_path / "hasher.py"
    vuln_file.write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    sast_res = await run_sast_scan(tmp_path, "lab_target", Settings(), False)
    finding = sast_res.findings[0]
    patch = await generate_remediation_patch(
        sast_res.scan_id, finding.finding_id, "sast", tmp_path, Settings(groq_api_key_blue_3="")
    )
    reject_patch(patch.patch_id)
    with pytest.raises(ValueError):
        approve_patch(patch.patch_id, patch.patch_hash)
