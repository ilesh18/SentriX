import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

from app.core.config import Settings
from app.integrations.groq_service import GroqService
from app.remediation.diff_engine import compute_unified_diff, sha256_text
from app.remediation.models import PatchProposal, RemediationApproach
from app.remediation.patch_validator import validate_patch_target
from app.security_analysis.sast.engine import get_sast_scan, run_sast_scan

_PATCHES: Dict[str, PatchProposal] = {}
_PATCH_ROOTS: Dict[str, Path] = {}
_ROLLBACK_SNAPSHOTS: Dict[str, str] = {}


def get_patch(patch_id: str) -> Optional[PatchProposal]:
    return _PATCHES.get(patch_id)


def _now() -> datetime:
    return datetime.now(timezone.utc)


async def generate_remediation_patch(
    scan_id: str,
    finding_id: str,
    source_engine: str,
    project_root: Path,
    settings: Settings,
) -> PatchProposal:
    """
    Generate a validated, human-approvable remediation patch proposal
    for an existing SAST finding.
    """
    if source_engine != "sast":
        raise ValueError("Automated source patching currently supports SAST findings; use MANUAL_REMEDIATION_REQUIRED for other engines.")

    scan = get_sast_scan(scan_id)
    if not scan:
        raise KeyError(f"SAST scan '{scan_id}' not found.")

    finding = next((f for f in scan.findings if f.finding_id == finding_id), None)
    if not finding:
        raise KeyError(f"Finding '{finding_id}' not found in scan '{scan_id}'.")

    target_path = (project_root.resolve() / finding.file_path).resolve()
    if not target_path.exists():
        raise FileNotFoundError(f"Source file '{finding.file_path}' not found.")

    original_content = target_path.read_text(encoding="utf-8", errors="ignore")
    orig_hash = sha256_text(original_content)

    approach: RemediationApproach = "SOURCE_CODE_PATCH"
    proposed_content = original_content
    explanation = finding.remediation

    # Attempt Groq-assisted patch generation, with safe deterministic fallback
    try:
        groq = GroqService(settings)
        res = await groq.complete_json(
            "defender",
            "You are SENTRIX Remediation Engineer. Fix only the reported security weakness in the provided file. Return JSON with keys: proposed_content, explanation.",
            f"Finding: {finding.title} ({finding.rule_id}) at line {finding.start_line}.\nRemediation: {finding.remediation}\nSource:\n{original_content[:4000]}",
        )
        candidate = str(res.get("proposed_content", ""))
        if candidate.strip():
            proposed_content = candidate
            explanation = str(res.get("explanation", explanation))
    except Exception:
        # Deterministic fallback for common Python SAST rules
        if finding.rule_id == "py-tls-disabled":
            proposed_content = original_content.replace("verify=False", "verify=True")
        elif finding.rule_id == "py-weak-hash":
            proposed_content = original_content.replace("hashlib.md5", "hashlib.sha256").replace("hashlib.sha1", "hashlib.sha256")
        else:
            approach = "MANUAL_REMEDIATION_REQUIRED"

    diff = compute_unified_diff(original_content, proposed_content, finding.file_path)
    patch_hash = sha256_text(diff + proposed_content)
    now = _now()
    patch = PatchProposal(
        patch_id=f"patch-{uuid.uuid4().hex[:10]}",
        scan_id=scan_id,
        finding_id=finding_id,
        source_engine=source_engine,
        approach=approach,
        target_file=finding.file_path,
        original_content=original_content,
        proposed_content=proposed_content,
        unified_diff=diff,
        original_file_hash=orig_hash,
        patch_hash=patch_hash,
        explanation=explanation,
        expected_improvement=f"Resolves {finding.rule_id} ({finding.cwe_id or 'CWE'})",
        potential_side_effects="Review diff and run unit tests before applying.",
        state="MANUAL_REMEDIATION_REQUIRED" if approach == "MANUAL_REMEDIATION_REQUIRED" else "AWAITING_APPROVAL",
        history=[f"{now.isoformat()} | GENERATED ({approach})"],
        created_at=now,
        updated_at=now,
    )
    _PATCHES[patch.patch_id] = patch
    _PATCH_ROOTS[patch.patch_id] = project_root.resolve()
    return patch


def approve_patch(patch_id: str, patch_hash: str) -> PatchProposal:
    patch = _PATCHES.get(patch_id)
    if not patch:
        raise KeyError(f"Patch '{patch_id}' not found.")
    if patch.state == "REJECTED":
        raise ValueError("Rejected patch cannot be approved.")
    if patch.patch_hash != patch_hash:
        raise ValueError("Patch hash mismatch: approval invalidated.")
    patch.state = "APPROVED"
    patch.updated_at = _now()
    patch.history.append(f"{patch.updated_at.isoformat()} | APPROVED")
    return patch


def reject_patch(patch_id: str) -> PatchProposal:
    patch = _PATCHES.get(patch_id)
    if not patch:
        raise KeyError(f"Patch '{patch_id}' not found.")
    patch.state = "REJECTED"
    patch.updated_at = _now()
    patch.history.append(f"{patch.updated_at.isoformat()} | REJECTED")
    return patch


def apply_approved_patch(patch_id: str) -> PatchProposal:
    patch = _PATCHES.get(patch_id)
    if not patch:
        raise KeyError(f"Patch '{patch_id}' not found.")
    if patch.state != "APPROVED":
        raise PermissionError("Patch must be explicitly APPROVED before application.")

    root = _PATCH_ROOTS[patch_id]
    ok, msg, target = validate_patch_target(root, patch.target_file, patch.original_file_hash)
    if not ok or target is None:
        patch.state = "FAILED"
        patch.updated_at = _now()
        patch.history.append(f"{patch.updated_at.isoformat()} | APPLY_FAILED: {msg}")
        raise ValueError(msg)

    _ROLLBACK_SNAPSHOTS[patch_id] = patch.original_content
    target.write_text(patch.proposed_content, encoding="utf-8")
    patch.state = "APPLIED"
    patch.updated_at = _now()
    patch.history.append(f"{patch.updated_at.isoformat()} | APPLIED")
    return patch


async def verify_applied_patch(patch_id: str, settings: Settings) -> PatchProposal:
    patch = _PATCHES.get(patch_id)
    if not patch:
        raise KeyError(f"Patch '{patch_id}' not found.")
    if patch.state != "APPLIED":
        raise ValueError("Patch must be APPLIED before verification.")

    root = _PATCH_ROOTS[patch_id]
    rescan = await run_sast_scan(
        target_dir=root,
        target_scope="remediation_verify",
        settings=settings,
        include_ai_explanations=False,
    )
    still_present = any(f.finding_id == patch.finding_id for f in rescan.findings)
    if not still_present:
        patch.verification_outcome = "VERIFIED"
        patch.state = "VERIFIED"
    else:
        patch.verification_outcome = "VERIFICATION_FAILED"
        patch.state = "FAILED"

    patch.updated_at = _now()
    patch.history.append(f"{patch.updated_at.isoformat()} | VERIFY: {patch.verification_outcome}")
    return patch


def rollback_applied_patch(patch_id: str) -> PatchProposal:
    patch = _PATCHES.get(patch_id)
    if not patch:
        raise KeyError(f"Patch '{patch_id}' not found.")
    snapshot = _ROLLBACK_SNAPSHOTS.get(patch_id)
    if snapshot is None:
        raise ValueError("No rollback snapshot available for this patch.")

    root = _PATCH_ROOTS[patch_id]
    target = (root / patch.target_file).resolve()
    target.write_text(snapshot, encoding="utf-8")
    patch.state = "ROLLED_BACK"
    patch.updated_at = _now()
    patch.history.append(f"{patch.updated_at.isoformat()} | ROLLED_BACK")
    return patch
