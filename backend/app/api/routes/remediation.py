from pathlib import Path
from typing import List

from fastapi import APIRouter, Depends, Query, status

from app.core.config import Settings, get_settings
from app.core.exceptions import SentrixError
from app.remediation.models import PatchProposal, RemediationGenerateRequest
from app.remediation.remediation_engine import (
    apply_approved_patch,
    approve_patch,
    generate_remediation_patch,
    get_patch,
    reject_patch,
    rollback_applied_patch,
    verify_applied_patch,
)

router = APIRouter(prefix="/remediation", tags=["Remediation"])
_REPO_ROOT = Path(__file__).resolve().parents[4]


@router.post("/generate", response_model=PatchProposal, status_code=status.HTTP_201_CREATED)
async def generate(
    payload: RemediationGenerateRequest,
    settings: Settings = Depends(get_settings),
) -> PatchProposal:
    try:
        return await generate_remediation_patch(
            scan_id=payload.scan_id,
            finding_id=payload.finding_id,
            source_engine=payload.source_engine,
            project_root=_REPO_ROOT / "lab" / "target_app",
            settings=settings,
        )
    except (KeyError, FileNotFoundError) as exc:
        raise SentrixError("remediation_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc
    except ValueError as exc:
        raise SentrixError("remediation_invalid", str(exc), status.HTTP_400_BAD_REQUEST) from exc


@router.get("/{patch_id}", response_model=PatchProposal)
async def get_patch_detail(patch_id: str) -> PatchProposal:
    patch = get_patch(patch_id)
    if not patch:
        raise SentrixError("patch_not_found", f"Patch '{patch_id}' not found.", status.HTTP_404_NOT_FOUND)
    return patch


@router.get("/{patch_id}/diff")
async def get_patch_diff(patch_id: str) -> dict:
    patch = get_patch(patch_id)
    if not patch:
        raise SentrixError("patch_not_found", f"Patch '{patch_id}' not found.", status.HTTP_404_NOT_FOUND)
    return {"patch_id": patch.patch_id, "unified_diff": patch.unified_diff}


@router.post("/{patch_id}/approve", response_model=PatchProposal)
async def approve(patch_id: str, patch_hash: str = Query(...)) -> PatchProposal:
    try:
        return approve_patch(patch_id, patch_hash)
    except KeyError as exc:
        raise SentrixError("patch_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc
    except ValueError as exc:
        raise SentrixError("approval_invalid", str(exc), status.HTTP_400_BAD_REQUEST) from exc


@router.post("/{patch_id}/reject", response_model=PatchProposal)
async def reject(patch_id: str) -> PatchProposal:
    try:
        return reject_patch(patch_id)
    except KeyError as exc:
        raise SentrixError("patch_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc


@router.post("/{patch_id}/apply", response_model=PatchProposal)
async def apply(patch_id: str) -> PatchProposal:
    try:
        return apply_approved_patch(patch_id)
    except KeyError as exc:
        raise SentrixError("patch_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc
    except PermissionError as exc:
        raise SentrixError("approval_required", str(exc), status.HTTP_403_FORBIDDEN) from exc
    except ValueError as exc:
        raise SentrixError("apply_failed", str(exc), status.HTTP_400_BAD_REQUEST) from exc


@router.post("/{patch_id}/verify", response_model=PatchProposal)
async def verify(
    patch_id: str,
    settings: Settings = Depends(get_settings),
) -> PatchProposal:
    try:
        return await verify_applied_patch(patch_id, settings)
    except KeyError as exc:
        raise SentrixError("patch_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc
    except ValueError as exc:
        raise SentrixError("verify_invalid", str(exc), status.HTTP_400_BAD_REQUEST) from exc


@router.post("/{patch_id}/rollback", response_model=PatchProposal)
async def rollback(patch_id: str) -> PatchProposal:
    try:
        return rollback_applied_patch(patch_id)
    except KeyError as exc:
        raise SentrixError("patch_not_found", str(exc), status.HTTP_404_NOT_FOUND) from exc
    except ValueError as exc:
        raise SentrixError("rollback_invalid", str(exc), status.HTTP_400_BAD_REQUEST) from exc


@router.get("/{patch_id}/history", response_model=List[str])
async def history(patch_id: str) -> List[str]:
    patch = get_patch(patch_id)
    if not patch:
        raise SentrixError("patch_not_found", f"Patch '{patch_id}' not found.", status.HTTP_404_NOT_FOUND)
    return patch.history
