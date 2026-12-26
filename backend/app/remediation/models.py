from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, Field

PatchState = Literal[
    "GENERATED",
    "VALIDATING",
    "VALIDATED",
    "AWAITING_APPROVAL",
    "APPROVED",
    "REJECTED",
    "APPLYING",
    "APPLIED",
    "VERIFYING",
    "VERIFIED",
    "FAILED",
    "ROLLED_BACK",
    "MANUAL_REMEDIATION_REQUIRED",
]

RemediationApproach = Literal[
    "SOURCE_CODE_PATCH",
    "DEPENDENCY_UPGRADE",
    "CONFIGURATION_CHANGE",
    "API_POLICY_CHANGE",
    "AI_TOOL_PERMISSION_CHANGE",
    "MANUAL_REMEDIATION_REQUIRED",
]

VerificationOutcome = Literal[
    "VERIFIED",
    "PARTIALLY_VERIFIED",
    "VERIFICATION_FAILED",
    "INCONCLUSIVE",
]


class RemediationGenerateRequest(BaseModel):
    """Request to generate a remediation patch for an existing finding."""

    scan_id: str = Field(..., min_length=1)
    finding_id: str = Field(..., min_length=1)
    source_engine: Literal["sast", "sca", "api", "ai"] = Field(default="sast")


class PatchProposal(BaseModel):
    """Structured remediation patch proposal with integrity hashes and audit history."""

    patch_id: str
    scan_id: str
    finding_id: str
    source_engine: str
    approach: RemediationApproach
    target_file: str
    original_content: str
    proposed_content: str
    unified_diff: str
    original_file_hash: str
    patch_hash: str
    explanation: str
    expected_improvement: str
    potential_side_effects: str
    state: PatchState = "AWAITING_APPROVAL"
    verification_outcome: Optional[VerificationOutcome] = None
    history: List[str] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime
