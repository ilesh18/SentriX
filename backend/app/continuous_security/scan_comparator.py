import hashlib
from typing import Dict, List, Set, Tuple

from app.continuous_security.models import FindingTransition


def stable_fingerprint(rule_id: str, file_path: str, category: str) -> str:
    """Compute a stable finding fingerprint independent of line-number shifts."""
    raw = f"{category}|{rule_id}|{file_path}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def compare_scan_fingerprints(
    previous_fps: Set[str],
    current_fps: Set[str],
    previously_fixed_fps: Set[str],
    scanner_completed: bool = True,
) -> Dict[str, FindingTransition]:
    """
    Deterministically classify findings across scans.
    Never marks findings FIXED if the relevant scanner failed/was incomplete.
    """
    transitions: Dict[str, FindingTransition] = {}

    if not scanner_completed:
        for fp in previous_fps | current_fps:
            transitions[fp] = "INCONCLUSIVE"
        return transitions

    for fp in current_fps:
        if fp in previous_fps:
            transitions[fp] = "PERSISTING"
        elif fp in previously_fixed_fps:
            transitions[fp] = "REINTRODUCED"
        else:
            transitions[fp] = "NEW"

    for fp in previous_fps:
        if fp not in current_fps:
            transitions[fp] = "FIXED"

    return transitions
