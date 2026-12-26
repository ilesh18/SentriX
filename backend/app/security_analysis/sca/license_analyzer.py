from typing import Optional

COPYLEFT_LICENSES = {"GPL", "GPL-2.0", "GPL-3.0", "AGPL", "AGPL-3.0", "LGPL"}
PERMISSIVE_LICENSES = {"MIT", "APACHE-2.0", "BSD-2-CLAUSE", "BSD-3-CLAUSE", "ISC", "MPL-2.0"}


def classify_license(license_str: Optional[str]) -> str:
    """Classify declared license into permissive, copyleft-review, or unknown."""
    if not license_str or not license_str.strip():
        return "unknown"
    upper = license_str.strip().upper()
    if any(cp in upper for cp in COPYLEFT_LICENSES):
        return "copyleft_review"
    if upper in PERMISSIVE_LICENSES or "MIT" in upper or "APACHE" in upper or "BSD" in upper:
        return "permissive"
    return "review_required"
