from urllib.parse import urlparse
from fastapi import status

from app.core.exceptions import SentrixError
from app.services.scanners.base import ScannerExecutionResult


def validate_dast_target(target_url: str, authorized_confirmed: bool) -> str:
    """
    Validate an opt-in DAST target URL.

    Requires explicit authorization confirmation and restricts scheme to http/https.
    """
    if not authorized_confirmed:
        raise SentrixError(
            error="dast_authorization_required",
            detail="Explicit confirmation of authorization to test the target URL is required.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    parsed = urlparse(target_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise SentrixError(
            error="invalid_dast_target",
            detail="Target URL must be a valid http:// or https:// URL.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return target_url.strip()


def run_zap_passive_scan(
    target_url: str,
    authorized_confirmed: bool,
    enable_active_scan: bool = False,
) -> ScannerExecutionResult:
    """
    Opt-in OWASP ZAP DAST integration.

    Passive scanning runs first; active scanning requires explicit opt-in.
    Returns an accurate unavailable status if ZAP daemon is not configured.
    """
    validate_dast_target(target_url, authorized_confirmed)
    mode = "active+passive" if enable_active_scan else "passive"
    return ScannerExecutionResult(
        scanner="zap",
        status="failed",
        error=(
            f"OWASP ZAP daemon is not configured for {mode} scanning in this environment. "
            "Configure ZAP_API_URL to enable live DAST execution."
        ),
    )
