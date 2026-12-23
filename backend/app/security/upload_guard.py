import re
from pathlib import Path

from fastapi import status

from app.core.exceptions import SentrixError

ALLOWED_ARCHIVE_EXTENSIONS = {".zip"}
SAFE_FILENAME_PATTERN = re.compile(r"^[a-zA-Z0-9._-]+$")


def sanitize_filename(filename: str) -> str:
    """Sanitize a user-supplied filename to prevent path injection."""
    base_name = Path(filename).name.strip()
    if not base_name or not SAFE_FILENAME_PATTERN.match(base_name):
        raise SentrixError(
            error="invalid_filename",
            detail="Filename contains unsupported characters or is empty.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return base_name


def safe_resolve_path(base_dir: Path, target_path: str) -> Path:
    """Resolve a target path and ensure it remains strictly inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = (resolved_base / target_path).resolve()

    if resolved_base != resolved_target and resolved_base not in resolved_target.parents:
        raise SentrixError(
            error="path_traversal_detected",
            detail="Target path escapes the designated staging directory.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )
    return resolved_target


def validate_archive_upload(filename: str, size_bytes: int, max_size_mb: int) -> str:
    """Validate uploaded archive metadata before staging as untrusted data."""
    clean_name = sanitize_filename(filename)
    ext = Path(clean_name).suffix.lower()
    if ext not in ALLOWED_ARCHIVE_EXTENSIONS:
        raise SentrixError(
            error="unsupported_file_type",
            detail=f"Only {', '.join(ALLOWED_ARCHIVE_EXTENSIONS)} archives are supported.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    max_bytes = max_size_mb * 1024 * 1024
    if size_bytes <= 0 or size_bytes > max_bytes:
        raise SentrixError(
            error="invalid_file_size",
            detail=f"Archive size must be between 1 byte and {max_size_mb} MB.",
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
        )
    return clean_name
