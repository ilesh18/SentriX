import hashlib
import shutil
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path

from fastapi import status

from app.core.exceptions import SentrixError
from app.security.upload_guard import safe_resolve_path

CHUNK_SIZE = 64 * 1024  # 64 KB


@dataclass(frozen=True)
class ExtractionLimits:
    """Configurable safety limits for untrusted ZIP extraction."""

    max_extracted_bytes: int
    max_file_count: int
    max_directory_depth: int


def compute_sha256(file_path: Path) -> str:
    """Compute SHA-256 hex digest of a file."""
    digest = hashlib.sha256()
    with file_path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    """Detect whether a ZIP entry represents a symbolic link."""
    unix_mode = info.external_attr >> 16
    return stat.S_ISLNK(unix_mode)


def safe_extract_zip(
    archive_path: Path,
    destination_dir: Path,
    limits: ExtractionLimits,
) -> None:
    """
    Safely extract a ZIP archive into an isolated directory.

    Enforces:
    - Malformed archive detection
    - ZIP Slip / path traversal prevention
    - Symbolic link rejection
    - Maximum file count
    - Maximum directory depth
    - Maximum total extracted size (ZIP bomb protection)
    """
    if not zipfile.is_zipfile(archive_path):
        raise SentrixError(
            error="malformed_archive",
            detail="Uploaded file is not a valid ZIP archive.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    destination_dir.mkdir(parents=True, exist_ok=True)
    total_extracted_bytes = 0
    file_count = 0

    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            for info in zf.infolist():
                if _is_symlink(info):
                    raise SentrixError(
                        error="unsafe_archive_entry",
                        detail="Symbolic links are not permitted inside uploaded archives.",
                        status_code=status.HTTP_400_BAD_REQUEST,
                    )

                # Normalize backslashes and reject absolute or drive-prefixed paths
                normalized_name = info.filename.replace("\\", "/")
                if normalized_name.startswith("/") or (
                    len(normalized_name) >= 2 and normalized_name[1] == ":"
                ):
                    raise SentrixError(
                        error="path_traversal_detected",
                        detail="Archive contains an absolute path entry.",
                        status_code=status.HTTP_400_BAD_REQUEST,
                    )

                parts = [p for p in normalized_name.split("/") if p and p != "."]
                if len(parts) > limits.max_directory_depth:
                    raise SentrixError(
                        error="directory_depth_exceeded",
                        detail=f"Archive exceeds maximum directory depth of {limits.max_directory_depth}.",
                        status_code=status.HTTP_400_BAD_REQUEST,
                    )

                target_path = safe_resolve_path(destination_dir, normalized_name)

                if info.is_dir():
                    target_path.mkdir(parents=True, exist_ok=True)
                    continue

                file_count += 1
                if file_count > limits.max_file_count:
                    raise SentrixError(
                        error="file_count_exceeded",
                        detail=f"Archive exceeds maximum file count of {limits.max_file_count}.",
                        status_code=status.HTTP_400_BAD_REQUEST,
                    )

                target_path.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, target_path.open("wb") as dst:
                    while True:
                        chunk = src.read(CHUNK_SIZE)
                        if not chunk:
                            break
                        total_extracted_bytes += len(chunk)
                        if total_extracted_bytes > limits.max_extracted_bytes:
                            raise SentrixError(
                                error="zip_bomb_detected",
                                detail="Extracted archive size exceeds configured safety limit.",
                                status_code=status.HTTP_400_BAD_REQUEST,
                            )
                        dst.write(chunk)
    except SentrixError:
        shutil.rmtree(destination_dir, ignore_errors=True)
        raise
    except zipfile.BadZipFile as exc:
        shutil.rmtree(destination_dir, ignore_errors=True)
        raise SentrixError(
            error="malformed_archive",
            detail="Uploaded ZIP archive is corrupted or malformed.",
            status_code=status.HTTP_400_BAD_REQUEST,
        ) from exc
