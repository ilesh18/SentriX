from pathlib import Path
from typing import Tuple

PROTECTED_FILENAMES = {".env", ".env.local", ".env.production", "id_rsa"}


def validate_patch_target(
    project_root: Path,
    rel_file_path: str,
    expected_original_hash: str,
) -> Tuple[bool, str, Path | None]:
    """
    Validate that the target file exists inside project_root, is not a symlink
    or protected secret file, and matches the expected SHA-256 hash.
    """
    if not rel_file_path or rel_file_path.startswith("/") or ".." in Path(rel_file_path).parts:
        return False, "Path traversal or absolute path is not permitted.", None

    fname = Path(rel_file_path).name.lower()
    if fname in PROTECTED_FILENAMES or fname.endswith((".pem", ".key")):
        return False, f"Modification of protected file '{fname}' is prohibited.", None

    resolved_root = project_root.resolve()
    target = (resolved_root / rel_file_path).resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError:
        return False, "Target path escapes the approved project root.", None

    if not target.exists() or target.is_symlink() or not target.is_file():
        return False, "Target file does not exist or is a symbolic link.", None

    current_content = target.read_text(encoding="utf-8", errors="ignore")
    import hashlib
    current_hash = hashlib.sha256(current_content.encode("utf-8")).hexdigest()
    if current_hash != expected_original_hash:
        return False, "Stale file hash: file has been modified since patch generation.", None

    return True, "Valid", target
