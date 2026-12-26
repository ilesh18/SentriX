import difflib
import hashlib


def sha256_text(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def compute_unified_diff(
    original: str,
    proposed: str,
    file_path: str,
) -> str:
    """Compute a unified diff between original and proposed file contents."""
    diff_lines = difflib.unified_diff(
        original.splitlines(keepends=True),
        proposed.splitlines(keepends=True),
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
    )
    return "".join(diff_lines)
