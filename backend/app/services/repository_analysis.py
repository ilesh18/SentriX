import json
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Set

EXCLUDED_DIRS: Set[str] = {
    ".git",
    "node_modules",
    "vendor",
    "build",
    "dist",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".cache",
}

LANGUAGE_BY_EXT: Dict[str, str] = {
    ".py": "Python",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".c": "C",
    ".h": "C/C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".go": "Go",
    ".php": "PHP",
    ".rb": "Ruby",
    ".rs": "Rust",
    ".cs": "C#",
    ".kt": "Kotlin",
    ".swift": "Swift",
    ".sql": "SQL",
    ".sh": "Shell",
    ".html": "HTML",
    ".css": "CSS",
}

MANIFEST_FILES: Set[str] = {
    "package.json",
    "requirements.txt",
    "pyproject.toml",
    "pipfile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
    "cargo.toml",
    "go.mod",
    "composer.json",
    "gemfile",
}

SENSITIVE_FILENAME_PATTERNS = (".env", ".pem", ".key", "id_rsa", "credentials")

ROUTE_PATTERNS = [
    re.compile(r'@(?:app|router)\.(get|post|put|delete|patch)\(\s*["\']([^"\']+)["\']'),
    re.compile(r'(?:app|router)\.(get|post|put|delete|patch)\(\s*["\']([^"\']+)["\']'),
    re.compile(r'@(?:Get|Post|Put|Delete|Patch)Mapping\(\s*["\']([^"\']+)["\']'),
]


def _is_sensitive_file(filename: str) -> bool:
    lowered = filename.lower()
    return any(
        lowered == pat or lowered.startswith(f"{pat}.") or lowered.endswith(pat)
        for pat in SENSITIVE_FILENAME_PATTERNS
    )


def _detect_frameworks_from_package_json(path: Path, frameworks: Set[str]) -> None:
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except (json.JSONDecodeError, OSError):
        return
    deps: Dict[str, Any] = {}
    deps.update(data.get("dependencies", {}) or {})
    deps.update(data.get("devDependencies", {}) or {})

    mapping = {
        "react": "React",
        "next": "Next.js",
        "vue": "Vue",
        "@angular/core": "Angular",
        "express": "Express",
        "fastify": "Fastify",
        "@nestjs/core": "NestJS",
        "tailwindcss": "Tailwind CSS",
    }
    for pkg, name in mapping.items():
        if pkg in deps:
            frameworks.add(name)


def _detect_frameworks_from_python_manifest(path: Path, frameworks: Set[str]) -> None:
    try:
        content = path.read_text(encoding="utf-8", errors="ignore").lower()
    except OSError:
        return
    mapping = {
        "fastapi": "FastAPI",
        "flask": "Flask",
        "django": "Django",
        "sqlalchemy": "SQLAlchemy",
        "langgraph": "LangGraph",
    }
    for pkg, name in mapping.items():
        if pkg in content:
            frameworks.add(name)


def _build_tree(root: Path, current: Path) -> Dict[str, Any]:
    """Build a JSON-serializable directory tree excluding ignored directories."""
    rel_path = "." if current == root else current.relative_to(root).as_posix()
    node: Dict[str, Any] = {
        "name": current.name if current != root else root.name,
        "path": rel_path,
        "type": "directory",
        "children": [],
    }
    try:
        entries = sorted(current.iterdir(), key=lambda p: (p.is_file(), p.name.lower()))
    except OSError:
        return node

    for entry in entries:
        if entry.is_dir():
            if entry.name in EXCLUDED_DIRS:
                continue
            node["children"].append(_build_tree(root, entry))
        else:
            node["children"].append(
                {
                    "name": entry.name,
                    "path": entry.relative_to(root).as_posix(),
                    "type": "file",
                    "size_bytes": entry.stat().st_size,
                    "redacted": _is_sensitive_file(entry.name),
                }
            )
    return node


def analyze_repository_directory(root_dir: Path) -> Dict[str, Any]:
    """
    Deterministically analyze an extracted repository directory.

    Never executes code, never installs dependencies, and never reads or exposes
    contents of .env or sensitive credential files.
    """
    language_counts: Counter[str] = Counter()
    frameworks: Set[str] = set()
    manifests: List[str] = []
    config_files: List[str] = []
    api_routes: List[Dict[str, str]] = []
    components: Dict[str, List[str]] = {
        "frontend_dirs": [],
        "backend_dirs": [],
        "api_route_files": [],
        "database_files": [],
        "auth_files": [],
        "env_files": [],
        "deployment_files": [],
    }

    file_count = 0
    directory_count = 0

    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDED_DIRS)
        current_dir = Path(dirpath)
        rel_dir = "." if current_dir == root_dir else current_dir.relative_to(root_dir).as_posix()

        if current_dir != root_dir:
            directory_count += 1
            dir_lower = current_dir.name.lower()
            if dir_lower in {"frontend", "client", "web", "ui"}:
                components["frontend_dirs"].append(rel_dir)
            elif dir_lower in {"backend", "server", "api"}:
                components["backend_dirs"].append(rel_dir)

        for filename in sorted(filenames):
            file_count += 1
            file_path = current_dir / filename
            rel_file = file_path.relative_to(root_dir).as_posix()
            lower_name = filename.lower()
            ext = file_path.suffix.lower()

            if ext in LANGUAGE_BY_EXT:
                language_counts[LANGUAGE_BY_EXT[ext]] += 1

            # Sensitive files: record path only, NEVER read contents
            if _is_sensitive_file(filename):
                components["env_files"].append(rel_file)
                config_files.append(rel_file)
                continue

            if lower_name in MANIFEST_FILES:
                manifests.append(rel_file)
                if lower_name == "package.json":
                    _detect_frameworks_from_package_json(file_path, frameworks)
                elif lower_name in {"requirements.txt", "pyproject.toml", "pipfile"}:
                    _detect_frameworks_from_python_manifest(file_path, frameworks)
                elif lower_name in {"pom.xml", "build.gradle", "build.gradle.kts"}:
                    frameworks.add("Spring Boot")
                elif lower_name == "composer.json":
                    frameworks.add("Laravel")

            if lower_name in {
                "dockerfile",
                "docker-compose.yml",
                "docker-compose.yaml",
                "vercel.json",
                "netlify.toml",
                "render.yaml",
            }:
                components["deployment_files"].append(rel_file)
                config_files.append(rel_file)

            if any(k in rel_file.lower() for k in ("route", "router", "controller", "endpoint")):
                components["api_route_files"].append(rel_file)
            if any(k in rel_file.lower() for k in ("db", "database", "schema", "migration", "prisma")):
                components["database_files"].append(rel_file)
            if any(k in rel_file.lower() for k in ("auth", "login", "jwt", "oauth", "session")):
                components["auth_files"].append(rel_file)

            # Lightweight deterministic route extraction for Python/JS/TS/Java
            if ext in {".py", ".js", ".ts", ".java"} and file_path.stat().st_size <= 512 * 1024:
                try:
                    text = file_path.read_text(encoding="utf-8", errors="ignore")
                    for pattern in ROUTE_PATTERNS:
                        for match in pattern.findall(text):
                            if isinstance(match, tuple) and len(match) == 2:
                                method, route_path = match
                                api_routes.append(
                                    {"method": method.upper(), "path": route_path, "file": rel_file}
                                )
                            elif isinstance(match, str):
                                api_routes.append(
                                    {"method": "HTTP", "path": match, "file": rel_file}
                                )
                except OSError:
                    pass

    structure_tree = _build_tree(root_dir, root_dir)

    return {
        "file_count": file_count,
        "directory_count": directory_count,
        "languages": dict(language_counts.most_common()),
        "frameworks": sorted(frameworks),
        "manifests": manifests,
        "components": components,
        "api_routes": api_routes[:100],
        "config_files": config_files,
        "structure_tree": structure_tree,
    }
