import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List

from app.security_analysis.sca.models import DependencyItem


def parse_requirements_txt(content: str, rel_path: str) -> List[DependencyItem]:
    items: List[DependencyItem] = []
    for line in content.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or raw.startswith("-"):
            continue
        match = re.match(r"^([a-zA-Z0-9_.-]+)\s*(.*)$", raw)
        if not match:
            continue
        name = match.group(1)
        constraint = match.group(2).strip()
        pinned = constraint.startswith("==")
        version = constraint.removeprefix("==").strip() if pinned else "unknown"
        items.append(
            DependencyItem(
                name=name,
                ecosystem="PyPI",
                version=version or "unknown",
                version_constraint=constraint or None,
                is_direct=True,
                is_pinned=pinned,
                source_file=rel_path,
            )
        )
    return items


def parse_package_json(content: str, rel_path: str) -> List[DependencyItem]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    items: List[DependencyItem] = []
    declared_license = data.get("license")
    for section in ("dependencies", "devDependencies"):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, ver in deps.items():
            ver_str = str(ver).strip()
            pinned = bool(re.match(r"^\d+\.\d+\.\d+", ver_str))
            items.append(
                DependencyItem(
                    name=str(name),
                    ecosystem="npm",
                    version=ver_str.lstrip("^~") if ver_str else "unknown",
                    version_constraint=ver_str or None,
                    is_direct=True,
                    is_pinned=pinned,
                    source_file=rel_path,
                    license=str(declared_license) if declared_license else None,
                )
            )
    return items


def parse_package_lock_json(content: str, rel_path: str) -> List[DependencyItem]:
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []
    items: List[DependencyItem] = []
    packages = data.get("packages") or {}
    if isinstance(packages, dict) and packages:
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            name = pkg_path.split("node_modules/")[-1]
            version = str(meta.get("version", "unknown"))
            lic = meta.get("license")
            items.append(
                DependencyItem(
                    name=name,
                    ecosystem="npm",
                    version=version,
                    version_constraint=version,
                    is_direct=pkg_path.count("node_modules/") == 1,
                    is_pinned=True,
                    source_file=rel_path,
                    license=str(lic) if lic else None,
                )
            )
    return items


def parse_pom_xml(content: str, rel_path: str) -> List[DependencyItem]:
    try:
        root = ET.fromstring(content)
    except ET.ParseError:
        return []
    items: List[DependencyItem] = []
    for dep in root.iter():
        if dep.tag.endswith("dependency"):
            group_id = ""
            artifact_id = ""
            version = "unknown"
            for child in dep:
                if child.tag.endswith("groupId") and child.text:
                    group_id = child.text.strip()
                elif child.tag.endswith("artifactId") and child.text:
                    artifact_id = child.text.strip()
                elif child.tag.endswith("version") and child.text:
                    version = child.text.strip()
            if artifact_id:
                full_name = f"{group_id}:{artifact_id}" if group_id else artifact_id
                items.append(
                    DependencyItem(
                        name=full_name,
                        ecosystem="Maven",
                        version=version,
                        version_constraint=version if version != "unknown" else None,
                        is_direct=True,
                        is_pinned=version != "unknown",
                        source_file=rel_path,
                    )
                )
    return items


def parse_manifest_file(file_path: Path, rel_path: str) -> List[DependencyItem]:
    """Parse supported dependency manifests and lockfiles without executing anything."""
    name = file_path.name.lower()
    content = file_path.read_text(encoding="utf-8", errors="ignore")
    if name == "requirements.txt":
        return parse_requirements_txt(content, rel_path)
    if name == "package.json":
        return parse_package_json(content, rel_path)
    if name == "package-lock.json":
        return parse_package_lock_json(content, rel_path)
    if name == "pom.xml":
        return parse_pom_xml(content, rel_path)
    return []
