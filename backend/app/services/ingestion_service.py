import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import SentrixError
from app.core.logging import get_logger
from app.models.project import ProjectRecord
from app.security.upload_guard import validate_archive_upload
from app.security.zip_extractor import ExtractionLimits, compute_sha256, safe_extract_zip
from app.services.repository_analysis import analyze_repository_directory

logger = get_logger(__name__)


async def ingest_zip_project(
    file: UploadFile,
    project_name: str | None,
    db: Session,
    settings: Settings,
) -> ProjectRecord:
    """
    Safely ingest an uploaded ZIP archive, extract it in an isolated temporary
    workspace, run deterministic repository intelligence, and persist metadata.
    """
    if not file.filename:
        raise SentrixError(
            error="missing_filename",
            detail="Uploaded file must include a filename.",
            status_code=status.HTTP_400_BAD_REQUEST,
        )

    content = await file.read()
    clean_name = validate_archive_upload(
        filename=file.filename,
        size_bytes=len(content),
        max_size_mb=settings.max_upload_size_mb,
    )

    project_id = f"proj-{uuid.uuid4().hex[:12]}"
    staging_root = Path(settings.upload_staging_dir).resolve()
    workspace_dir = staging_root / project_id
    archive_path = workspace_dir / clean_name
    extract_dir = workspace_dir / "extracted"

    workspace_dir.mkdir(parents=True, exist_ok=True)
    try:
        archive_path.write_bytes(content)
        archive_hash = compute_sha256(archive_path)

        limits = ExtractionLimits(
            max_extracted_bytes=settings.max_extracted_size_mb * 1024 * 1024,
            max_file_count=settings.max_file_count,
            max_directory_depth=settings.max_directory_depth,
        )
        safe_extract_zip(archive_path, extract_dir, limits)

        analysis = analyze_repository_directory(extract_dir)
        resolved_name = (project_name or Path(clean_name).stem).strip()[:120]

        record = ProjectRecord(
            id=project_id,
            name=resolved_name or project_id,
            source_type="zip_upload",
            repository_url=None,
            archive_hash=archive_hash,
            analysis_status="completed",
            file_count=analysis["file_count"],
            directory_count=analysis["directory_count"],
            intelligence_profile={
                "languages": analysis["languages"],
                "frameworks": analysis["frameworks"],
                "manifests": analysis["manifests"],
                "components": analysis["components"],
                "api_routes": analysis["api_routes"],
                "config_files": analysis["config_files"],
            },
            structure_tree=analysis["structure_tree"],
            created_at=datetime.now(timezone.utc),
        )
        db.add(record)
        db.commit()
        db.refresh(record)

        logger.info(
            "Ingested project %s (%d files, %d dirs).",
            project_id,
            record.file_count,
            record.directory_count,
        )
        return record
    finally:
        # Clean up temporary extracted files safely
        shutil.rmtree(workspace_dir, ignore_errors=True)
