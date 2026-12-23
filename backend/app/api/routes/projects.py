from datetime import datetime, timezone
from typing import List, Optional
import uuid

from fastapi import APIRouter, Depends, File, Form, UploadFile, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.database import get_db
from app.core.exceptions import SentrixError
from app.models.project import ProjectRecord
from app.schemas.project import (
    IntelligenceProfile,
    ProjectCreate,
    ProjectDetailResponse,
    ProjectResponse,
    ProjectStructureResponse,
)
from app.services.ingestion_service import ingest_zip_project

router = APIRouter(prefix="/projects", tags=["Projects"])


def _to_summary(record: ProjectRecord) -> ProjectResponse:
    profile = record.intelligence_profile or {}
    return ProjectResponse(
        id=record.id,
        name=record.name,
        source_type=record.source_type,
        repository_url=record.repository_url,
        archive_hash=record.archive_hash,
        analysis_status=record.analysis_status,
        file_count=record.file_count,
        directory_count=record.directory_count,
        languages=profile.get("languages", {}),
        frameworks=profile.get("frameworks", []),
        created_at=record.created_at,
    )


@router.post(
    "/upload",
    response_model=ProjectDetailResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Upload a ZIP archive for safe ingestion and repository intelligence",
)
async def upload_project_zip(
    file: UploadFile = File(...),
    project_name: Optional[str] = Form(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ProjectDetailResponse:
    """Safely ingest an uploaded ZIP archive and return its intelligence profile."""
    record = await ingest_zip_project(
        file=file,
        project_name=project_name,
        db=db,
        settings=settings,
    )
    profile = IntelligenceProfile.model_validate(record.intelligence_profile or {})
    return ProjectDetailResponse(
        **_to_summary(record).model_dump(),
        intelligence_profile=profile,
    )


@router.get("", response_model=List[ProjectResponse], summary="List imported projects")
async def list_projects(db: Session = Depends(get_db)) -> List[ProjectResponse]:
    """Return all imported projects ordered by most recent."""
    records = db.query(ProjectRecord).order_by(ProjectRecord.created_at.desc()).all()
    return [_to_summary(r) for r in records]


@router.post(
    "",
    response_model=ProjectResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a project metadata record",
)
async def create_project(
    payload: ProjectCreate,
    db: Session = Depends(get_db),
) -> ProjectResponse:
    """Register a new project metadata record."""
    record = ProjectRecord(
        id=f"proj-{uuid.uuid4().hex[:12]}",
        name=payload.name,
        source_type=payload.source_type,
        repository_url=payload.repository_url,
        analysis_status="pending_ingestion",
        file_count=0,
        directory_count=0,
        intelligence_profile={},
        structure_tree={},
        created_at=datetime.now(timezone.utc),
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return _to_summary(record)


@router.get(
    "/{project_id}",
    response_model=ProjectDetailResponse,
    summary="Get project details and intelligence profile",
)
async def get_project(
    project_id: str,
    db: Session = Depends(get_db),
) -> ProjectDetailResponse:
    """Return full intelligence profile for a single project."""
    record = db.query(ProjectRecord).filter(ProjectRecord.id == project_id).first()
    if not record:
        raise SentrixError(
            error="project_not_found",
            detail=f"Project '{project_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    profile = IntelligenceProfile.model_validate(record.intelligence_profile or {})
    return ProjectDetailResponse(
        **_to_summary(record).model_dump(),
        intelligence_profile=profile,
    )


@router.get(
    "/{project_id}/structure",
    response_model=ProjectStructureResponse,
    summary="Get structured repository file tree",
)
async def get_project_structure(
    project_id: str,
    db: Session = Depends(get_db),
) -> ProjectStructureResponse:
    """Return the extracted directory tree for a project."""
    record = db.query(ProjectRecord).filter(ProjectRecord.id == project_id).first()
    if not record:
        raise SentrixError(
            error="project_not_found",
            detail=f"Project '{project_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    return ProjectStructureResponse(
        project_id=record.id,
        structure_tree=record.structure_tree or {},
    )


@router.delete(
    "/{project_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Delete a project and its metadata",
)
async def delete_project(
    project_id: str,
    db: Session = Depends(get_db),
) -> None:
    """Delete project metadata from the database."""
    record = db.query(ProjectRecord).filter(ProjectRecord.id == project_id).first()
    if not record:
        raise SentrixError(
            error="project_not_found",
            detail=f"Project '{project_id}' was not found.",
            status_code=status.HTTP_404_NOT_FOUND,
        )
    db.delete(record)
    db.commit()
