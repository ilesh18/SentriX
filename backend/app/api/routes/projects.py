from datetime import datetime, timezone
from typing import List
import uuid

from fastapi import APIRouter, status

from app.schemas.project import ProjectCreate, ProjectResponse

router = APIRouter(prefix="/projects", tags=["Projects"])

# In-memory sample store for initial foundation only (replaced by PostgreSQL in Milestone 1)
_SAMPLE_PROJECTS: List[ProjectResponse] = [
    ProjectResponse(
        id="proj-sample-001",
        name="lovable-saas-starter",
        source_type="github",
        repository_url="https://github.com/example/lovable-saas-starter",
        status="active",
        last_scan_at=datetime(2026, 12, 22, 14, 30, tzinfo=timezone.utc),
        created_at=datetime(2026, 12, 20, 9, 0, tzinfo=timezone.utc),
    ),
    ProjectResponse(
        id="proj-sample-002",
        name="cursor-fintech-api",
        source_type="zip_upload",
        repository_url=None,
        status="pending_scan",
        last_scan_at=None,
        created_at=datetime(2026, 12, 21, 16, 45, tzinfo=timezone.utc),
    ),
]


@router.get("", response_model=List[ProjectResponse], summary="List registered projects")
async def list_projects() -> List[ProjectResponse]:
    """Return all registered projects (sample data in initial foundation)."""
    return _SAMPLE_PROJECTS


@router.post(
    "",
    response_model=ProjectResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new project",
)
async def create_project(payload: ProjectCreate) -> ProjectResponse:
    """Register a new project metadata record."""
    project = ProjectResponse(
        id=f"proj-{uuid.uuid4().hex[:8]}",
        name=payload.name,
        source_type=payload.source_type,
        repository_url=payload.repository_url,
        status="pending_scan",
        last_scan_at=None,
        created_at=datetime.now(timezone.utc),
    )
    _SAMPLE_PROJECTS.insert(0, project)
    return project
