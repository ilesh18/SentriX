from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

ProjectSourceType = Literal["github", "zip_upload", "local"]


class ProjectCreate(BaseModel):
    """Schema for registering a new project."""

    name: str = Field(..., min_length=2, max_length=100)
    source_type: ProjectSourceType = Field(default="github")
    repository_url: Optional[str] = Field(default=None, max_length=500)


class ApiRouteInfo(BaseModel):
    """Detected API route metadata."""

    method: str
    path: str
    file: str


class ProjectComponents(BaseModel):
    """Detected application component directories and files."""

    frontend_dirs: List[str] = Field(default_factory=list)
    backend_dirs: List[str] = Field(default_factory=list)
    api_route_files: List[str] = Field(default_factory=list)
    database_files: List[str] = Field(default_factory=list)
    auth_files: List[str] = Field(default_factory=list)
    env_files: List[str] = Field(default_factory=list)
    deployment_files: List[str] = Field(default_factory=list)


class IntelligenceProfile(BaseModel):
    """Structured repository intelligence profile."""

    languages: Dict[str, int] = Field(default_factory=dict)
    frameworks: List[str] = Field(default_factory=list)
    manifests: List[str] = Field(default_factory=list)
    components: ProjectComponents = Field(default_factory=ProjectComponents)
    api_routes: List[ApiRouteInfo] = Field(default_factory=list)
    config_files: List[str] = Field(default_factory=list)


class ProjectResponse(BaseModel):
    """Summary schema for listing projects."""

    id: str
    name: str
    source_type: str
    repository_url: Optional[str] = None
    archive_hash: Optional[str] = None
    analysis_status: str
    file_count: int
    directory_count: int
    languages: Dict[str, int] = Field(default_factory=dict)
    frameworks: List[str] = Field(default_factory=list)
    created_at: datetime


class ProjectDetailResponse(ProjectResponse):
    """Full project metadata and intelligence profile."""

    intelligence_profile: IntelligenceProfile


class ProjectStructureResponse(BaseModel):
    """Structured file tree response."""

    project_id: str
    structure_tree: Dict[str, Any]
