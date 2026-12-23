from datetime import datetime
from typing import Literal, Optional
from pydantic import BaseModel, Field


ProjectSourceType = Literal["github", "zip_upload", "local"]
ProjectStatus = Literal["active", "pending_scan", "archived"]


class ProjectCreate(BaseModel):
    """Schema for registering a new project."""

    name: str = Field(..., min_length=2, max_length=100)
    source_type: ProjectSourceType = Field(default="github")
    repository_url: Optional[str] = Field(default=None, max_length=500)


class ProjectResponse(BaseModel):
    """Schema for returning project metadata."""

    id: str
    name: str
    source_type: ProjectSourceType
    repository_url: Optional[str] = None
    status: ProjectStatus
    last_scan_at: Optional[datetime] = None
    created_at: datetime
