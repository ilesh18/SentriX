from datetime import datetime, timezone

from sqlalchemy import DateTime, Integer, JSON, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ProjectRecord(Base):
    """Persistent project metadata and repository intelligence profile."""

    __tablename__ = "projects"

    id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False, default="zip_upload")
    repository_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    archive_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    analysis_status: Mapped[str] = mapped_column(String(32), nullable=False, default="completed")
    file_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    directory_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    intelligence_profile: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    structure_tree: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
