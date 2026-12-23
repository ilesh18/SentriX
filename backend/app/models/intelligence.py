from datetime import datetime, timezone

from sqlalchemy import DateTime, Float, ForeignKey, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class ExternalIntelligenceRecord(Base):
    """Persistent external vulnerability intelligence linked to a finding."""

    __tablename__ = "external_intelligence"

    intelligence_id: Mapped[str] = mapped_column(String(64), primary_key=True, index=True)
    finding_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("findings.finding_id", ondelete="CASCADE"), nullable=False, index=True
    )
    source: Mapped[str] = mapped_column(String(32), nullable=False)  # osv | nvd
    vulnerability_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    aliases: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_version: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cwe_ids: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    affected_versions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    fixed_versions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    published_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    modified_at: Mapped[str | None] = mapped_column(String(64), nullable=True)
    references: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False, default="High")
    source_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    enriched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )


class IntelligenceCacheRecord(Base):
    """Database-backed cache for OSV and NVD API responses."""

    __tablename__ = "intelligence_cache"

    cache_key: Mapped[str] = mapped_column(String(256), primary_key=True, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.now(timezone.utc),
    )
