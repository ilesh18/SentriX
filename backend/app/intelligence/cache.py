from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.intelligence import IntelligenceCacheRecord


def get_cached_payload(db: Session, cache_key: str) -> Optional[Dict[str, Any]]:
    """Return cached JSON payload if present and not expired."""
    record = (
        db.query(IntelligenceCacheRecord)
        .filter(IntelligenceCacheRecord.cache_key == cache_key)
        .first()
    )
    if not record:
        return None

    now = datetime.now(timezone.utc)
    expires_at = record.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)

    if expires_at <= now:
        db.delete(record)
        db.commit()
        return None
    return record.payload


def set_cached_payload(
    db: Session,
    cache_key: str,
    provider: str,
    payload: Dict[str, Any],
    ttl_hours: int = 24,
) -> None:
    """Store or update a cached JSON payload with TTL."""
    now = datetime.now(timezone.utc)
    record = IntelligenceCacheRecord(
        cache_key=cache_key,
        provider=provider,
        payload=payload,
        expires_at=now + timedelta(hours=ttl_hours),
        created_at=now,
    )
    db.merge(record)
    db.commit()
