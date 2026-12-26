from __future__ import annotations

import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

logger = logging.getLogger("sentrix.audit")

_SENSITIVE_KEYS = frozenset({
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "credential",
    "private_key",
})


def _redact_metadata(data: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of metadata with sensitive keys redacted."""
    redacted: dict[str, Any] = {}
    for key, value in data.items():
        if any(s in key.lower() for s in _SENSITIVE_KEYS):
            redacted[key] = "[REDACTED]"
        elif isinstance(value, dict):
            redacted[key] = _redact_metadata(value)
        else:
            redacted[key] = value
    return redacted


class AuditEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    actor: str
    action: str
    resource: str
    result: str
    metadata: dict[str, Any] = Field(default_factory=dict)


class AuditLogger:
    """Centralized security audit logger with in-memory ring buffer."""

    def __init__(self, max_events: int = 500) -> None:
        self._events: list[AuditEvent] = []
        self._max_events = max_events

    def record(
        self,
        actor: str,
        action: str,
        resource: str,
        result: str,
        metadata: dict[str, Any] | None = None,
    ) -> AuditEvent:
        safe_metadata = _redact_metadata(metadata or {})
        event = AuditEvent(
            actor=actor,
            action=action,
            resource=resource,
            result=result,
            metadata=safe_metadata,
        )
        self._events.append(event)
        if len(self._events) > self._max_events:
            self._events = self._events[-self._max_events :]
        logger.info(
            "AUDIT event_id=%s actor=%s action=%s resource=%s result=%s",
            event.event_id,
            event.actor,
            event.action,
            event.resource,
            event.result,
        )
        return event

    def list_events(self, limit: int = 100) -> list[AuditEvent]:
        return list(self._events[-limit:])

    def clear(self) -> None:
        self._events.clear()


audit_logger = AuditLogger()
