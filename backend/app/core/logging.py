import logging
import sys
from typing import Any


class SecretRedactingFilter(logging.Filter):
    """Prevents accidental logging of common secret patterns."""

    SENSITIVE_KEYS = ("password", "secret", "token", "api_key", "authorization")

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            lowered = record.msg.lower()
            for key in self.SENSITIVE_KEYS:
                if f"{key}=" in lowered or f'"{key}"' in lowered:
                    record.msg = "[REDACTED: sensitive pattern detected in log message]"
                    break
        return True


def configure_logging(debug: bool = False) -> None:
    """Configure structured application logging."""
    level = logging.DEBUG if debug else logging.INFO
    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    handler.addFilter(SecretRedactingFilter())

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    root_logger.handlers.clear()
    root_logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    """Return a named logger."""
    return logging.getLogger(name)
