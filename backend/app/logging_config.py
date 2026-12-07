"""Structured logging with conservative redaction and allowlisted request fields."""

import json
import logging
import re
from datetime import datetime, timezone
from typing import Any


_SENSITIVE_PATTERNS = (
    re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+"),
    re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n]+"),
    re.compile(r"(?i)(set-cookie\s*[:=]\s*)[^\r\n]+"),
    re.compile(r"(?i)\b(?:api[_-]?key|access[_-]?token|refresh[_-]?token|password|secret)\b\s*[:=]\s*[^\s,;]+"),
    re.compile(r"(?i)\b(?:sk-[A-Za-z0-9_-]{8,}|sb_(?:secret|publishable)_[A-Za-z0-9_-]{8,})\b"),
    re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE),
    re.compile(r"https?://[^\s\]\[<>\"']+", re.IGNORECASE),
)


def redact(value: Any) -> str:
    """Redact recognizable secrets/PII; callers must still avoid logging user payloads."""
    text = str(value)
    for pattern in _SENSITIVE_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            rendered = record.getMessage()
        except Exception:
            rendered = ""
        # Only fixed event labels may pass through as messages. This prevents
        # accidental logging of arbitrary request/provider strings even when
        # they do not match a recognizable secret pattern.
        record.msg = rendered if rendered in {"request_complete", "request_failed"} else "application_event"
        record.args = ()
        if record.exc_info:
            record.exc_info = None
            record.exc_text = None
        return True


class JsonFormatter(logging.Formatter):
    _safe_extra = ("request_id", "method", "route", "status_code", "duration_ms", "event", "error_code")

    def format(self, record: logging.LogRecord) -> str:
        data: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage() if record.getMessage() in {"request_complete", "request_failed", "application_event"} else "application_event",
        }
        for key in self._safe_extra:
            value = getattr(record, key, None)
            if value is not None:
                if key == "event":
                    if value in {"request_complete", "request_failed"}:
                        data[key] = value
                    continue
                data[key] = redact(value)
        return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


class PlainFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        message = record.getMessage()
        if message not in {"request_complete", "request_failed", "application_event"}:
            message = "application_event"
        return f"{record.levelname} {record.name}: {message}"


def configure_logging(level: str = "INFO", log_format: str = "json") -> None:
    handler = logging.StreamHandler()
    handler.addFilter(RedactionFilter())
    handler.setFormatter(JsonFormatter() if log_format == "json" else PlainFormatter())
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
