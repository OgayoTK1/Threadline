"""Structured JSON logging (Operations Specification section 3).

One JSON object per line on stdout. Every line has ``ts``, ``level``, ``service``,
``event`` and ``workspace_id``; ``run_id``, ``attempt``, ``task_id``, ``stream_id``,
``batch_no`` and ``request_id`` appear when bound with :func:`bind_context`.

Redaction: any field named ``password``, ``secret``, ``token``, ``ciphertext``, ``dsn`` or
``payload`` is dropped, at any depth, before the line is written. Names ending in one of
those words (``db_password``, ``access_token``) are dropped too, erring on the safe side.

Usage::

    log = get_logger(__name__)
    with bind_context(workspace_id=ws, run_id=run):
        log.info("batch_committed", batch_no=41, rows_written=5000)
"""

from __future__ import annotations

import json
import logging
import sys
import traceback
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import IO, Any, Final

from threadline.core.ids import new_id

REDACTED_FIELDS: Final = frozenset({"password", "secret", "token", "ciphertext", "dsn", "payload"})
CONTEXT_FIELDS: Final = (
    "workspace_id",
    "run_id",
    "attempt",
    "task_id",
    "stream_id",
    "batch_no",
    "request_id",
)
# Written by the formatter itself; a call may not overwrite them. A call may pass a
# context field (``batch_no=3``) directly, which then applies to that line only.
RESERVED_KEYS: Final = frozenset({"ts", "level", "service", "event", "logger", "exc"})

_FIELDS_ATTR = "tl_fields"
_context: ContextVar[Mapping[str, object] | None] = ContextVar(
    "threadline_log_context", default=None
)


def _is_redacted(key: str) -> bool:
    name = key.lower()
    return name in REDACTED_FIELDS or any(name.endswith(f"_{word}") for word in REDACTED_FIELDS)


def redact(value: object) -> object:
    """Drop redacted keys from mappings, recursively through lists and tuples."""
    if isinstance(value, Mapping):
        return {str(k): redact(v) for k, v in value.items() if not _is_redacted(str(k))}
    if isinstance(value, list | tuple):
        return [redact(item) for item in value]
    return value


@contextmanager
def bind_context(**fields: object) -> Iterator[None]:
    """Attach context fields (Operations section 3) to every line logged inside the block."""
    unknown = set(fields) - set(CONTEXT_FIELDS)
    if unknown:
        raise ValueError(f"not a log context field: {', '.join(sorted(unknown))}")
    token = _context.set({**(_context.get() or {}), **fields})
    try:
        yield
    finally:
        _context.reset(token)


def new_log_ref() -> str:
    """Reference returned to clients for an unexpected error, in place of any detail."""
    return new_id()


class JsonFormatter(logging.Formatter):
    def __init__(self, service: str) -> None:
        super().__init__()
        self.service = service

    def format(self, record: logging.LogRecord) -> str:
        context = _context.get() or {}
        line: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, tz=UTC)
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "level": record.levelname,
            "service": self.service,
            "event": record.getMessage(),
            "logger": record.name,
            "workspace_id": context.get("workspace_id"),
        }
        for name in CONTEXT_FIELDS[1:]:
            if name in context:
                line[name] = context[name]
        fields = getattr(record, _FIELDS_ATTR, None)
        if isinstance(fields, Mapping):
            cleaned = redact(fields)
            if isinstance(cleaned, dict):
                line.update(cleaned)
        if record.exc_info:
            line["exc"] = "".join(traceback.format_exception(*record.exc_info))
        return json.dumps(line, default=str, ensure_ascii=False)


class EventLogger:
    """Logs named events with structured fields: ``log.info("run_started", run_id=...)``."""

    def __init__(self, logger: logging.Logger) -> None:
        self._logger = logger

    def _log(self, level: int, event: str, fields: dict[str, Any], exc_info: bool) -> None:
        clash = RESERVED_KEYS & fields.keys()
        if clash:
            raise ValueError(f"reserved log field names: {', '.join(sorted(clash))}")
        if self._logger.isEnabledFor(level):
            self._logger.log(
                level, event, extra={_FIELDS_ATTR: fields}, exc_info=exc_info, stacklevel=3
            )

    def debug(self, event: str, **fields: Any) -> None:
        self._log(logging.DEBUG, event, fields, exc_info=False)

    def info(self, event: str, **fields: Any) -> None:
        self._log(logging.INFO, event, fields, exc_info=False)

    def warning(self, event: str, **fields: Any) -> None:
        self._log(logging.WARNING, event, fields, exc_info=False)

    def error(self, event: str, **fields: Any) -> None:
        self._log(logging.ERROR, event, fields, exc_info=False)

    def exception(self, event: str, **fields: Any) -> None:
        """Log at ERROR with the current exception's traceback. Pass ``log_ref=``."""
        self._log(logging.ERROR, event, fields, exc_info=True)


def get_logger(name: str) -> EventLogger:
    return EventLogger(logging.getLogger(name))


def configure_logging(service: str, level: str = "INFO", stream: IO[str] | None = None) -> None:
    """Send every log record in the process, Threadline's and libraries', as JSON lines."""
    handler = logging.StreamHandler(stream if stream is not None else sys.stdout)
    handler.setFormatter(JsonFormatter(service))
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access", "celery"):
        library = logging.getLogger(name)
        library.handlers.clear()
        library.propagate = True
