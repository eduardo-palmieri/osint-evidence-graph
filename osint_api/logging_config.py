"""
Structured JSON logging for the OSINT API.

Replaces the default plaintext formatter with a machine-readable JSON formatter.
Every log record emits a single-line JSON object with consistent fields:

  {"ts": "2026-07-06T14:23:01.123Z", "level": "INFO", "logger": "osint_api.routes.query",
   "msg": "Query completed", "duration_ms": 342, ...extra}

Usage:
    from osint_api.logging_config import configure_logging
    configure_logging(level="INFO")   # call once at app startup

Extra fields: pass keyword args to logger calls that end up in `extra={}`:
    logger.info("inference done", extra={"tokens": 128, "device": "cuda"})
"""
from __future__ import annotations

import json
import logging
import sys
import traceback
from datetime import datetime, timezone


class JSONFormatter(logging.Formatter):
    """Single-line JSON log formatter."""

    # Fields from LogRecord that are already captured structurally — skip in extras
    _SKIP = frozenset({
        "args", "created", "exc_info", "exc_text", "filename", "funcName",
        "levelname", "levelno", "lineno", "message", "module", "msecs",
        "msg", "name", "pathname", "process", "processName", "relativeCreated",
        "stack_info", "taskName", "thread", "threadName",
    })

    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()

        payload: dict = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%S.%f"
            )[:-3] + "Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.message,
        }

        # Add location for WARNING and above
        if record.levelno >= logging.WARNING:
            payload["loc"] = f"{record.pathname}:{record.lineno}"

        # Exception info
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        elif record.exc_text:
            payload["exc"] = record.exc_text

        # Extra fields injected via extra={} in logger calls
        for key, val in record.__dict__.items():
            if key not in self._SKIP and not key.startswith("_"):
                try:
                    json.dumps(val)   # only include JSON-serialisable values
                    payload[key] = val
                except (TypeError, ValueError):
                    payload[key] = repr(val)

        try:
            return json.dumps(payload, ensure_ascii=False)
        except Exception:
            return json.dumps({"ts": payload.get("ts", ""), "level": "ERROR",
                               "msg": "log serialisation failed"})


def configure_logging(level: str = "INFO") -> None:
    """
    Replace root logger handlers with a single JSON handler to stdout.
    Call once at application startup (before uvicorn spawns workers).
    """
    numeric = getattr(logging, level.upper(), logging.INFO)

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JSONFormatter())
    handler.setLevel(numeric)

    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(numeric)

    # Quiet noisy third-party loggers
    for noisy in ("uvicorn.access", "httpx", "httpcore", "urllib3",
                  "multipart", "opentelemetry"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
