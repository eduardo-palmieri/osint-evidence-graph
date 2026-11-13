"""
Starlette middleware that writes one audit log entry per request.

Each JSONL line records:
  ts            ISO-8601 UTC timestamp
  request_id    short random ID, also returned in X-Request-ID response header
  method        HTTP method
  path          URL path (no query string — avoids logging sensitive params)
  status        HTTP response status code
  duration_ms   wall-clock time from request receive to response send
  api_key_pfx   first 8 chars of the API key (enough for correlation, not secret)
  client_ip     caller IP (may be a proxy if behind a load balancer)

The log file is append-only JSONL; rotate externally (logrotate / cron).
Auth failures are logged like any other request — status 401/403 is visible
in the log without needing to log the invalid key itself.

Sensitive request body fields (api_keys, authorization, x-api-key) are never
written to the log — they are masked before the entry is serialised.
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from osint_api.config import get_settings


class AuditLogMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, log_path: str | None = None) -> None:
        super().__init__(app)
        settings = get_settings()
        self._enabled = settings.audit_log_enabled
        p = Path(log_path or settings.audit_log_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self._log_path = p

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not self._enabled:
            return await call_next(request)

        request_id = uuid.uuid4().hex[:10]
        request.state.request_id = request_id
        start = time.monotonic()

        response = await call_next(request)

        duration_ms = round((time.monotonic() - start) * 1000, 1)
        api_key_raw = request.headers.get("X-API-Key", "")
        api_key_pfx = (api_key_raw[:8] + "…") if api_key_raw else "none"

        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "request_id": request_id,
            "method": request.method,
            "path": request.url.path,
            "status": response.status_code,
            "duration_ms": duration_ms,
            "api_key_pfx": api_key_pfx,
            "client_ip": (request.client.host if request.client else "unknown"),
        }

        # Non-blocking write — don't slow the response for logging
        asyncio.create_task(self._write(entry))

        response.headers["X-Request-ID"] = request_id
        return response

    async def _write(self, entry: dict) -> None:
        try:
            line = json.dumps(entry, ensure_ascii=False) + "\n"
            await asyncio.to_thread(self._append, line)
        except Exception:
            pass  # audit log failure must never break the API

    def _append(self, line: str) -> None:
        with self._log_path.open("a", encoding="utf-8") as f:
            f.write(line)
