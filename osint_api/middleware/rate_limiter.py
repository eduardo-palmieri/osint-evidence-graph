"""
Sliding-window rate limiter, keyed by API key.

Algorithm: for each key, keep a list of request timestamps within the
current window. On each request, prune expired entries; if the remaining
count is at the limit, reject with 429.

Thread-safe for single-process deployments. For multi-worker or
distributed deployments, replace with Redis-backed counting.
"""
from __future__ import annotations

import threading
import time
from collections import defaultdict
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status

from osint_api.config import get_settings
from osint_api.middleware.auth import require_api_key


class _SlidingWindowLimiter:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        # key → list of request timestamps (float, seconds since epoch)
        self._windows: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """
        Returns (allowed, remaining_requests).
        Prunes the window and increments the counter atomically.
        """
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            ts = self._windows[key]
            # Remove timestamps outside the window
            while ts and ts[0] < cutoff:
                ts.pop(0)

            if len(ts) >= max_requests:
                return False, 0

            ts.append(now)
            return True, max_requests - len(ts)


_limiter = _SlidingWindowLimiter()


async def rate_limit(
    request: Request,
    api_key: Annotated[str, Depends(require_api_key)],
) -> None:
    """
    FastAPI dependency that enforces the per-key sliding-window rate limit.
    Attaches Retry-After and X-RateLimit-* headers to all responses.
    """
    settings = get_settings()
    allowed, remaining = _limiter.check(
        key=api_key,
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )

    # Attach informational headers via request state for middleware to pick up
    request.state.ratelimit_remaining = remaining
    request.state.ratelimit_limit = settings.rate_limit_requests

    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "type": "https://osint-api.local/errors/rate-limit-exceeded",
                "title": "Rate Limit Exceeded",
                "status": 429,
                "detail": (
                    f"Maximum {settings.rate_limit_requests} requests per "
                    f"{settings.rate_limit_window_seconds}s exceeded. "
                    f"Retry after {settings.rate_limit_window_seconds} seconds."
                ),
            },
            headers={"Retry-After": str(settings.rate_limit_window_seconds)},
        )


# Combined auth + rate-limit dependency for convenience
RateLimitedDep = Annotated[None, Depends(rate_limit)]
