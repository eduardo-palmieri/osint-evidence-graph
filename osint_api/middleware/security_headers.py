"""
HTTP security response headers middleware.

Adds the industry-standard defensive headers to every response.
These headers instruct browsers to refuse certain classes of attacks
even if the API itself has a vulnerability.

Headers applied:
  X-Content-Type-Options   — prevent MIME sniffing (XSS via content confusion)
  X-Frame-Options          — prevent clickjacking
  X-XSS-Protection         — legacy XSS filter (belt + suspenders for old browsers)
  Referrer-Policy          — limit referer header leakage
  Content-Security-Policy  — restrict resource origins; frame-ancestors blocks iframes
  Permissions-Policy       — disable browser APIs the API server never needs
  Strict-Transport-Security — enforce HTTPS for 1 year (only meaningful behind TLS)
"""
from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "X-XSS-Protection": "1; mode=block",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Content-Security-Policy": (
        "default-src 'none'; "
        "frame-ancestors 'none'; "
        "base-uri 'self';"
    ),
    "Permissions-Policy": "geolocation=(), microphone=(), camera=(), payment=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
}


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Add security headers to every response, including errors and streams."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        response = await call_next(request)
        for header, value in _HEADERS.items():
            response.headers.setdefault(header, value)
        return response
