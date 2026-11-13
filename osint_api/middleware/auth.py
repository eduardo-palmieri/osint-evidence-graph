"""
API key authentication via X-API-Key header.

Auth is disabled when OSINT_API_KEYS is empty (dev mode).
In production set OSINT_API_KEYS="key1,key2,..." in .env.

Keys are compared with constant-time hmac.compare_digest to prevent
timing attacks that could enumerate valid keys character-by-character.
"""
from __future__ import annotations

import hmac
from typing import Annotated

from fastapi import Depends, HTTPException, Security, status
from fastapi.security import APIKeyHeader

from osint_api.config import get_settings

_API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def _valid_keys() -> frozenset[str]:
    raw = get_settings().api_keys.strip()
    if not raw:
        return frozenset()
    return frozenset(k.strip() for k in raw.split(",") if k.strip())


def _key_matches(candidate: str, valid: frozenset[str]) -> bool:
    """Constant-time comparison across all valid keys."""
    matched = False
    for key in valid:
        if hmac.compare_digest(candidate.encode(), key.encode()):
            matched = True
    return matched


async def require_api_key(
    api_key: Annotated[str | None, Security(_API_KEY_HEADER)],
) -> str:
    """
    FastAPI dependency. Returns the validated key string so routes can
    use it for per-key rate limiting and audit logging.

    If OSINT_API_KEYS is empty, always passes (dev mode).
    """
    valid = _valid_keys()
    if not valid:
        return "dev"

    if not api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "type": "https://osint-api.local/errors/missing-api-key",
                "title": "Missing API Key",
                "status": 401,
                "detail": "Provide a valid API key in the X-API-Key header.",
            },
            headers={"WWW-Authenticate": "ApiKey"},
        )

    if not _key_matches(api_key, valid):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "type": "https://osint-api.local/errors/invalid-api-key",
                "title": "Invalid API Key",
                "status": 403,
                "detail": "The provided API key is not recognized.",
            },
        )

    return api_key


# Shorthand type alias for use in route signatures
APIKeyDep = Annotated[str, Depends(require_api_key)]
