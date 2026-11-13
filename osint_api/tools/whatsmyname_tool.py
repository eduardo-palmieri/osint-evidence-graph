"""
WhatsMyName — username enumeration across 600+ sites.
Uses the community-maintained WhatsMyName project site list.
Differs from Sherlock in its site list and check methodology.
Free, no API key required. https://github.com/WebBreacher/WhatsMyName
"""
from __future__ import annotations

import asyncio
import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_WMN_DATA_URL = (
    "https://raw.githubusercontent.com/WebBreacher/WhatsMyName/main/wmn-data.json"
)
_TIMEOUT     = httpx.Timeout(10.0, connect=5.0)
_CONCURRENCY = 40          # parallel checks at once
_CACHE_TTL   = 86400       # refresh site list once per day

# In-memory cache for the site list
_wmn_cache: list[dict] | None = None
_wmn_cache_ts: float = 0.0

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    )
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


async def _load_site_list(client: httpx.AsyncClient) -> list[dict]:
    global _wmn_cache, _wmn_cache_ts
    now = time.time()
    if _wmn_cache is not None and (now - _wmn_cache_ts) < _CACHE_TTL:
        return _wmn_cache

    resp = await client.get(_WMN_DATA_URL, timeout=httpx.Timeout(30.0))
    resp.raise_for_status()
    data = resp.json()
    sites = [s for s in (data.get("websites") or []) if s.get("valid", True)]
    _wmn_cache    = sites
    _wmn_cache_ts = now
    return sites


async def _check_site(
    client: httpx.AsyncClient,
    site: dict,
    username: str,
    sem: asyncio.Semaphore,
) -> dict | None:
    async with sem:
        uri       = site.get("uri_check", "").replace("{account}", username)
        e_code    = site.get("e_code", 200)
        e_string  = (site.get("e_string") or "").replace("{account}", username)
        m_string  = site.get("m_string") or ""
        name      = site.get("name", uri)
        category  = site.get("category", "")

        if not uri:
            return None
        try:
            resp = await client.get(uri, follow_redirects=True, timeout=_TIMEOUT)
            body = resp.text

            # Positive match: status code AND existence string both match
            if resp.status_code == e_code and e_string and e_string in body:
                # Extra guard: make sure the missing-string is NOT present
                if m_string and m_string in body:
                    return None
                return {
                    "site":     name,
                    "url":      uri,
                    "category": category,
                }
        except Exception:
            pass
        return None


class WhatsMyNameTool(BaseTool):
    info = ToolInfo(
        name="whatsmyname",
        description=(
            "WhatsMyName — checks username across 600+ sites using the community-maintained "
            "WhatsMyName project list. Complements Sherlock with a different site database. "
            "No API key required."
        ),
        supported_target_types=["username", "person", "email"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "username",
        max_results: int = 20,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        # Derive username from email or person name
        if "@" in target:
            username = target.split("@")[0].lower()
        elif " " in target:
            username = target.replace(" ", "").lower()
        else:
            username = target.lower()

        try:
            async with httpx.AsyncClient(headers=_HEADERS, follow_redirects=True) as client:
                sites = await _load_site_list(client)

                sem   = asyncio.Semaphore(_CONCURRENCY)
                tasks = [_check_site(client, s, username, sem) for s in sites]
                raw   = await asyncio.gather(*tasks, return_exceptions=True)

        except Exception as exc:
            result.success = False
            result.errors.append(f"WhatsMyName error: {exc}")
            return result

        found = [r for r in raw if isinstance(r, dict)]

        if not found:
            result.metadata = {
                "note": f"No profiles found for '{username}' across {len(sites)} sites.",
                "username_checked": username,
            }
            return result

        for match in found[:max_results]:
            site_name = match["site"]
            url       = match["url"]
            category  = match.get("category", "")

            result.hits.append(EvidenceHit(
                entity=username,
                entity_type="social_profile",
                title=f"Profile: {site_name}",
                summary=(
                    f"Username '{username}' found on {site_name}"
                    + (f" ({category})" if category else "")
                    + f" — {url}"
                ),
                confidence=0.72,
                source_url=url,
                timestamp=ts,
                raw=match,
            ))

        result.metadata = {
            "username_checked": username,
            "sites_checked":    len(sites),
            "profiles_found":   len(found),
        }
        return result
