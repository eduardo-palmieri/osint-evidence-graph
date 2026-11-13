"""
Facebook Scraper API (krasnoludkolo via RapidAPI) — public profile/page OSINT.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://facebook-scraper3.p.rapidapi.com"
_HOST    = "facebook-scraper3.p.rapidapi.com"
_TIMEOUT = httpx.Timeout(25.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": _HOST,
        "Accept": "application/json",
    }


class FacebookTool(BaseTool):
    info = ToolInfo(
        name="facebook",
        description=(
            "Facebook Scraper — retrieves public Facebook profiles and pages: "
            "name, bio, followers, posts, and profile photo. "
            "Requires OSINT_RAPIDAPI_KEY."
        ),
        supported_target_types=["person", "username", "org", "query"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "person",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        key = self.settings.rapidapi_key
        if not key:
            result.success = False
            result.errors.append("OSINT_RAPIDAPI_KEY not set.")
            return result

        hdrs = _headers(key)

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=hdrs) as client:
                resp = await client.get(
                    f"{_BASE}/profile",
                    params={"username": target},
                )
                if resp.status_code == 404:
                    result.metadata = {"note": f"Facebook profile '{target}' not found."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"Facebook HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"Facebook error: {exc}")
            return result

        profile = {}
        if isinstance(data, dict):
            profile = data.get("data") or data.get("profile") or data
        elif isinstance(data, list) and data:
            profile = data[0]

        if not profile:
            result.metadata = {"note": f"No Facebook data returned for '{target}'."}
            return result

        name       = profile.get("name") or profile.get("fullName") or target
        username   = profile.get("username") or profile.get("vanity") or target
        bio        = profile.get("bio") or profile.get("about") or profile.get("description") or ""
        followers  = profile.get("followers") or profile.get("followerCount") or 0
        likes      = profile.get("likes") or profile.get("likeCount") or 0
        location   = profile.get("location") or profile.get("city") or ""
        verified   = profile.get("verified") or False
        fb_url     = profile.get("url") or profile.get("profileUrl") or f"https://www.facebook.com/{username}"
        avatar     = profile.get("profilePicture") or profile.get("avatar") or ""
        joined     = profile.get("joinDate") or profile.get("joined") or ""

        parts = [f"Facebook: {name}"]
        if verified:
            parts.append("Verified: yes")
        if followers:
            parts.append(f"Followers: {followers:,}")
        if likes:
            parts.append(f"Page likes: {likes:,}")
        if location:
            parts.append(f"Location: {location}")
        if joined:
            parts.append(f"Joined: {joined}")
        if bio:
            parts.append(f"Bio: {bio[:120]}")

        result.hits.append(EvidenceHit(
            entity=name,
            entity_type="social_profile",
            title=f"Facebook: {name}",
            summary=" | ".join(parts),
            confidence=0.80,
            source_url=fb_url,
            timestamp=ts,
            raw=profile,
        ))

        result.metadata = {"username": username, "followers": followers}
        return result
