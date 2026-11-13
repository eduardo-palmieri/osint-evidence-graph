"""
Instagram Scraper Stable API (RockSolid via RapidAPI) — public profile OSINT.
Supplements toutatis_tool.py (session-cookie approach) with a stable API endpoint.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://instagram-scraper-stable-api.p.rapidapi.com"
_HOST    = "instagram-scraper-stable-api.p.rapidapi.com"
_TIMEOUT = httpx.Timeout(25.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": _HOST,
        "Accept": "application/json",
    }


class InstagramScraperTool(BaseTool):
    info = ToolInfo(
        name="instagram_scraper",
        description=(
            "Instagram Scraper Stable API — retrieves public Instagram profiles: "
            "followers, following, post count, bio, verified status, and recent posts. "
            "Requires OSINT_RAPIDAPI_KEY."
        ),
        supported_target_types=["username", "person"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self,
        target: str,
        target_type: str = "username",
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

        username = target.lstrip("@")
        if " " in username:
            username = username.replace(" ", "").lower()

        hdrs = _headers(key)

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=hdrs) as client:
                resp = await client.get(
                    f"{_BASE}/scrape/profile",
                    params={"username": username},
                )
                if resp.status_code == 404:
                    result.metadata = {"note": f"Instagram @{username} not found."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"Instagram Scraper HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"Instagram Scraper error: {exc}")
            return result

        profile = {}
        if isinstance(data, dict):
            profile = data.get("data") or data.get("user") or data

        if not profile:
            result.metadata = {"note": f"No Instagram data returned for @{username}."}
            return result

        full_name   = profile.get("full_name") or profile.get("name") or username
        bio         = profile.get("biography") or profile.get("bio") or ""
        verified    = profile.get("is_verified") or profile.get("verified") or False
        private     = profile.get("is_private") or profile.get("private") or False
        followers   = profile.get("follower_count") or profile.get("followers") or 0
        following   = profile.get("following_count") or profile.get("following") or 0
        posts       = profile.get("media_count") or profile.get("post_count") or profile.get("posts") or 0
        external    = profile.get("external_url") or profile.get("website") or ""
        profile_url = f"https://www.instagram.com/{username}/"

        parts = [f"Instagram: @{username}"]
        if full_name and full_name != username:
            parts.append(f"Name: {full_name}")
        if verified:
            parts.append("Verified: yes")
        if private:
            parts.append("Account: private")
        if followers:
            parts.append(f"Followers: {followers:,}")
        if following:
            parts.append(f"Following: {following:,}")
        if posts:
            parts.append(f"Posts: {posts:,}")
        if external:
            parts.append(f"Website: {external}")
        if bio:
            parts.append(f"Bio: {bio[:120]}")

        result.hits.append(EvidenceHit(
            entity=username,
            entity_type="social_profile",
            title=f"Instagram @{username}",
            summary=" | ".join(parts),
            confidence=0.88,
            source_url=profile_url,
            timestamp=ts,
            raw=profile,
        ))

        result.metadata = {
            "username": username,
            "followers": followers,
            "posts": posts,
            "private": private,
        }
        return result
