"""
TikTok Scraper API (TIKWM via RapidAPI) — reliable TikTok profile/video OSINT.
Replaces/supplements the web-scrape tiktok_tool.py with a stable API backend.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://tiktok-scraper7.p.rapidapi.com"
_HOST    = "tiktok-scraper7.p.rapidapi.com"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": _HOST,
        "Accept": "application/json",
    }


class TikTokScraperTool(BaseTool):
    info = ToolInfo(
        name="tiktok_scraper",
        description=(
            "TikTok Scraper API (TIKWM) — reliable profile stats, video list, and "
            "follower/following counts via API (not web scrape). "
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
        max_results: int = 10,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        key = self.settings.rapidapi_key
        if not key:
            result.success = False
            result.errors.append("OSINT_RAPIDAPI_KEY not set.")
            return result

        # Derive username
        username = target.lstrip("@")
        if " " in username:
            username = username.replace(" ", "").lower()

        hdrs = _headers(key)

        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT, headers=hdrs) as client:
                resp = await client.get(
                    f"{_BASE}/user/info",
                    params={"unique_id": username},
                )
                if resp.status_code == 404:
                    result.metadata = {"note": f"TikTok user @{username} not found."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"TikTok Scraper HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"TikTok Scraper error: {exc}")
            return result

        # Normalise response — TIKWM API wraps data under different keys
        user: dict = {}
        stats: dict = {}
        if isinstance(data, dict):
            # Shape 1: {"code":0,"msg":"success","data":{"user":{...},"stats":{...}}}
            inner = data.get("data") or {}
            if isinstance(inner, dict) and ("user" in inner or "stats" in inner):
                user  = inner.get("user") or {}
                stats = inner.get("stats") or {}
            # Shape 2: {"data":{"userInfo":{"user":{...},"stats":{...}}}}
            elif isinstance(inner, dict) and "userInfo" in inner:
                ui    = inner.get("userInfo") or {}
                user  = ui.get("user") or {}
                stats = ui.get("stats") or {}
            # Shape 3: flat — user fields at top level of "data"
            elif isinstance(inner, dict) and inner.get("uniqueId"):
                user  = inner
                stats = inner  # follower/video counts embedded in same object
            # Shape 4: everything at root
            elif data.get("uniqueId") or data.get("nickname"):
                user  = data
                stats = data
        if not user:
            result.metadata = {"note": f"No data for TikTok @{username}. API response: {str(data)[:200]}"}
            return result

        if not user:
            result.metadata = {"note": f"No data for TikTok @{username}."}
            return result

        display_name = user.get("nickname") or user.get("name") or username
        bio          = user.get("signature") or user.get("bio") or ""
        verified     = user.get("verified") or False
        region       = user.get("region") or user.get("country") or ""
        avatar       = user.get("avatarThumb") or user.get("avatar") or ""
        followers    = stats.get("followerCount") or stats.get("followers") or 0
        following    = stats.get("followingCount") or stats.get("following") or 0
        likes        = stats.get("heartCount") or stats.get("diggCount") or stats.get("likes") or 0
        videos       = stats.get("videoCount") or stats.get("videos") or 0

        parts = [f"TikTok: @{username}"]
        if display_name and display_name != username:
            parts.append(f"Name: {display_name}")
        if verified:
            parts.append("Verified: yes")
        if followers:
            parts.append(f"Followers: {followers:,}")
        if following:
            parts.append(f"Following: {following:,}")
        if likes:
            parts.append(f"Total likes: {likes:,}")
        if videos:
            parts.append(f"Videos: {videos}")
        if region:
            parts.append(f"Region: {region}")
        if bio:
            parts.append(f"Bio: {bio[:120]}")

        result.hits.append(EvidenceHit(
            entity=username,
            entity_type="social_profile",
            title=f"TikTok @{username}",
            summary=" | ".join(parts),
            confidence=0.90,
            source_url=f"https://www.tiktok.com/@{username}",
            timestamp=ts,
            raw={"user": user, "stats": stats},
        ))

        result.metadata = {
            "username": username,
            "followers": followers,
            "videos": videos,
        }
        return result
