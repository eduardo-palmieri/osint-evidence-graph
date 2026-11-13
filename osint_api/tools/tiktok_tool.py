"""
TikTok OSINT — public profile lookup for TikTok accounts.
Extracts: follower count, following, likes, bio, verified status, video count.
No API key required. Uses TikTok's public web endpoint.
Note: TikTok has anti-bot measures — results may vary.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Referer": "https://www.tiktok.com/",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _extract_user_data(html: str) -> dict | None:
    # TikTok embeds user data in a __UNIVERSAL_DATA_FOR_REHYDRATION__ script tag
    patterns = [
        r'<script\s+id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>',
        r'window\.__NEXT_DATA__\s*=\s*(\{.*?\})\s*;',
        r'"userInfo"\s*:\s*(\{[^}]+\})',
    ]
    for pat in patterns:
        m = re.search(pat, html, re.DOTALL)
        if m:
            try:
                raw = json.loads(m.group(1))
                # Navigate to user info in the nested structure
                # __UNIVERSAL_DATA_FOR_REHYDRATION__ path:
                # .["__DEFAULT_SCOPE__"]["webapp.user-detail"]["userInfo"]
                scope = raw.get("__DEFAULT_SCOPE__") or {}
                detail = scope.get("webapp.user-detail") or {}
                user_info = detail.get("userInfo") or {}
                if user_info:
                    return user_info
                # Fallback: look for user key anywhere in the tree
                if raw.get("user") or raw.get("userInfo"):
                    return raw.get("user") or raw.get("userInfo")
            except (json.JSONDecodeError, AttributeError):
                continue
    return None


class TikTokTool(BaseTool):
    info = ToolInfo(
        name="tiktok",
        description=(
            "TikTok OSINT — retrieves public profile data for TikTok accounts: "
            "follower/following counts, total likes, bio, verified status, video count. "
            "No API key required. Scrapes public TikTok profiles."
        ),
        supported_target_types=["username", "person"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "username",
        max_results: int = 5,
        **kwargs: Any,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = _utc_now()

        # Derive username
        if " " in target:
            username = target.replace(" ", "").lower()
        elif "@" in target and not target.startswith("@"):
            username = target.split("@")[0].lower()
        else:
            username = target.lstrip("@")

        url = f"https://www.tiktok.com/@{username}"

        try:
            async with httpx.AsyncClient(
                timeout=_TIMEOUT,
                headers=_HEADERS,
                follow_redirects=True,
            ) as client:
                resp = await client.get(url)

                if resp.status_code == 404:
                    result.metadata = {"note": f"TikTok profile @{username} not found."}
                    return result

                if resp.status_code != 200:
                    result.success = False
                    result.errors.append(f"TikTok HTTP {resp.status_code}")
                    return result

                html = resp.text

        except Exception as exc:
            result.success = False
            result.errors.append(f"TikTok error: {exc}")
            return result

        # Try to extract structured data
        user_data = _extract_user_data(html)

        if user_data:
            user   = user_data.get("user") or user_data
            stats  = user_data.get("stats") or {}

            nickname  = user.get("nickname") or username
            bio       = user.get("signature") or ""
            verified  = user.get("verified", False)
            region    = user.get("region") or ""
            sec_uid   = user.get("secUid") or ""

            followers = stats.get("followerCount", 0)
            following = stats.get("followingCount", 0)
            likes     = stats.get("heartCount") or stats.get("diggCount", 0)
            videos    = stats.get("videoCount", 0)

            parts = [f"Username: @{username}"]
            if nickname and nickname != username:
                parts.append(f"Display name: {nickname}")
            if verified:
                parts.append("Verified: Yes")
            if followers:
                parts.append(f"Followers: {followers:,}")
            if following:
                parts.append(f"Following: {following:,}")
            if likes:
                parts.append(f"Total likes: {likes:,}")
            if videos:
                parts.append(f"Videos: {videos:,}")
            if bio:
                parts.append(f"Bio: {bio[:150]}")
            if region:
                parts.append(f"Region: {region}")

            result.hits.append(EvidenceHit(
                entity=f"@{username}",
                entity_type="social_profile",
                title=f"TikTok: @{username}" + (" ✓" if verified else ""),
                summary=" | ".join(parts),
                confidence=0.90,
                source_url=url,
                timestamp=ts,
                raw=user_data,
            ))

            result.metadata = {
                "platform":   "TikTok",
                "profile_url": url,
                "data_source": "structured (page JSON)",
            }

        else:
            # Page loaded but no structured data — profile exists but bot-detected
            if f"@{username}" in html or username.lower() in html.lower():
                result.hits.append(EvidenceHit(
                    entity=f"@{username}",
                    entity_type="social_profile",
                    title=f"TikTok: @{username} (exists)",
                    summary=(
                        f"TikTok profile @{username} exists at {url}. "
                        "Detailed stats unavailable — TikTok bot protection active."
                    ),
                    confidence=0.65,
                    source_url=url,
                    timestamp=ts,
                    raw={},
                ))
                result.metadata = {
                    "note": "Profile confirmed but structured data blocked by TikTok.",
                    "data_source": "page presence check",
                }
            else:
                result.metadata = {
                    "note": f"TikTok profile @{username} could not be confirmed.",
                }

        return result
