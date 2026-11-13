"""
YouTube Data API (Endpointry via RapidAPI) — channel/video OSINT.
Returns channel stats, description, country, recent videos.
Requires OSINT_RAPIDAPI_KEY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE    = "https://youtube138.p.rapidapi.com"
_HOST    = "youtube138.p.rapidapi.com"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _headers(key: str) -> dict:
    return {
        "X-RapidAPI-Key":  key,
        "X-RapidAPI-Host": _HOST,
        "Accept": "application/json",
    }


class YouTubeTool(BaseTool):
    info = ToolInfo(
        name="youtube",
        description=(
            "YouTube Data API — searches channels/videos and returns channel stats "
            "(subscribers, views, video count, country, description). "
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
        target_type: str = "query",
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
                    f"{_BASE}/search/",
                    params={"q": target, "hl": "en", "gl": "US", "type": "channel"},
                )
                if resp.status_code == 404:
                    result.metadata = {"note": "No YouTube channels found."}
                    return result
                resp.raise_for_status()
                data = resp.json()
        except httpx.HTTPStatusError as exc:
            result.success = False
            result.errors.append(f"YouTube HTTP {exc.response.status_code}: {exc.response.text[:200]}")
            return result
        except Exception as exc:
            result.success = False
            result.errors.append(f"YouTube error: {exc}")
            return result

        contents = []
        if isinstance(data, dict):
            contents = (
                data.get("contents") or data.get("items") or
                data.get("results") or data.get("data") or []
            )
        elif isinstance(data, list):
            contents = data

        channels_added = 0
        for item in contents:
            # API may nest under "channelRenderer" or similar
            ch = item.get("channelRenderer") or item.get("channel") or item
            if not isinstance(ch, dict):
                continue

            channel_id   = ch.get("channelId") or ch.get("id") or ""
            title        = ch.get("title", {})
            if isinstance(title, dict):
                title = title.get("simpleText") or title.get("text") or ""
            desc         = ch.get("descriptionSnippet", {})
            if isinstance(desc, dict):
                desc = " ".join(r.get("text", "") for r in desc.get("runs", []))
            subscribers  = ch.get("subscriberCountText", {})
            if isinstance(subscribers, dict):
                subscribers = subscribers.get("simpleText") or subscribers.get("text") or ""
            channel_url  = f"https://www.youtube.com/channel/{channel_id}" if channel_id else "https://www.youtube.com"

            if not title:
                continue

            parts = [f"Channel: {title}"]
            if subscribers:
                parts.append(f"Subscribers: {subscribers}")
            if desc:
                parts.append(f"Description: {str(desc)[:120]}")
            if channel_id:
                parts.append(f"URL: {channel_url}")

            result.hits.append(EvidenceHit(
                entity=title,
                entity_type="social_profile",
                title=f"YouTube: {title}",
                summary=" | ".join(parts),
                confidence=0.75,
                source_url=channel_url,
                timestamp=ts,
                raw=ch,
            ))
            channels_added += 1
            if channels_added >= max_results:
                break

        if not result.hits:
            result.metadata = {"note": f"No YouTube channels found for '{target}'."}
        else:
            result.metadata = {"channels_found": channels_added}

        return result
