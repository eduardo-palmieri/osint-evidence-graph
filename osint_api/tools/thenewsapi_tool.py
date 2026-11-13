"""
The News API tool — global news search with sentiment scoring.
Free tier: 100 requests/day at https://www.thenewsapi.com
Returns articles with categories, sentiment, and source metadata.
Set OSINT_THENEWSAPI_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.thenewsapi.com/v1"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TheNewsAPITool(BaseTool):
    info = ToolInfo(
        name="thenewsapi",
        description=(
            "The News API — news search with categories, sentiment analysis, and source metadata. "
            "100 free requests/day. Register at https://www.thenewsapi.com"
        ),
        supported_target_types=["person", "org", "domain", "cve", "query", "ip"],
        requires_api_key=True,
    )

    def __init__(self) -> None:
        self.settings = get_settings()

    async def run(
        self, target: str, target_type: str = "query",
        max_results: int = 5, **kwargs: Any
    ) -> ToolResult:
        api_key = getattr(self.settings, "thenewsapi_api_key", None)
        if not api_key:
            return ToolResult(
                source="thenewsapi", query=target, success=False,
                errors=["OSINT_THENEWSAPI_API_KEY not set. Register free at https://www.thenewsapi.com"],
            )

        search = f'"{target}"' if target_type in ("person", "org") and " " in target else target
        params = {
            "search": search,
            "limit": min(max_results, 10),
            "sort": "published_at",
            "language": "en",
            "api_token": api_key,
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/news/all", params=params)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "The News API: Invalid API key. Check OSINT_THENEWSAPI_API_KEY"
                elif status == 429:
                    msg = "The News API: Rate limit reached (100 requests/day free)"
                else:
                    msg = f"The News API HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="thenewsapi", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="thenewsapi", query=target, success=False,
                                  errors=[f"The News API error: {exc}"])

        articles = data.get("data") or []
        if not articles:
            return ToolResult(source="thenewsapi", query=target, success=True, hits=[],
                              metadata={"note": "No results from The News API."})

        hits: list[EvidenceHit] = []
        for art in articles[:max_results]:
            title = art.get("title", "")
            description = (art.get("description") or "")[:250]
            snippet = (art.get("snippet") or "")[:150]
            url = art.get("url", "")
            source = art.get("source", "")
            pub_date = art.get("published_at", _utc_now())
            categories = art.get("categories", [])
            sentiment = art.get("sentiment", "")

            summary = f"{source}: {title}. {description or snippet}".strip()
            if categories:
                summary += f" [Categories: {', '.join(categories[:3])}]"
            if sentiment:
                summary += f" [Sentiment: {sentiment}]"

            hits.append(EvidenceHit(
                entity=target,
                entity_type="news_article",
                title=title,
                summary=summary,
                confidence=0.72,
                source_url=url,
                timestamp=pub_date,
                raw=art,
            ))

        return ToolResult(
            source="thenewsapi", query=target, success=True, hits=hits,
            metadata={"meta": data.get("meta", {})},
        )
