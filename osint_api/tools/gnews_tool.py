"""
GNews API tool — global news keyword search.
Free tier: 100 requests/day at https://gnews.io
Clean REST API with language and country filters.
Set OSINT_GNEWS_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://gnews.io/api/v4"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class GNewsTool(BaseTool):
    info = ToolInfo(
        name="gnews",
        description=(
            "GNews API — reliable global news search with language and country filters. "
            "100 free requests/day. Register at https://gnews.io"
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
        api_key = getattr(self.settings, "gnews_api_key", None)
        if not api_key:
            return ToolResult(
                source="gnews", query=target, success=False,
                errors=["OSINT_GNEWS_API_KEY not set. Register free at https://gnews.io"],
            )

        # Quote multi-word names; also quote CVE IDs (hyphens cause GNews syntax errors)
        if target_type in ("person", "org") and " " in target:
            q = f'"{target}"'
        elif target_type == "cve":
            q = f'"{target}"'
        else:
            q = target
        params = {
            "q": q,
            "max": min(max_results, 10),
            "sortby": "publishedAt",
            "token": api_key,
            # No lang filter — allows results in any language (Portuguese, Spanish, etc.)
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/search", params=params)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 403:
                    msg = "GNews: Invalid API key or quota exceeded. Check OSINT_GNEWS_API_KEY"
                elif status == 429:
                    msg = "GNews: Rate limit reached (100 requests/day free)"
                else:
                    msg = f"GNews HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="gnews", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="gnews", query=target, success=False,
                                  errors=[f"GNews error: {exc}"])

        articles = data.get("articles") or []
        if not articles:
            return ToolResult(source="gnews", query=target, success=True, hits=[],
                              metadata={"note": "No GNews results found."})

        hits: list[EvidenceHit] = []
        for art in articles[:max_results]:
            title = art.get("title", "")
            description = (art.get("description") or "")[:250]
            content = (art.get("content") or "")[:150]
            url = art.get("url", "")
            source_name = (art.get("source") or {}).get("name", "")
            pub_date = art.get("publishedAt", _utc_now())

            summary = f"{source_name}: {title}. {description or content}".strip()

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
            source="gnews", query=target, success=True, hits=hits,
            metadata={"total_articles": data.get("totalArticles", len(articles))},
        )
