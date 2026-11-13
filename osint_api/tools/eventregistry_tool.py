"""
Event Registry (News API.ai) tool — event-based news intelligence.
Free tier: 200 credits/day at https://eventregistry.org
Supports entity-aware news search, event clustering, trend detection.
Set OSINT_EVENTREGISTRY_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://eventregistry.org/api/v1"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class EventRegistryTool(BaseTool):
    info = ToolInfo(
        name="eventregistry",
        description=(
            "Event Registry (News API.ai) — entity-aware news search with event clustering "
            "and trend detection. 200 free credits/day. "
            "Register at https://eventregistry.org"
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
        api_key = getattr(self.settings, "eventregistry_api_key", None)
        if not api_key:
            return ToolResult(
                source="eventregistry", query=target, success=False,
                errors=["OSINT_EVENTREGISTRY_API_KEY not set. Register free at https://eventregistry.org"],
            )

        keyword = f'"{target}"' if target_type in ("person", "org") and " " in target else target
        payload = {
            "action": "getArticles",
            "keyword": keyword,
            "articlesCount": max_results,
            "articlesSortBy": "date",
            "articlesSortByAsc": False,
            "articlesArticleBodyLen": 300,
            "resultType": "articles",
            "dataType": ["news", "blog"],
            "apiKey": api_key,
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.post(f"{_BASE}/article/getArticles", json=payload)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "Event Registry: Invalid API key. Check OSINT_EVENTREGISTRY_API_KEY"
                elif status == 429:
                    msg = "Event Registry: Daily credit limit reached (200/day free)"
                else:
                    msg = f"Event Registry HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="eventregistry", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="eventregistry", query=target, success=False,
                                  errors=[f"Event Registry error: {exc}"])

        articles = (data.get("articles") or {}).get("results") or []
        if not articles:
            return ToolResult(source="eventregistry", query=target, success=True, hits=[],
                              metadata={"note": "No Event Registry articles found."})

        # Filter: title must mention at least one meaningful word from the target
        target_words = [w.lower() for w in target.split() if len(w) > 2]
        def _relevant(article: dict) -> bool:
            title_low = (article.get("title") or "").lower()
            return any(w in title_low for w in target_words)

        articles = [a for a in articles if _relevant(a)]
        if not articles:
            return ToolResult(source="eventregistry", query=target, success=True, hits=[],
                              metadata={"note": f"No relevant Event Registry articles for '{target}'."})

        # Deduplicate by base URL
        seen: set[str] = set()
        deduped = []
        for a in articles:
            base_url = (a.get("url") or "").split("?")[0]
            if base_url not in seen:
                seen.add(base_url)
                deduped.append(a)
        articles = deduped

        hits: list[EvidenceHit] = []
        for art in articles[:max_results]:
            title = art.get("title", "")
            body = (art.get("body") or "")[:300]
            url = art.get("url", "")
            source = (art.get("source") or {}).get("title", "")
            pub_date = art.get("dateTimePub", _utc_now())
            sentiment = art.get("sentiment", None)

            summary = f"{source}: {title}. {body}".strip()
            if sentiment is not None:
                summary += f" [Sentiment: {sentiment:.2f}]"

            hits.append(EvidenceHit(
                entity=target,
                entity_type="news_article",
                title=title,
                summary=summary,
                confidence=0.75,
                source_url=url,
                timestamp=pub_date,
                raw=art,
            ))

        return ToolResult(
            source="eventregistry", query=target, success=True, hits=hits,
            metadata={"total_results": len(articles)},
        )
