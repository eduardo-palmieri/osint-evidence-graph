"""
World News API tool — geo-tagged multilingual news search.
Free tier: 100 credits/day at https://worldnewsapi.com
Supports keyword search with location, language, and date filters.
Set OSINT_WORLDNEWS_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.worldnewsapi.com"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class WorldNewsTool(BaseTool):
    info = ToolInfo(
        name="worldnews",
        description=(
            "World News API — geo-tagged multilingual news search covering 60+ languages "
            "and 50+ countries. 100 free credits/day. "
            "Register at https://worldnewsapi.com"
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
        api_key = getattr(self.settings, "worldnews_api_key", None)
        if not api_key:
            return ToolResult(
                source="worldnews", query=target, success=False,
                errors=["OSINT_WORLDNEWS_API_KEY not set. Register free at https://worldnewsapi.com"],
            )

        text = f'"{target}"' if target_type in ("person", "org") and " " in target else target
        params = {
            "text": text,
            "number": max_results,
            "sort": "publish-time",
            "sort-direction": "DESC",
            "api-key": api_key,
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/search-news", params=params)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "World News API: Invalid API key. Check OSINT_WORLDNEWS_API_KEY"
                elif status == 402:
                    msg = "World News API: Credit limit reached (100/day free)"
                else:
                    msg = f"World News API HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="worldnews", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="worldnews", query=target, success=False,
                                  errors=[f"World News API error: {exc}"])

        news = data.get("news") or []
        if not news:
            return ToolResult(source="worldnews", query=target, success=True, hits=[],
                              metadata={"note": "No World News results found."})

        # Filter: title must mention at least one word from the target (case-insensitive)
        target_words = [w.lower() for w in target.split() if len(w) > 2]
        def _relevant(article: dict) -> bool:
            title_low = (article.get("title") or "").lower()
            return any(w in title_low for w in target_words)

        relevant = [a for a in news if _relevant(a)]
        if not relevant:
            return ToolResult(source="worldnews", query=target, success=True, hits=[],
                              metadata={"note": f"No relevant World News results for '{target}'."})

        # Deduplicate by base URL (strip query/UTM parameters)
        seen: set[str] = set()
        deduped = []
        for a in relevant:
            base_url = (a.get("url") or "").split("?")[0]
            if base_url not in seen:
                seen.add(base_url)
                deduped.append(a)
        relevant = deduped

        hits: list[EvidenceHit] = []
        for art in relevant[:max_results]:
            title = art.get("title", "")
            text = (art.get("text") or "")[:300]
            url = art.get("url", "")
            source = art.get("source_country", "")
            language = art.get("language", "")
            pub_date = art.get("publish_date", _utc_now())
            sentiment = art.get("sentiment", None)

            summary = f"{title}. {text}".strip()
            if source:
                summary += f" [Country: {source.upper()}, Lang: {language}]"
            if sentiment is not None:
                summary += f" [Sentiment: {sentiment:.2f}]"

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
            source="worldnews", query=target, success=True, hits=hits,
            metadata={"available": data.get("available", len(news))},
        )
