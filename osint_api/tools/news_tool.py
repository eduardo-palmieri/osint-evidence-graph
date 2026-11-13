from __future__ import annotations

import httpx
from datetime import datetime, timezone

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool


class NewsTool(BaseTool):
    info = ToolInfo(
        name="news",
        description="Queries NewsAPI for recent articles related to a target.",
        supported_target_types=["query", "person", "org", "domain"],
        requires_api_key=True,
    )

    async def run(self, target: str, target_type: str = "query", max_results: int = 5, **kwargs) -> ToolResult:
        settings = get_settings()
        result = ToolResult(source=self.info.name, query=target, success=True)
        if not settings.newsapi_key:
            result.success = False
            result.errors.append("Missing OSINT_NEWSAPI_KEY in environment.")
            return result

        # For multi-word person/org: use last significant word OR quoted full name
        # NewsAPI free tier is English-only; use the most recognisable token for non-English targets
        if target_type in ("person", "org") and " " in target:
            words = [w for w in target.split() if len(w) > 3]
            # Quote the full name but also keep the last word as a fallback token
            q = f'"{target}"' if len(words) <= 3 else f'"{target}"'
        else:
            q = target
        url = "https://newsapi.org/v2/everything"
        params = {"q": q, "pageSize": max_results, "sortBy": "publishedAt",
                  "language": "en", "apiKey": settings.newsapi_key}
        ts = datetime.now(timezone.utc).isoformat()
        try:
            async with httpx.AsyncClient(timeout=settings.http_timeout_seconds) as client:
                resp = await client.get(url, params=params)
                resp.raise_for_status()
                data = resp.json()
            target_words = [w.lower() for w in target.split() if len(w) > 2]
            seen_urls: set[str] = set()
            for article in data.get("articles", []):
                title = article.get("title") or ""
                url_key = (article.get("url") or "").split("?")[0]
                if url_key in seen_urls:
                    continue
                # Drop articles where none of the target words appear in the title
                if title and not any(w in title.lower() for w in target_words):
                    continue
                seen_urls.add(url_key)
                summary = article.get("description") or article.get("content") or title
                result.hits.append(EvidenceHit(
                    entity=target,
                    entity_type=target_type,
                    title=title or target,
                    summary=summary[:500],
                    confidence=0.65,
                    source_url=article.get("url"),
                    timestamp=article.get("publishedAt") or ts,
                    raw=article,
                ))
                if len(result.hits) >= max_results:
                    break
            result.metadata = {"total": data.get("totalResults", len(result.hits))}
        except Exception as e:
            result.success = False
            result.errors.append(str(e))
        return result
