"""
Currents API tool — real-time global news with generous free tier.
Free tier: 600 requests/day at https://currentsapi.services
Supports keyword search with language, country, and category filters.
Set OSINT_CURRENTS_API_KEY in .env after registering.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

import httpx

from osint_api.config import get_settings
from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_BASE = "https://api.currentsapi.services/v1"
_TIMEOUT = httpx.Timeout(20.0, connect=10.0)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CurrentsTool(BaseTool):
    info = ToolInfo(
        name="currents",
        description=(
            "Currents API — real-time global news search with the largest free quota: "
            "600 requests/day. Supports language and category filters. "
            "Register at https://currentsapi.services"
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
        api_key = getattr(self.settings, "currents_api_key", None)
        if not api_key:
            return ToolResult(
                source="currents", query=target, success=False,
                errors=["OSINT_CURRENTS_API_KEY not set. Register free at https://currentsapi.services"],
            )

        keywords = f'"{target}"' if target_type in ("person", "org") and " " in target else target
        params = {
            "keywords": keywords,
            "limit": min(max_results, 10),
            "language": "en",
            "apiKey": api_key,
        }

        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            try:
                resp = await client.get(f"{_BASE}/search", params=params)
                resp.raise_for_status()
                data = resp.json()
            except httpx.HTTPStatusError as exc:
                status = exc.response.status_code
                if status == 401:
                    msg = "Currents API: Invalid API key. Check OSINT_CURRENTS_API_KEY"
                elif status == 429:
                    msg = "Currents API: Rate limit reached (600 requests/day free)"
                else:
                    msg = f"Currents API HTTP {status}: {exc.response.text[:200]}"
                return ToolResult(source="currents", query=target, success=False, errors=[msg])
            except Exception as exc:
                return ToolResult(source="currents", query=target, success=False,
                                  errors=[f"Currents API error: {exc}"])

        articles = data.get("news") or []
        if not articles:
            return ToolResult(source="currents", query=target, success=True, hits=[],
                              metadata={"note": "No Currents results found."})

        hits: list[EvidenceHit] = []
        for art in articles[:max_results]:
            title = art.get("title", "")
            description = (art.get("description") or "")[:300]
            url = art.get("url", "")
            author = art.get("author", "")
            pub_date = art.get("published", _utc_now())
            categories = art.get("category", [])

            summary = f"{title}. {description}".strip()
            if author:
                summary += f" [Author: {author}]"
            if categories:
                summary += f" [Categories: {', '.join(categories[:3])}]"

            hits.append(EvidenceHit(
                entity=target,
                entity_type="news_article",
                title=title,
                summary=summary,
                confidence=0.70,
                source_url=url,
                timestamp=pub_date,
                raw=art,
            ))

        return ToolResult(
            source="currents", query=target, success=True, hits=hits,
            metadata={"status": data.get("status", "ok")},
        )
