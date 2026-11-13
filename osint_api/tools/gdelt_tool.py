"""
GDELT OSINT tool — queries the GDELT DOC 2.0 API for news articles and events.
GDELT monitors news from 65 languages / 250+ countries in near real-time.
No API key required. Great for geopolitical events, conflict incidents, sanctions.
"""
from __future__ import annotations

import httpx
from datetime import datetime, timezone

from osint_api.schemas import EvidenceHit, ToolInfo, ToolResult
from osint_api.tools.base import BaseTool

_DOC_API = "https://api.gdeltproject.org/api/v2/doc/doc"
_HEADERS  = {"User-Agent": "OSINT-LLM/1.0 (https://github.com/local-osint; osint-research@local) python-httpx"}


class GDELTTool(BaseTool):
    info = ToolInfo(
        name="gdelt",
        description=(
            "Queries GDELT for global news coverage of events, persons, organizations, "
            "and locations. Monitors 250+ countries and 65 languages. No API key needed."
        ),
        supported_target_types=["query", "person", "org", "event", "location"],
        requires_api_key=False,
    )

    async def run(
        self,
        target: str,
        target_type: str = "query",
        max_results: int = 10,
        **kwargs,
    ) -> ToolResult:
        result = ToolResult(source=self.info.name, query=target, success=True)
        ts = datetime.now(timezone.utc).isoformat()

        try:
            async with httpx.AsyncClient(timeout=20, headers=_HEADERS) as client:
                import asyncio as _asyncio
                gdelt_q = f'"{target}"' if target_type in ("person", "org") and " " in target else target
                for attempt in range(3):
                    resp = await client.get(_DOC_API, params={
                        "query":      gdelt_q,
                        "mode":       "artlist",
                        "maxrecords": min(max_results, 25),
                        "format":     "json",
                        "sort":       "DateDesc",
                    })
                    if resp.status_code == 429:
                        await _asyncio.sleep(2 ** attempt)
                        continue
                    resp.raise_for_status()
                    break
                else:
                    result.success = False
                    result.errors.append("GDELT rate-limited after 3 attempts (HTTP 429)")
                    return result
                data = resp.json()

            articles = data.get("articles", [])
            if not articles:
                result.metadata = {"note": "No GDELT articles found"}
                return result

            for art in articles[:max_results]:
                title   = art.get("title", target)
                url     = art.get("url", "")
                domain  = art.get("domain", "unknown")
                seendate = art.get("seendate", ts)
                lang    = art.get("language", "English")
                country = art.get("sourcecountry", "")

                summary = f"[{lang}/{country}] {title} — Source: {domain}"

                result.hits.append(EvidenceHit(
                    entity=target,
                    entity_type=target_type,
                    title=title,
                    summary=summary[:500],
                    confidence=0.70,
                    source_url=url,
                    timestamp=seendate,
                    raw=art,
                ))

            result.metadata = {
                "total_found": len(articles),
                "returned":    len(result.hits),
            }

        except Exception as exc:
            result.success = False
            result.errors.append(f"GDELT error ({type(exc).__name__}): {exc or 'no message'}")

        return result
